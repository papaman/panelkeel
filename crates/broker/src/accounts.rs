//! Accounts and packages beyond the everyday operations: what is chosen for
//! one new account alone, account enhancements, package extensions, forced
//! password changes, the look of the customers' screens and saved preferences.

mod branding;
pub(crate) mod moving;
pub(crate) mod notices;
pub(crate) mod renaming;
pub(crate) mod tools;

use crate::store::Token;
use crate::{
    ACLS, Caller, FakeSystem, Inner, hash, internal, now, quota, reject, resellers, session, system, validate,
};
use panelkeel_proto::accounts::*;
use panelkeel_proto::resellers::More;
use panelkeel_proto::{Failure, Limits, Op as AnyOp, features, hooks, plugins, session as sessions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// By name.
    pub enhancements: BTreeMap<String, Kept>,
    /// Names of enhancements, by account.
    pub assigned: BTreeMap<String, BTreeSet<String>>,
    /// The most accounts, by reseller and by the id of an enhancement.
    pub enhancement_limits: BTreeMap<String, BTreeMap<String, u64>>,
    pub must_change: BTreeSet<String>,
    /// By root or reseller.
    pub brands: BTreeMap<String, BTreeMap<Application, Brand>>,
    pub contacts: BTreeMap<String, Contact>,
    pub news: BTreeMap<String, News>,
    /// By root or reseller, then by the name of a store.
    pub saved: BTreeMap<String, BTreeMap<String, BTreeMap<String, Value>>>,
    /// User numbers of removed accounts that somebody released.
    pub free_uids: BTreeSet<u32>,
    pub demos: BTreeSet<String>,
    /// Names that accounts had before, with the name now. Their paths still lead to the account.
    pub former: BTreeMap<String, String>,
    /// Since when an account has its name, if it got another one.
    pub named: BTreeMap<String, i64>,
    /// By root or reseller.
    pub notices: BTreeMap<String, BTreeMap<Notice, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kept {
    pub id: String,
}

pub trait System: moving::System + renaming::System + notices::System + tools::System {
    /// By name. Files that cannot be used are left out, and named in the log.
    fn package_extensions(&self) -> io::Result<BTreeMap<String, Extension>>;
    /// What a provider writes to customers, in the documented file of that provider. Nothing takes it away.
    fn write_news(&mut self, owner: &str, text: &str) -> io::Result<()>;
}

/// The documented folder of news. The functions for customers read it.
const NEWS: &str = "/var/cpanel/news";

/// The documented folder of package extensions.
const EXTENSIONS: &str = "/var/cpanel/packages/extensions";
const MOST_EXTENSION: u64 = 256 * 1024;

fn extension_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

/// `KEY=value`, one a line. The label has the key `_NAME`.
fn extension(name: &str, settings: &str, form: String) -> Extension {
    let mut found = Extension { label: name.into(), defaults: BTreeMap::new(), form };
    for (key, value) in settings.lines().filter_map(|l| l.split_once('=')) {
        let (key, value) = (key.trim(), value.trim());
        match key {
            "_NAME" => found.label = value.chars().filter(|c| !c.is_control()).take(100).collect(),
            key if variable(key, value) => drop(found.defaults.insert(key.into(), value.into())),
            _ => panelkeel_log::warn!("package extension {name}: the setting {} is ignored", key.escape_debug()),
        }
    }
    found
}

/// Whether a setting of an extension can be kept. Names of the panel's own settings would be
/// confusing in answers, where all of them stand beside each other.
fn variable(key: &str, value: &str) -> bool {
    const OWN: &[&str] = &[
        "BWLIMIT",
        "CGI",
        "CPMOD",
        "DIGESTAUTH",
        "FEATURELIST",
        "FRONTPAGE",
        "HASSHELL",
        "IP",
        "LANG",
        "MAXADDON",
        "MAXFTP",
        "MAXLST",
        "MAXPARK",
        "MAXPOP",
        "MAXSQL",
        "MAXSUB",
        "MAX_DEFER_FAIL_PERCENTAGE",
        "MAX_EMAILACCT_QUOTA",
        "MAX_EMAIL_PER_HOUR",
        "MAX_TEAM_USERS",
        "QUOTA",
        "name",
        "user",
        "pkg",
    ];
    extension_name(key)
        && !key.starts_with('_')
        && !OWN.contains(&key)
        && value.len() <= 1024
        && !value.chars().any(char::is_control)
}

impl System for system::Linux {
    fn write_news(&mut self, owner: &str, text: &str) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let own = Path::new(NEWS).join(owner);
        let file = if owner == "root" { Path::new(NEWS).join("global-news") } else { own.join("news") };
        if text.is_empty() {
            match std::fs::remove_file(file) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            // An administrator's other files there stay, and so does their folder.
            let _ = std::fs::remove_dir(own);
            return Ok(());
        }
        let new = file.with_extension("new");
        std::fs::create_dir_all(new.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        std::fs::write(&new, text)?;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(new, file)
    }
    fn package_extensions(&self) -> io::Result<BTreeMap<String, Extension>> {
        let mut found = BTreeMap::new();
        let folder = match std::fs::read_dir(EXTENSIONS) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
            folder => folder?,
        };
        let read = |path: &Path| -> io::Result<String> {
            let m = std::fs::symlink_metadata(path)?;
            // Only root's own files decide about packages.
            if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > MOST_EXTENSION {
                return Err(io::Error::other("not a small file that only root can change"));
            }
            std::fs::read_to_string(path)
        };
        for entry in folder {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !extension_name(&name) {
                // Among them the templates, which end with “.tt2”.
                continue;
            }
            let path = Path::new(EXTENSIONS).join(&name);
            match read(&path) {
                Ok(settings) => {
                    let form = path.with_extension("tt2");
                    let form = if form.exists() { read(&form) } else { Ok(String::new()) };
                    let form = form.unwrap_or_else(|e| {
                        panelkeel_log::warn!("the form of the package extension {name} is not used: {e}");
                        String::new()
                    });
                    found.insert(name.clone(), extension(&name, &settings, form));
                }
                Err(e) => panelkeel_log::warn!("the package extension {name} is not used: {e}"),
            }
        }
        Ok(found)
    }
}

/// What the tests' system knows for this part.
#[derive(Default)]
pub struct Fake {
    pub extensions: BTreeMap<String, Extension>,
    pub moving: moving::Fake,
    pub renaming: renaming::Fake,
    /// By owner and name.
    pub notices: BTreeMap<(String, String), String>,
    pub news: BTreeMap<String, String>,
    pub ftp_log: String,
}

impl System for FakeSystem {
    fn package_extensions(&self) -> io::Result<BTreeMap<String, Extension>> {
        Ok(self.accounts.extensions.clone())
    }
    fn write_news(&mut self, owner: &str, text: &str) -> io::Result<()> {
        self.accounts.news.insert(owner.into(), text.into());
        Ok(())
    }
}

// ---- a new account ----

/// What `choose` decided about a new account.
pub(crate) struct Chosen {
    pub home: String,
    pub uid: Option<u32>,
    pub ip: String,
    pub package_name: Option<String>,
    pub enhancements: BTreeSet<String>,
}

/// `limits` with some fields of its own.
fn with_changes(limits: &Limits, changes: &BTreeMap<String, Value>) -> Result<Limits, Failure> {
    let mut all = serde_json::to_value(limits).map_err(|e| Failure::Rejected(e.to_string()))?;
    for (name, value) in changes {
        match all.get_mut(name) {
            Some(field) if name != "extensions" => *field = value.clone(),
            _ => return reject(format!("There is no limit named “{}”.", name.escape_debug())),
        }
    }
    serde_json::from_value(all).map_err(|e| Failure::Rejected(format!("A limit is not valid: {e}.")))
}

/// Checks everything that is chosen for this account alone, and changes the limits accordingly.
pub(crate) fn choose<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    user: &str,
    owner: &str,
    limits: &mut Limits,
    more: &More,
) -> Result<Chosen, Failure> {
    let state = &p.store.state;
    let of_package = limits.clone();
    *limits = with_changes(limits, &more.limits)?;
    quota::check_limits(limits)?;
    check_team(limits, &of_package)?;
    resellers::may_choose(state, caller, limits, Some(&of_package), resellers::For::Account)?;
    if more.uid.is_some() || more.home.is_some() {
        caller.need("all")?;
    }

    if let Some(uid) = more.uid {
        if uid < system::MIN_UID || p.system.unused_uid(uid - 1).map_err(internal("look up the number"))? != uid {
            return reject(format!("The number {uid} cannot be used, or something on the server has it already."));
        }
        if uid <= state.last_uid && !state.account_part.free_uids.contains(&uid) {
            return reject(format!(
                "An earlier account could have had the number {uid}, and files that it left behind would belong to \
                 this one. Release the number first if you are sure that there are none."
            ));
        }
    }
    let home = match &more.home {
        None => format!("/home/{user}"),
        Some(home) => {
            let root = home.strip_suffix(user).and_then(|r| r.strip_suffix('/')).unwrap_or_default();
            moving::check_root(p, root)?;
            home.clone()
        }
    };
    if !p.system.home_is_free(&home).map_err(internal("look at the place for the home directory"))? {
        return reject(format!("Something is at {home} already."));
    }
    let ip = address(p, caller, owner, limits, &of_package, more)?;
    let package_name = match (more.save_package, &more.package_name) {
        (false, None) => None,
        // Undocumented: how a package is called that nobody named.
        (_, name) => {
            caller.need("add-pkg")?;
            let name = resellers::new_package_name(caller, name.as_deref().unwrap_or(user));
            validate::package(&name).map_err(Failure::Rejected)?;
            if state.packages.contains_key(&name) {
                return reject(format!("A package with the name “{name}” exists already."));
            }
            resellers::may_choose(state, caller, limits, None, resellers::For::Package)?;
            Some(name)
        }
    };
    let mut enhancements = BTreeSet::new();
    for name in &more.enhancements {
        enhancements.insert(known(state, name)?);
    }
    may_assign(p, caller, user, &BTreeSet::new(), &enhancements)?;
    Ok(Chosen { home, uid: more.uid, ip, package_name, enhancements })
}

/// Documented: nobody gets more than the server's own number.
pub(crate) fn check_team(new: &Limits, old: &Limits) -> Result<(), Failure> {
    let most = Limits::default().team_users;
    if new.team_users > most && new.team_users > old.team_users {
        return reject(format!("An account can have up to {most} team users."));
    }
    Ok(())
}

/// Whether an address is not the account's alone.
pub(crate) fn shares_address(state: &crate::store::State, user: &str, ip: &str) -> bool {
    ip == state.shared_ip
        || !resellers::with_address(state, ip).is_empty()
        || state.accounts.iter().any(|(other, a)| other != user && a.ip == ip)
}

fn address<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    owner: &str,
    limits: &Limits,
    of_package: &Limits,
    more: &More,
) -> Result<String, Failure> {
    let state = &p.store.state;
    let main = resellers::main_address(state, owner);
    let taken = |ip: &str| state.accounts.values().any(|a| a.ip == ip);
    let may_give = |ip: &str| caller.is_administrator() || ip == main || resellers::may_give(state, &caller.user, ip);
    if let Some(ip) = &more.ip {
        if !crate::server::gives(state, ip) || !may_give(ip) {
            return reject(format!("{} is not an address that you can give to accounts.", ip.escape_debug()));
        }
        if limits.dedicated_ip && taken(ip) {
            return reject(format!("Another account has the address {ip}, so it cannot be this one's alone."));
        }
        return Ok(ip.clone());
    }
    if limits.dedicated_ip {
        let shared = |ip: &String| *ip == state.shared_ip || !resellers::with_address(state, ip).is_empty();
        let own = crate::server::all_given(state).into_iter().find(|ip| !shared(ip) && !taken(ip) && may_give(ip));
        if let Some(ip) = own {
            return Ok(ip);
        }
        if !of_package.dedicated_ip {
            return reject("This server has no free address for the account.");
        }
        // As with packages that ask for more than there is, the account gets the shared one, and the answer says so.
    }
    Ok(main)
}

// ---- package extensions ----

/// What of the extensions changed must exist, in the form that the extension describes.
pub(crate) fn check_extensions<S: system::System>(p: &Inner<S>, new: &Limits, old: &Limits) -> Result<(), Failure> {
    if new.extensions == old.extensions {
        return Ok(());
    }
    let known = p.system.package_extensions().map_err(internal("read the package extensions"))?;
    for (name, settings) in &new.extensions {
        if old.extensions.get(name) == Some(settings) {
            continue;
        }
        let Some(extension) = known.get(name) else {
            return reject(format!("There is no package extension named “{}”.", name.escape_debug()));
        };
        let same = settings.len() == extension.defaults.len();
        if !same || !settings.iter().all(|(k, v)| extension.defaults.contains_key(k) && variable(k, v)) {
            return reject(format!("The settings of the package extension “{name}” are not valid."));
        }
    }
    Ok(())
}

/// For limits that come from another server. Returns the names of extensions that are left out.
pub(crate) fn drop_unknown_extensions<S: system::System>(p: &Inner<S>, limits: &mut Limits) -> Vec<String> {
    let one = |name: &String| {
        let mut alone = Limits::default();
        alone.extensions.extend(limits.extensions.get_key_value(name).map(|(n, s)| (n.clone(), s.clone())));
        check_extensions(p, &alone, &Limits::default()).is_err()
    };
    let gone: Vec<String> = limits.extensions.keys().filter(|n| one(n)).cloned().collect();
    limits.extensions.retain(|name, _| !gone.contains(name));
    gone
}

/// The extensions of an account after its package changed. It keeps values that were changed for it alone.
pub(crate) fn merged_extensions(
    account: &Limits,
    old: &Limits,
    new: &Limits,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = account.extensions.clone();
    out.retain(|name, _| new.extensions.contains_key(name) || !old.extensions.contains_key(name));
    for (name, settings) in &new.extensions {
        let before = old.extensions.get(name);
        let mine = out.entry(name.clone()).or_default();
        mine.retain(|key, _| settings.contains_key(key));
        for (key, value) in settings {
            if before.and_then(|b| b.get(key)) != Some(value) || !mine.contains_key(key) {
                mine.insert(key.clone(), value.clone());
            }
        }
    }
    out
}

// ---- account enhancements ----

fn check_enhancement(name: &str, id: &str) -> Result<(), Failure> {
    let good = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
    if name.trim() != name || name.is_empty() {
        return reject("The enhancement needs a name without spaces around it.");
    }
    validate::line("name", name, 100).map_err(Failure::Rejected)?;
    if !(1..=100).contains(&id.len()) || !id.bytes().all(good) {
        return reject("The id of an enhancement has up to 100 letters, digits, dots, hyphens and underscores.");
    }
    Ok(())
}

fn known(state: &crate::store::State, name: &str) -> Result<String, Failure> {
    if state.account_part.enhancements.contains_key(name) {
        return Ok(name.into());
    }
    reject(format!("There is no account enhancement named “{}”.", name.escape_debug()))
}

/// Whether the caller may change the account's enhancements from `old` to `new`.
fn may_assign<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    user: &str,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
) -> Result<(), Failure> {
    if old == new {
        return Ok(());
    }
    caller.need("assign-root-account-enhancements")?;
    let state = &p.store.state;
    let part = &state.account_part;
    let Some(most) = part.enhancement_limits.get(&caller.user).filter(|_| !caller.is_administrator()) else {
        return Ok(());
    };
    let has =
        |names: &BTreeSet<String>, id: &str| names.iter().any(|n| part.enhancements.get(n).is_some_and(|e| e.id == id));
    for id in new.difference(old).filter_map(|n| part.enhancements.get(n)).map(|e| &e.id) {
        let Some(most) = most.get(id).filter(|_| !has(old, id)) else { continue };
        let owned = part
            .assigned
            .iter()
            .filter(|(u, _)| *u != user && state.accounts.get(*u).is_some_and(|a| a.owner == caller.user));
        if owned.filter(|(_, names)| has(names, id)).count() as u64 >= *most {
            return reject(format!("You can give the enhancement “{id}” to at most {most} accounts."));
        }
    }
    Ok(())
}

fn assign<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: String,
    change: impl FnOnce(&mut BTreeSet<String>) -> Result<(), Failure>,
) -> Result<Reply, Failure> {
    p.account(&account)?;
    caller.need("assign-root-account-enhancements")?;
    let old = p.store.state.account_part.assigned.get(&account).cloned().unwrap_or_default();
    let mut new = old.clone();
    change(&mut new)?;
    for name in new.difference(&old) {
        known(&p.store.state, name)?;
    }
    may_assign(p, caller, &account, &old, &new)?;
    p.save(|s| {
        s.account_part.assigned.insert(account, new);
        s.account_part.assigned.retain(|_, names| !names.is_empty());
    })?;
    Ok(Reply::Done)
}

fn list<'a>(state: &crate::store::State, names: impl Iterator<Item = &'a String>) -> Reply {
    let all = &state.account_part.enhancements;
    let one = |name: &String| Some(Enhancement { name: name.clone(), id: all.get(name)?.id.clone() });
    Reply::Enhancements(names.filter_map(one).collect())
}

// ---- forced password changes ----

/// Until the password is changed, a sign-in with it is good for nothing else. An administrator
/// who opened the account, and programs with a token, do not know the password and go on.
pub(crate) fn gate<S>(inner: &Inner<S>, caller: &Caller, op: &AnyOp) -> Result<(), Failure> {
    tools::demo_gate(inner, caller, op)?;
    let must = &inner.store.state.account_part.must_change;
    // A team user and a mailbox have passwords of their own.
    let owner = caller.member.is_none() && caller.mailbox.is_none() && must.contains(&caller.user);
    if !owner || !session::by_password(inner, caller) {
        return Ok(());
    }
    use sessions::Op as Of;
    let open = matches!(
        op,
        AnyOp::ServerInfo
            | AnyOp::Privileges
            | AnyOp::Session(
                Of::SignIn | Of::SignOut | Of::WhoAmI | Of::Account { .. } | Of::ChangePassword { .. } | Of::HasWebmail
            )
            | AnyOp::Features(features::Op::OfAccount { .. })
            | AnyOp::People(panelkeel_proto::people::Op::Me)
            | AnyOp::Plugins(plugins::Op::Menu)
            // Around the functions. What they stand around comes here on its own.
            | AnyOp::Hooks(hooks::Op::Before(_) | hooks::Op::After { .. })
            | AnyOp::Accounts(Op::BrandFor { .. })
            | AnyOp::Security(panelkeel_proto::security::Op::Strength(_))
    );
    if open { Ok(()) } else { reject("Choose a new password first. The administrator asks for it.") }
}

/// Runs whenever the password of an account was changed.
pub(crate) fn password_changed<S>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.store.state.account_part.must_change.contains(user) {
        p.store.update(|s| s.account_part.must_change.remove(user))?;
    }
    Ok(())
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| {
        let part = &mut s.account_part;
        part.assigned.remove(user);
        part.must_change.remove(user);
        part.demos.remove(user);
        part.former.retain(|_, now| now != user);
        part.named.remove(user);
        // Those of a reseller.
        part.enhancement_limits.remove(user);
        part.brands.remove(user);
        part.contacts.remove(user);
        part.news.remove(user);
        part.saved.remove(user);
        part.notices.remove(user);
    })?;
    p.system.write_news(user, "")?;
    p.system.remove_notices(user)
}

// ---- tokens ----

/// Addresses and ranges as a caller writes them.
pub(crate) fn addresses(given: &[String]) -> Result<Vec<ipnet::IpNet>, Failure> {
    given
        .iter()
        .map(|t| t.parse().or_else(|_| t.parse::<IpAddr>().map(ipnet::IpNet::from)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Failure::Rejected("An allowed address is not a valid IP address or range.".into()))
}

/// Checks privileges and expiry of a token for the caller.
pub(crate) fn check_token(caller: &Caller, acls: &BTreeSet<String>, expires_at: Option<i64>) -> Result<(), Failure> {
    if let Some(unknown) = acls.iter().find(|a| !ACLS.contains(&a.as_str())) {
        return reject(format!("There is no privilege named “{}”.", unknown.escape_debug()));
    }
    if let Some(more) = acls.iter().find(|a| !caller.has(a)) {
        return Err(Failure::MissingPrivilege(more.clone()));
    }
    if expires_at.is_some_and(|e| e <= now()) {
        return reject("The expiry time is in the past.");
    }
    Ok(())
}

// ---- saved preferences ----

/// For everything that one user saved, in bytes.
const MOST_SAVED: usize = 256 * 1024;

fn check_store(name: &str) -> Result<(), Failure> {
    let good = |b: u8| b.is_ascii_alphanumeric() || b"_-./ ".contains(&b);
    if (1..=128).contains(&name.len()) && name.bytes().all(good) {
        return Ok(());
    }
    reject("The name of the store can have up to 128 letters, digits, dots, hyphens and underscores.")
}

fn save<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    store: String,
    values: BTreeMap<String, Value>,
) -> Result<Reply, Failure> {
    check_store(&store)?;
    if values.keys().any(|k| k.is_empty() || k.len() > 256 || k.chars().any(char::is_control)) {
        return reject("The name of a value can have up to 256 characters.");
    }
    let mut mine = p.store.state.account_part.saved.get(&caller.user).cloned().unwrap_or_default();
    mine.entry(store.clone()).or_default().extend(values);
    if serde_json::to_vec(&mine).map_or(usize::MAX, |t| t.len()) > MOST_SAVED {
        return reject("This is more than one user can save here.");
    }
    let all = mine[&store].clone();
    p.save(|s| drop(s.account_part.saved.insert(caller.user.clone(), mine)))?;
    Ok(Reply::Saved(all))
}

// ---- numbers ----

fn free_number<S: system::System>(
    p: &mut Inner<S>,
    number: u32,
    check_exists: bool,
    check_files: bool,
    protect_system: bool,
) -> Result<Reply, Failure> {
    let state = &p.store.state;
    if number < system::MIN_UID {
        return reject(if protect_system {
            format!("The number {number} belongs to the system.")
        } else {
            // Accounts never get these.
            format!("The number {number} belongs to the system, so it is not in the list.")
        });
    }
    if state.accounts.values().any(|a| a.uid == number) {
        return reject(format!("An account has the number {number}, so it cannot be released."));
    }
    let in_use = p.system.unused_uid(number - 1).map_err(internal("look up the number"))? != number;
    if in_use && check_exists {
        return reject(format!("A user or group of this server has the number {number}."));
    }
    if number > state.last_uid || state.account_part.free_uids.contains(&number) {
        return reject(format!("The number {number} is not in the list."));
    }
    if check_files && p.system.quota_problem().is_none() {
        // An error means that nothing is known about this number.
        let (bytes, files) = p.system.quota_usage(number).unwrap_or_default();
        if bytes > 0 || files > 0 {
            return reject(format!("There are still files that belong to the number {number}."));
        }
    }
    p.save(|s| _ = s.account_part.free_uids.insert(number))?;
    Ok(Reply::Done)
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        // Whoever may give them to accounts must know them.
        Op::Enhancements => {
            if !caller.has("create-acct") && !caller.has("edit-account") {
                caller.need("assign-root-account-enhancements")?;
            }
            let state = &p.store.state;
            Ok(list(state, state.account_part.enhancements.keys()))
        }
        Op::AddEnhancement { name, id } => {
            check_enhancement(&name, &id)?;
            if p.store.state.account_part.enhancements.contains_key(&name) {
                return reject("An account enhancement with this name exists already.");
            }
            p.save(|s| drop(s.account_part.enhancements.insert(name, Kept { id })))?;
            Ok(Reply::Done)
        }
        Op::ChangeEnhancement { name, id } => {
            check_enhancement(&name, &id)?;
            known(&p.store.state, &name)?;
            p.save(|s| drop(s.account_part.enhancements.insert(name, Kept { id })))?;
            Ok(Reply::Done)
        }
        Op::RemoveEnhancement { name } => {
            known(&p.store.state, &name)?;
            // Undocumented: accounts that have it lose it.
            p.save(|s| {
                s.account_part.enhancements.remove(&name);
                s.account_part.assigned.values_mut().for_each(|names| _ = names.remove(&name));
                s.account_part.assigned.retain(|_, names| !names.is_empty());
            })?;
            Ok(Reply::Done)
        }
        Op::EnhancementsOf { account } => {
            if caller.user != account {
                caller.need("list-accts")?;
            }
            p.account(&account)?;
            let state = &p.store.state;
            Ok(list(state, state.account_part.assigned.get(&account).into_iter().flatten()))
        }
        Op::Assign { account, name } => assign(p, caller, account, |names| {
            names.insert(name);
            Ok(())
        }),
        Op::Unassign { account, name } => assign(p, caller, account, |names| {
            if names.remove(&name) { Ok(()) } else { reject("The account does not have this enhancement.") }
        }),
        Op::SetEnhancements { account, names } => assign(p, caller, account, |now| {
            *now = names;
            Ok(())
        }),
        Op::EnhancementLimits { reseller } => {
            resellers::check(&p.store.state, &reseller)?;
            let part = &p.store.state.account_part;
            let ids: BTreeSet<&String> = part.enhancements.values().map(|e| &e.id).collect();
            let limits = part.enhancement_limits.get(&reseller);
            Ok(Reply::Limits(ids.into_iter().map(|id| (id.clone(), limits.and_then(|l| l.get(id).copied()))).collect()))
        }
        Op::SetEnhancementLimit { reseller, id, most } => {
            resellers::check(&p.store.state, &reseller)?;
            if !p.store.state.account_part.enhancements.values().any(|e| e.id == id) {
                return reject(format!("There is no account enhancement with the id “{}”.", id.escape_debug()));
            }
            p.save(|s| {
                let limits = s.account_part.enhancement_limits.entry(reseller).or_default();
                match most {
                    Some(most) => drop(limits.insert(id, most)),
                    None => drop(limits.remove(&id)),
                }
            })?;
            Ok(Reply::Done)
        }
        Op::Extensions => {
            if !["add-pkg", "edit-pkg", "list-pkgs", "edit-account"].iter().any(|a| caller.has(a)) {
                caller.need("list-pkgs")?;
            }
            let all = p.system.package_extensions().map_err(internal("read the package extensions"))?;
            Ok(Reply::Extensions(all))
        }
        Op::MustChange => {
            caller.need("passwd")?;
            let all = &p.store.state.account_part.must_change;
            Ok(Reply::Names(all.iter().filter(|u| caller.manages(u)).cloned().collect()))
        }
        Op::SetMustChange { account, must } => {
            caller.need("passwd")?;
            p.account(&account)?;
            p.save(|s| {
                let all = &mut s.account_part.must_change;
                if must {
                    all.insert(account)
                } else {
                    all.remove(&account)
                };
            })?;
            Ok(Reply::Done)
        }
        Op::UpdateToken { name, new_name, acls, expires_at, allowed_ips } => {
            caller.need("manage-api-tokens")?;
            check_token(caller, &acls, expires_at)?;
            let mine = p.store.state.tokens.get(&caller.user);
            let Some(old) = mine.and_then(|t| t.get(&name)) else {
                return reject(format!("There is no token named “{}”.", name.escape_debug()));
            };
            let new_name = new_name.unwrap_or_else(|| name.clone());
            validate::token_name(&new_name).map_err(Failure::Rejected)?;
            if new_name != name && mine.is_some_and(|t| t.contains_key(&new_name)) {
                return reject("A token with this name already exists.");
            }
            let token = Token {
                acls: if acls.is_empty() { caller.acls.clone() } else { acls },
                expires_at,
                allowed_ips: addresses(&allowed_ips)?,
                ..old.clone()
            };
            let info = crate::token_info(&new_name, &token);
            p.save(|s| {
                let mine = s.tokens.entry(caller.user.clone()).or_default();
                mine.remove(&name);
                mine.insert(new_name, token);
            })?;
            Ok(Reply::Token(Some(info)))
        }
        Op::FindToken { token } => {
            caller.need("manage-api-tokens")?;
            let wanted = hash(&token.0);
            let mut mine = p.store.state.tokens.get(&caller.user).into_iter().flatten();
            let found = mine.find(|(_, t)| t.hash == wanted);
            Ok(Reply::Token(found.map(|(name, t)| crate::token_info(name, t))))
        }
        Op::Saved { store } => {
            check_store(&store)?;
            let mine = p.store.state.account_part.saved.get(&caller.user).and_then(|all| all.get(&store));
            Ok(Reply::Saved(mine.cloned().unwrap_or_default()))
        }
        Op::Save { store, values } => save(p, caller, store, values),
        Op::FreeNumber { number, check_exists, check_files, protect_system } => {
            free_number(p, number, check_exists, check_files, protect_system)
        }
        Op::HomeRoots => moving::roots(p).map(Reply::HomeRoots),
        Op::Rename { account, user, domain, databases } => {
            // The folders with the messages have the old names.
            crate::nodes::mail_is_here(p, &account, "the account gets other names")?;
            renaming::run(p, caller, account, user, domain, databases)
        }
        Op::HasDatabaseFile { account } => {
            caller.need("acct-summary")?;
            let a = p.account(&account)?.clone();
            let file = p.system.own_tail(&a.home, a.uid, ".my.cnf", 1000).map_err(internal("look for the file"))?;
            // Undocumented what makes it valid: a section that database programs read.
            let valid = |l: &String| matches!(l.trim(), "[client]" | "[mysql]" | "[mysqladmin]" | "[mysqldump]");
            Ok(Reply::Yes(file.is_some_and(|t| t.lines.iter().any(valid))))
        }
        // Handled without the lock.
        Op::Move { .. } | Op::Log { .. } | Op::WriteTo { .. } => Err(Failure::AccessDenied),
        Op::Notices | Op::SetNotice { .. } => notices::run(p, caller, op),
        Op::Demos
        | Op::SetDemo { .. }
        | Op::OverTraffic
        | Op::ReopenWebsites
        | Op::LogRetention
        | Op::SetRootPassword { .. } => tools::run(p, caller, op),
        op => branding::run(p, caller, op),
    }
}

#[cfg(test)]
mod tests;
