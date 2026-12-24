//! Resellers: who they are, what they may give away, and which packages they
//! use. Which accounts they reach is in `access`.

use crate::access::Reach;
use crate::session::How;
use crate::settings::{Key, KeyKind, Values};
use crate::{ACLS, Caller, Inner, features, internal, reject, server, stats, store, system, validate};
use panelkeel_proto::{self as proto, Failure, resellers::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;

/// Our own privilege, for a token of root that sells reseller accounts and must not have "all". It
/// makes accounts resellers, limits them, and gives them a list of privileges that an administrator
/// saved. It neither writes such lists nor reaches a reseller that has "all".
pub(crate) const ACL: &str = "panelkeel-resellers";

/// What a new reseller gets, from the public chart.
const INITIAL: &[&str] = &[
    "acct-summary",
    "basic-system-info",
    "basic-whm-functions",
    "connected-applications",
    "cors-proxy-get",
    "cpanel-api",
    "cpanel-integration",
    "create-user-session",
    "digest-auth",
    "generate-email-config",
    "list-pkgs",
    "manage-api-tokens",
    "manage-dns-records",
    "manage-oidc",
    "manage-styles",
    "mysql-info",
    "ns-config",
    "public-contact",
    "ssl-info",
    "track-email",
];

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    all: BTreeMap<String, Stored>,
    /// Named sets of privileges.
    lists: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    acls: BTreeSet<String>,
    limits: Limits,
    packages: BTreeMap<String, PackageRule>,
    name_servers: Vec<String>,
    addresses: Option<Vec<String>>,
    main_address: Option<String>,
}

/// For the programs of plugins, which look up here what a reseller may do. Documented: a line
/// `user:privilege,privilege` for each.
const FILE: &str = "/var/cpanel/resellers";

pub trait System {
    fn write_resellers(&mut self, text: &str) -> io::Result<()>;
}

impl System for system::Linux {
    fn write_resellers(&mut self, text: &str) -> io::Result<()> {
        let file = std::path::Path::new(FILE);
        let folder = file.with_file_name("");
        fs::create_dir_all(&folder)?;
        let folder = panelkeel_runner::trusted(&folder)?;
        let new = folder.join(".resellers.new");
        let _ = fs::remove_file(&new);
        // Undocumented: the mode. The programs that need it run as root.
        let mut to = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
        to.write_all(text.as_bytes())?;
        to.sync_all()?;
        fs::rename(new, folder.join("resellers"))
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub file: String,
}

impl System for crate::FakeSystem {
    fn write_resellers(&mut self, text: &str) -> io::Result<()> {
        self.resellers.file = text.into();
        Ok(())
    }
}

fn publish<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    let line = |(user, acls): (&str, &BTreeSet<String>)| {
        format!("{user}:{}\n", acls.iter().map(String::as_str).collect::<Vec<_>>().join(","))
    };
    let text: String = privileges(&p.store.state).map(line).collect();
    p.system.write_resellers(&text)
}

impl<S: system::System> crate::Panel<S> {
    /// At the start, because the file may be missing or older than the state.
    pub fn publish_resellers(&self) {
        if let Err(e) = publish(&mut self.lock()) {
            panelkeel_log::error!("could not write {FILE} for plugins: {e}");
        }
    }
}

pub(crate) fn own_name_servers(state: &store::State) -> impl Iterator<Item = &String> {
    state.resellers.all.values().flat_map(|r| &r.name_servers)
}

pub(crate) fn is_reseller(state: &store::State, user: &str) -> bool {
    state.resellers.all.contains_key(user)
}

/// Every reseller with its privileges, for files that other programs read.
#[allow(dead_code, reason = "the part for plugins writes such a file")]
pub(crate) fn privileges(state: &store::State) -> impl Iterator<Item = (&str, &BTreeSet<String>)> {
    state.resellers.all.iter().map(|(user, r)| (user.as_str(), &r.acls))
}

/// Whether the user can sign in to server management.
pub(crate) fn is_active(state: &store::State, user: &str) -> bool {
    is_reseller(state, user)
        && state.accounts.get(user).is_some_and(|a| a.uid >= system::MIN_UID && a.suspension.is_none())
}

/// Whether the account is as powerful as root.
pub(crate) fn has_everything(state: &store::State, user: &str) -> bool {
    state.resellers.all.get(user).is_some_and(|r| r.acls.contains("all"))
}

fn both(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    match (a.contains("all"), b.contains("all")) {
        (true, _) => b.clone(),
        (_, true) => a.clone(),
        _ => a & b,
    }
}

/// Somebody in server management, with what they may do at this moment. A
/// token never gives more than its user has.
pub(crate) fn caller(state: &store::State, user: &str, token: Option<&BTreeSet<String>>, how: How) -> Option<Caller> {
    let reach = reach(state, user)?;
    let everything = ["all".to_owned()].into();
    let mine = state.resellers.all.get(user).map_or(&everything, |r| &r.acls);
    let acls = token.map_or_else(|| mine.clone(), |t| both(t, mine));
    Some(Caller { user: user.into(), acls, how, reach, member: None, mailbox: None, program: false })
}

/// Nothing for users who cannot use server management at this moment.
pub(crate) fn reach(state: &store::State, user: &str) -> Option<Reach> {
    if user == "root" {
        return Some(Reach::Everything);
    }
    let reseller = state.resellers.all.get(user).filter(|_| is_active(state, user))?;
    if reseller.acls.contains("all") {
        return Some(Reach::Everything);
    }
    // Not another reseller's own account: it may hold more privileges.
    let mine = |name: &str, a: &store::Account| a.owner == user && (name == user || !is_reseller(state, name));
    let mine = state.accounts.iter().filter(|(name, a)| mine(name, a));
    Some(Reach::Accounts(mine.map(|(name, _)| name.clone()).collect()))
}

/// The name servers for the zones of an account: its reseller's, or else the server's.
pub(crate) fn name_servers(state: &store::State, user: &str) -> Vec<String> {
    let boss =
        if is_reseller(state, user) { user } else { state.accounts.get(user).map_or(user, |a| a.owner.as_str()) };
    match state.resellers.all.get(boss) {
        Some(r) if !r.name_servers.is_empty() => r.name_servers.clone(),
        _ => state.dns.nameservers.iter().filter(|n| !n.is_empty()).cloned().collect(),
    }
}

/// The address for the new accounts of this owner.
pub(crate) fn main_address(state: &store::State, owner: &str) -> String {
    own_main_address(state, owner).unwrap_or_else(|| state.shared_ip.clone())
}

pub(crate) fn own_main_address(state: &store::State, owner: &str) -> Option<String> {
    state.resellers.all.get(owner).and_then(|r| r.main_address.clone())
}

/// Whether a reseller may give this address to accounts.
pub(crate) fn may_give(state: &store::State, reseller: &str, address: &str) -> bool {
    let Some(r) = state.resellers.all.get(reseller) else { return false };
    // Without a list, every address of the server.
    r.addresses.as_ref().is_none_or(|all| all.iter().any(|a| a == address))
}

pub(crate) fn check(state: &store::State, user: &str) -> Result<(), Failure> {
    if is_reseller(state, user) { Ok(()) } else { reject("This user is not a reseller.") }
}

/// Every address that resellers hold, the main ones and the ones they may give.
pub(crate) fn all_addresses(state: &store::State) -> Vec<String> {
    state
        .resellers
        .all
        .values()
        .flat_map(|r| r.main_address.iter().chain(r.addresses.iter().flatten()).cloned())
        .collect()
}

/// Who has this address as the main one, or among those it may give.
pub(crate) fn with_address(state: &store::State, address: &str) -> Vec<String> {
    let has = |r: &Stored| r.main_address.iter().chain(r.addresses.iter().flatten()).any(|a| a == address);
    state.resellers.all.iter().filter(|(_, r)| has(r)).map(|(user, _)| user.clone()).collect()
}

/// An address of the server is known by another one from outside.
pub(crate) fn readdress(state: &mut store::State, old: &str, new: &str) {
    for r in state.resellers.all.values_mut() {
        for a in r.main_address.iter_mut().chain(r.addresses.iter_mut().flatten()).filter(|a| *a == old) {
            *a = new.into();
        }
    }
}

// ---- packages ----

fn has_prefix(user: &str, package: &str) -> bool {
    package.strip_prefix(user).is_some_and(|n| n.starts_with('_'))
}

/// Documented: a reseller uses the packages with its own name in front, and
/// those without any "_" if it has "viewglobalpackages". Undocumented: with
/// limits by package, the reseller's own ones stay usable unless they are refused.
pub(crate) fn sees_package(state: &store::State, caller: &Caller, name: &str) -> bool {
    if caller.is_administrator() {
        return true;
    }
    let Some(r) = state.resellers.all.get(&caller.user) else { return false };
    let rule = r.packages.get(name).filter(|_| r.limits.by_package);
    match (has_prefix(&caller.user, name), rule) {
        (_, Some(rule)) => rule.allowed,
        (true, None) => true,
        (false, None) => !r.limits.by_package && !name.contains('_') && caller.has("viewglobalpackages"),
    }
}

/// The complete name of a package that the caller may use. A reseller may leave out its prefix.
pub(crate) fn find_package(state: &store::State, caller: &Caller, name: &str) -> Result<String, Failure> {
    let usable = |n: &String| state.packages.contains_key(n) && sees_package(state, caller, n);
    let with_prefix = format!("{}_{name}", caller.user);
    [name.to_owned(), with_prefix]
        .into_iter()
        .find(usable)
        .ok_or_else(|| Failure::Rejected(format!("There is no package named “{}”.", name.escape_debug())))
}

/// The name for a package that the caller makes.
pub(crate) fn new_package_name(caller: &Caller, name: &str) -> String {
    if caller.is_administrator() || has_prefix(&caller.user, name) {
        name.into()
    } else {
        format!("{}_{name}", caller.user)
    }
}

/// For changes of a package: a reseller changes only its own.
pub(crate) fn own_package(state: &store::State, caller: &Caller, name: &str) -> Result<String, Failure> {
    let name = find_package(state, caller, name)?;
    if !caller.is_administrator() && !has_prefix(&caller.user, &name) {
        return reject("Only an administrator can change this package.");
    }
    Ok(name)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum For {
    Package,
    /// Chosen one by one for an account.
    Account,
    /// For an account, from a package that was allowed already.
    AccountByPackage,
}

// Documented for whoever may not make packages without these limits.
const PACKAGE_QUOTA: Key = Key::main("default_pkg_quota", KeyKind::Number(1, 4 << 30), "10240", "packages");
const PACKAGE_TRAFFIC: Key = Key::main("default_pkg_bwlimit", KeyKind::Number(1, 4 << 30), "1048576", "packages");
const PACKAGE_MAILBOX: Key =
    Key::main("default_pkg_max_emailacct_quota", KeyKind::Number(1, 4 << 30), "1024", "packages");
pub const SETTINGS: &[Key] = &[PACKAGE_QUOTA, PACKAGE_TRAFFIC, PACKAGE_MAILBOX];

/// For the function that makes a package: only it knows what the caller left out.
pub(crate) fn for_packages(v: &Values) -> panelkeel_proto::settings::Reply {
    panelkeel_proto::settings::Reply::ForPackages {
        quota: v.number(&PACKAGE_QUOTA),
        bandwidth: v.number(&PACKAGE_TRAFFIC),
        mailbox: v.number(&PACKAGE_MAILBOX),
    }
}

/// Whether the caller may choose these limits. What does not change may stay.
/// Undocumented: the privileges for packages also count for changes of an account.
pub(crate) fn may_choose(
    state: &store::State,
    caller: &Caller,
    new: &proto::Limits,
    old: Option<&proto::Limits>,
    what: For,
) -> Result<(), Failure> {
    if caller.is_administrator() {
        return if what == For::AccountByPackage || old.is_some_and(|o| o.feature_list == new.feature_list) {
            Ok(())
        } else {
            features::may_assign(state, caller, &new.feature_list)
        };
    }
    let chosen = |of: fn(&proto::Limits) -> proto::Limit| old.is_none_or(|o| of(o) != of(new)).then(|| of(new));
    let unlimited = |of| chosen(of) == Some(None);
    let needs = |acl: &str, yes: bool| if yes { caller.need(acl) } else { Ok(()) };
    let shell = new.shell && old.is_none_or(|o| !o.shell);
    if what == For::AccountByPackage {
        return needs("allow-shell", shell);
    }
    needs(if what == For::Package { "add-pkg-shell" } else { "allow-shell" }, shell)?;
    needs("allow-unlimited-disk-pkgs", unlimited(|l| l.quota_mb))?;
    needs("allow-unlimited-bw-pkgs", unlimited(|l| l.bandwidth_mb))?;
    let others: [fn(&proto::Limits) -> proto::Limit; 8] = [
        |l| l.addon_domains,
        |l| l.parked_domains,
        |l| l.subdomains,
        |l| l.email_accounts,
        |l| l.mailbox_quota_mb,
        |l| l.mailing_lists,
        |l| l.databases,
        |l| l.ftp_accounts,
    ];
    needs("allow-unlimited-pkgs", others.into_iter().any(unlimited))?;
    let default = proto::Limits::default();
    let special = |of: fn(&proto::Limits) -> proto::Limit| chosen(of).is_some_and(|v| v != of(&default));
    needs("allow-emaillimits-pkgs", special(|l| l.email_per_hour) || special(|l| l.defer_fail_percentage))?;
    needs("allow-addoncreate", special(|l| l.addon_domains))?;
    needs("allow-parkedcreate", special(|l| l.parked_domains))?;
    needs("add-pkg-ip", new.dedicated_ip && old.is_none_or(|o| !o.dedicated_ip))?;
    if old.is_none_or(|o| o.feature_list != new.feature_list) {
        features::may_assign(state, caller, &new.feature_list)?;
    }
    Ok(())
}

// ---- limits ----

/// What counts of an account.
pub(crate) struct Promise {
    pub user: String,
    pub package: String,
    pub disk_mb: proto::Limit,
    pub bandwidth_mb: proto::Limit,
}

impl Promise {
    pub(crate) fn new(user: &str, package: &str, limits: &proto::Limits) -> Self {
        Self { user: user.into(), package: package.into(), disk_mb: limits.quota_mb, bandwidth_mb: limits.bandwidth_mb }
    }
}

/// Whether a reseller stays within its limits when these accounts are added or
/// changed. What was over a limit before may stay or shrink.
pub(crate) fn within_limits<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    changed: Vec<Promise>,
) -> Result<(), Failure> {
    let state = &p.store.state;
    let Some(r) = state.resellers.all.get(&caller.user).filter(|_| !caller.is_administrator()) else { return Ok(()) };
    let limits = r.limits.clone();
    let owned = state.accounts.iter().filter(|(_, a)| a.owner == caller.user);
    let before: BTreeMap<String, Promise> =
        owned.map(|(u, a)| (u.clone(), Promise::new(u, &a.package, &a.limits))).collect();
    let mut after: BTreeMap<&str, &Promise> = before.iter().map(|(u, a)| (u.as_str(), a)).collect();
    after.extend(changed.iter().map(|c| (c.user.as_str(), c)));

    if after.len() > before.len() && limits.accounts.is_some_and(|most| after.len() as u64 > most) {
        return reject("You have reached the highest number of accounts that you may have.");
    }
    if limits.by_package && limits.package_numbers {
        for name in changed.iter().map(|c| &c.package) {
            let Some(most) = r.packages.get(name).and_then(|rule| rule.most) else { continue };
            let then = before.values().filter(|a| a.package == *name).count();
            let now = after.values().filter(|a| a.package == *name).count();
            if now > then && now as u64 > most {
                return reject(format!("You have reached the highest number of accounts with the package “{name}”."));
            }
        }
    }
    let Some(resources) = limits.resources else { return Ok(()) };
    for c in &changed {
        let old = before.get(&c.user);
        let opened = |new: proto::Limit, old: Option<proto::Limit>| new.is_none() && old != Some(None);
        if opened(c.disk_mb, old.map(|o| o.disk_mb)) || opened(c.bandwidth_mb, old.map(|o| o.bandwidth_mb)) {
            return reject("Your own space and traffic are limited, so an account cannot have them without a limit.");
        }
    }
    let total = |all: &mut dyn Iterator<Item = &Promise>, of: fn(&Promise) -> proto::Limit| {
        all.filter_map(of).fold(0_u64, u64::saturating_add)
    };
    let grows = |of: fn(&Promise) -> proto::Limit| {
        let (then, now) = (total(&mut before.values(), of), total(&mut after.values().copied(), of));
        (now > then).then_some(now)
    };
    let (disk, bandwidth) = (grows(|a| a.disk_mb), grows(|a| a.bandwidth_mb));
    if disk.is_some_and(|d| !resources.oversell_disk && d > resources.disk_mb) {
        return reject(format!("All your accounts together may have at most {} MB of space.", resources.disk_mb));
    }
    if disk.is_some() && resources.oversell_disk && disk_used(p, before.keys().cloned()) >= resources.disk_mb {
        return reject(format!("Your accounts already use the {} MB of space that you have.", resources.disk_mb));
    }
    if bandwidth.is_some() && resources.oversell_bandwidth {
        let used =
            stats::used_this_month(p, before.keys().cloned()).map_err(internal("read the traffic of your accounts"))?;
        if used >= resources.bandwidth_mb.saturating_mul(1 << 20) {
            return reject(format!(
                "Your accounts already used the {} MB of traffic that you have in this month.",
                resources.bandwidth_mb
            ));
        }
    }
    if bandwidth.is_some_and(|b| !resources.oversell_bandwidth && b > resources.bandwidth_mb) {
        return reject(format!(
            "All your accounts together may have at most {} MB of traffic.",
            resources.bandwidth_mb
        ));
    }
    Ok(())
}

fn disk_used<S: system::System>(p: &mut Inner<S>, users: impl Iterator<Item = String>) -> u64 {
    let state = &p.store.state;
    let accounts: Vec<_> = users.filter_map(|u| state.accounts.get(&u).cloned().map(|a| (u, a))).collect();
    accounts.iter().map(|(u, a)| p.info(u, a).disk_used_mb).sum()
}

// ---- operations ----

fn known<'a>(state: &'a store::State, user: &str) -> Result<&'a Stored, Failure> {
    match state.resellers.all.get(user) {
        Some(r) => Ok(r),
        None => reject(format!("“{}” is not a reseller.", user.escape_debug())),
    }
}

fn check_acls(acls: &BTreeSet<String>) -> Result<(), Failure> {
    if acls.contains(ACL) {
        return reject(format!("Only an administrator's token can have “{ACL}”, not a reseller."));
    }
    match acls.iter().find(|a| !ACLS.contains(&a.as_str())) {
        Some(unknown) => reject(format!("There is no privilege named “{}”.", unknown.escape_debug())),
        None => Ok(()),
    }
}

/// Root, a reseller, or the account itself.
fn check_owner(state: &store::State, user: &str, owner: &str) -> Result<(), Failure> {
    if owner == "root" || owner == user || is_reseller(state, owner) {
        return Ok(());
    }
    reject("The owner must be root, a reseller, or the account itself.")
}

/// Accounts that a reseller owns, without its own.
fn others_of<'a>(state: &'a store::State, user: &'a str) -> impl Iterator<Item = &'a String> {
    state.accounts.iter().filter(move |(u, a)| a.owner == user && *u != user).map(|(u, _)| u)
}

/// A reseller's customers would lose the person who looks after them.
pub(crate) fn may_remove(state: &store::State, user: &str) -> Result<(), Failure> {
    match others_of(state, user).count() {
        0 => Ok(()),
        n => reject(format!("The account owns {n} other accounts. First remove them or give them another owner.")),
    }
}

fn read<S: system::System>(p: &Inner<S>, user: &str) -> Result<Reseller, Failure> {
    let state = &p.store.state;
    let stored = if user == "root" {
        Stored { acls: ["all".to_owned()].into(), ..Stored::default() }
    } else {
        known(state, user)?.clone()
    };
    let owned: Vec<_> = state.accounts.iter().filter(|(_, a)| a.owner == user).collect();
    Ok(Reseller {
        user: user.into(),
        acls: stored.acls,
        limits: stored.limits,
        packages: stored.packages,
        name_servers: stored.name_servers,
        main_address: stored.main_address.unwrap_or_else(|| state.shared_ip.clone()),
        addresses: stored.addresses,
        suspended_accounts: owned.iter().filter(|(_, a)| a.suspension.is_some()).count() as u64,
        accounts: owned.into_iter().map(|(u, _)| u.clone()).collect(),
    })
}

/// The account behind a new reseller must exist and be one of the panel's own.
fn add<S: system::System>(p: &mut Inner<S>, user: &str, own_itself: bool) -> Result<(), Failure> {
    p.account(user)?;
    if is_reseller(&p.store.state, user) {
        return reject("The account is a reseller already.");
    }
    let acls = INITIAL.iter().map(|a| (*a).to_owned()).collect();
    p.save(|s| {
        s.resellers.all.insert(user.into(), Stored { acls, ..Stored::default() });
        if let Some(a) = s.accounts.get_mut(user).filter(|_| own_itself) {
            a.owner = user.into();
        }
    })?;
    publish(p).map_err(internal("tell plugins about the change"))
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> proto::Outcome {
    let change = |p: &mut Inner<S>, user: &str, change: &dyn Fn(&mut Stored)| -> Result<Reply, Failure> {
        known(&p.store.state, user)?;
        p.save(|s| {
            if let Some(r) = s.resellers.all.get_mut(user) {
                change(r);
            }
        })?;
        Ok(Reply::Done)
    };
    // Resellers of resellers do not exist, so whatever changes one is for administrators.
    let needed = match &op {
        Op::Read { user: None } | Op::Owned { .. } => None,
        Op::CreateAccount { owner, reseller: false, .. } if owner.as_ref().is_none_or(|o| *o == caller.user) => None,
        Op::List
        | Op::SavedLists
        | Op::Read { user: Some(_) }
        | Op::Add { own_itself: false, .. }
        | Op::SetLimits { .. }
        | Op::UseList { .. } => Some(ACL),
        _ => Some("all"),
    };
    if let Some(acl) = needed {
        caller.need(acl)?;
    }
    let reply = match op {
        Op::CreateAccount { user, domain, password, contact_email, package, owner, reseller, feature_list, more } => {
            caller.need("create-acct")?;
            let owner = owner.unwrap_or_else(|| caller.user.clone());
            // Its own owner only works if it exists by then.
            if owner != user || !reseller {
                check_owner(&p.store.state, &user, &owner)?;
            }
            let made =
                p.create(caller, owner, user.clone(), &domain, password, contact_email, package, feature_list, *more)?;
            if reseller {
                add(p, &user, false)?;
            }
            return Ok(made);
        }
        Op::SetOwner { user, owner } => {
            p.account(&user)?;
            check_owner(&p.store.state, &user, &owner)?;
            p.save(|s| {
                if let Some(a) = s.accounts.get_mut(&user) {
                    a.owner = owner;
                }
            })?;
            Reply::Done
        }
        Op::List => Reply::Names(p.store.state.resellers.all.keys().cloned().collect()),
        Op::Read { user } => {
            if user.is_none() && !caller.has("acct-summary") && !caller.has(ACL) {
                caller.need("ns-config")?;
            }
            Reply::Reseller(Box::new(read(p, user.as_ref().unwrap_or(&caller.user))?))
        }
        Op::Owned { account } => {
            caller.may_use(&account)?;
            let state = &p.store.state;
            if !is_reseller(state, &account) {
                return reject("This account is not a reseller.");
            }
            let mine = state.accounts.iter().filter(|(u, a)| a.owner == account || **u == account);
            Reply::Owned(mine.map(|(u, a)| (u.clone(), a.domain.clone())).collect())
        }
        Op::Add { user, own_itself } => {
            // Everybody may know its password.
            if p.store.state.account_part.demos.contains(&user) {
                return reject("This is a demo account, so it cannot become a reseller.");
            }
            add(p, &user, own_itself)?;
            Reply::Done
        }
        Op::Remove { user } => {
            known(&p.store.state, &user)?;
            forget(p, &user).map_err(internal("save the change"))?;
            Reply::Done
        }
        Op::SetPrivileges { user, acls } => {
            check_acls(&acls)?;
            let done = change(p, &user, &|r| r.acls = acls.clone())?;
            publish(p).map_err(internal("tell plugins about the change"))?;
            done
        }
        Op::UseList { user, name } => {
            let Some(acls) = p.store.state.resellers.lists.get(&name).cloned() else {
                return reject(format!("There is no list of privileges named “{}”.", name.escape_debug()));
            };
            if acls.contains("all") {
                caller.need("all")?;
            }
            let done = change(p, &user, &|r| r.acls = acls.clone())?;
            publish(p).map_err(internal("tell plugins about the change"))?;
            done
        }
        Op::SetLimits { user, limits } => change(p, &user, &|r| r.limits = limits.clone())?,
        Op::SetPackage { user, package, rule } => {
            p.package(&package)?;
            change(p, &user, &|r| {
                r.packages.insert(package.clone(), rule.clone());
            })?
        }
        Op::SetNameServers { user, names } => {
            let checked = names.iter().map(|n| validate::domain(n.strip_suffix('.').unwrap_or(n)));
            let names = checked.collect::<Result<Vec<_>, _>>().map_err(Failure::Rejected)?;
            if names.len() > 4 || names.iter().collect::<BTreeSet<_>>().len() != names.len() {
                return reject("Give up to four different name servers.");
            }
            change(p, &user, &|r| r.name_servers = names.clone())?
        }
        Op::SetAddresses { user, addresses } => {
            for address in addresses.iter().flatten() {
                check_address(&p.store.state, address)?;
            }
            change(p, &user, &|r| r.addresses = addresses.clone())?
        }
        Op::SetMainAddress { user, address } => {
            check_address(&p.store.state, &address)?;
            change(p, &user, &|r| r.main_address = Some(address.clone()))?
        }
        Op::SavedLists => Reply::Lists(p.store.state.resellers.lists.clone()),
        Op::SaveList { name, acls } => {
            validate::package(&name).map_err(|_| Failure::Rejected("The name of the list is not valid.".into()))?;
            check_acls(&acls)?;
            p.save(|s| {
                s.resellers.lists.insert(name, acls);
            })?;
            Reply::Done
        }
    };
    Ok(proto::Reply::Resellers(reply))
}

fn check_address(state: &store::State, address: &str) -> Result<(), Failure> {
    if server::gives(state, address) {
        return Ok(());
    }
    reject(format!("{} is not an address that this server gives to accounts.", address.escape_debug()))
}

/// Ends the status of a reseller, and everything that came with it.
fn forget<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if is_reseller(&p.store.state, user) || p.store.state.tokens.contains_key(user) {
        p.store.update(|s| {
            s.resellers.all.remove(user);
            s.tokens.remove(user);
        })?;
        crate::session::end_all(p, user);
        publish(p)?;
    }
    Ok(())
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    forget(p, user)
}
