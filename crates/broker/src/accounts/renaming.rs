//! An account gets another main domain, another user name, or both.
//!
//! Many files and services have these names, and nothing can change them all
//! at once. So the account is suspended while it happens, and a journal in
//! the state file says how far it came. A change that is cut off before the
//! state has the new names is undone at the next start. After that, it is
//! finished. The steps can therefore be repeated, and turned around.
//!
//! The old user name stays reserved as long as the account exists: a link
//! leads from its old home directory to the new one, because customers'
//! programs have the old path in their settings. A stranger with that name
//! could otherwise put programs where this account's cron jobs look for them.

mod names;

use super::moving::{is_our_link, root_of, why};
use super::*;
use crate::protection::viruses;
use crate::{
    Panel, apps, backup, cron, db, dns, domains, mail, people, pg, sites, ssl, stats, store, webdisk, webmail,
};
use panelkeel_proto::calendars;
use panelkeel_proto::mail::ARCHIVES;

const REASON: &str = "The account is getting another name.";

/// A user name with the home directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub user: String,
    pub home: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub uid: u32,
    pub from: Place,
    pub to: Place,
    /// Domains with their new names. Empty if the main domain stays.
    pub domains: BTreeMap<String, String>,
}

impl Change {
    fn back(&self) -> Self {
        Self {
            uid: self.uid,
            from: self.to.clone(),
            to: self.from.clone(),
            domains: self.domains.iter().map(|(a, b)| (b.clone(), a.clone())).collect(),
        }
    }

    fn user_changes(&self) -> bool {
        self.from.user != self.to.user
    }
}

/// How far a change came.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    change: Change,
    /// The account was suspended before.
    suspended: bool,
    /// The account had the new user name before, too.
    was_former: bool,
    /// The certificates before.
    certificates: ssl::Storage,
    /// Logins of the web disk before: digests are only good for one name.
    logins: webdisk::Mine,
    /// Since when the account had its user name and its domains.
    named: Option<i64>,
    since: BTreeMap<String, i64>,
    /// The state has the new names.
    saved: bool,
    /// Only databases still have old names.
    pub settled: bool,
    databases: Vec<Database>,
}

impl Journal {
    pub fn is_about(&self, user: &str) -> bool {
        self.change.from.user == user || self.change.to.user == user
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Database {
    /// The profile of the database server that has it. Before there were others, all were on this machine's own.
    #[serde(default = "own_server")]
    server: String,
    postgres: bool,
    is_user: bool,
    from: String,
    to: String,
    /// It may have been cut off in the middle.
    begun: bool,
}

fn own_server() -> String {
    db::OWN_SERVER.into()
}

pub trait System {
    /// Gives the system's user another name and home directory, and takes its old website away. A link stays at the
    /// old place if `link` is set. Repeatable, and the account has no running programs.
    fn rename_user(&mut self, c: &Change, link: bool) -> io::Result<()>;
    /// Files with the user name or a domain in their name. Runs after `rename_user`, and is repeatable.
    /// `logins` are those of the mailboxes and of the account itself, with their new names.
    fn rename_files(&mut self, c: &Change, logins: &[(String, String)]) -> io::Result<()>;
}

/// Folders in the home directory that have the name of a domain.
fn folders_of(domain: &str) -> [String; 4] {
    // Mail, its archives with what the mail server notes about them, and lists of known senders.
    ["mail", ARCHIVES, &format!("{}/.control", ARCHIVES), "etc"].map(|dir| format!("{dir}/{domain}"))
}

/// Renames without ever replacing something. Nothing to do if it was done before.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        done => {
            done?;
            settle(to)
        }
    }
}

/// Waits until the disk knows the names in the folder of `path`. The state is written to the disk at
/// once, and is often on another one: after a power cut it would otherwise name folders that are not there.
fn settle(path: &Path) -> io::Result<()> {
    std::fs::File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
}

/// The ranges of user numbers for containers of one user, as `usermod` wants them.
fn ranges(file: &str, user: &str) -> io::Result<Vec<String>> {
    let text = match std::fs::read_to_string(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        text => text?,
    };
    let range = |l: &str| {
        let (first, count) = l.strip_prefix(user)?.strip_prefix(':')?.split_once(':')?;
        let (first, count): (u64, u64) = (first.parse().ok()?, count.parse().ok()?);
        Some(format!("{first}-{}", first + count.checked_sub(1)?))
    };
    Ok(text.lines().filter_map(range).collect())
}

fn has_group(name: &str) -> io::Result<bool> {
    Ok(std::fs::read_to_string("/etc/group")?.lines().any(|l| l.strip_prefix(name).is_some_and(|r| r.starts_with(':'))))
}

fn move_home(c: &Change, link: bool) -> io::Result<()> {
    let (from, to) = (Path::new(&c.from.home), Path::new(&c.to.home));
    let is_home =
        |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.uid() == c.uid && c.uid != 0);
    if !is_home(to) {
        if !is_home(from) {
            return Err(io::Error::other(format!("{} is not the account's home directory", from.display())));
        }
        if is_our_link(&c.to.home) {
            std::fs::remove_file(to)?;
        }
        rename_new(from, to)?;
    }
    match (link, is_our_link(&c.from.home)) {
        (true, false) => std::os::unix::fs::symlink(to, from)?,
        (false, true) => std::fs::remove_file(from)?,
        _ => {}
    }
    // Also if everything was in place: an earlier attempt may have ended before this.
    settle(from)?;
    settle(to)
}

impl System for system::Linux {
    fn rename_user(&mut self, c: &Change, link: bool) -> io::Result<()> {
        use crate::system::System as _;
        if !c.user_changes() {
            return Ok(());
        }
        if c.uid < system::MIN_UID {
            return Err(io::Error::other("not an account's user"));
        }
        let (from, to) = (c.from.user.as_str(), c.to.user.as_str());
        // First, because PHP-FPM does not start with a pool for a missing user.
        sites::take_down(from)?;
        rename_new(&sites::key_folder(from), &sites::key_folder(to))?;
        if self.user_number(from)? == Some(c.uid) {
            let mut given = Vec::new();
            for (file, take, give) in
                [("/etc/subuid", "--del-subuids", "--add-subuids"), ("/etc/subgid", "--del-subgids", "--add-subgids")]
            {
                for range in ranges(file, from)? {
                    system::run("usermod", [take, &range, "--", from], None)?;
                    given.push((give, range));
                }
            }
            let mut tries = 0;
            loop {
                // A program that has just been told to end keeps `usermod` from working.
                system::kill_all(c.uid);
                match system::run("usermod", ["--login", to, "--home", &c.to.home, "--", from], None) {
                    Err(_) if tries < 10 => std::thread::sleep(std::time::Duration::from_millis(200)),
                    done => break done?,
                }
                tries += 1;
            }
            // Lost if the panel stops exactly here. Only containers of the customer's own would miss them.
            for (give, range) in given {
                system::run("usermod", [give, &range, "--", to], None)?;
            }
        }
        if self.user_number(to)? != Some(c.uid) {
            return Err(io::Error::other(format!("the user {to} does not have the account's number")));
        }
        if has_group(from)? {
            system::run("groupmod", ["--new-name", to, "--", from], None)?;
        }
        move_home(c, link)
    }

    fn rename_files(&mut self, c: &Change, logins: &[(String, String)]) -> io::Result<()> {
        use crate::domains::System as _;
        use crate::session::System as _;
        use crate::webmail::System as _;
        let (from, to) = (c.from.user.as_str(), c.to.user.as_str());
        if c.user_changes() {
            // Debian and its relatives, then the others. Only root and cron can write there.
            for folder in ["/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/cron/tabs"] {
                rename_new(&Path::new(folder).join(from), &Path::new(folder).join(to))?;
            }
            rename_new(&Path::new(mail::SPOOL).join(from), &Path::new(mail::SPOOL).join(to))?;
        }
        let gid = self.group_id(to)?;
        let mut folders: Vec<(String, String)> =
            c.domains.iter().flat_map(|(old, new)| folders_of(old).into_iter().zip(folders_of(new))).collect();
        // Most accounts have no calendars, and some have very many mailboxes.
        if self.has_folder(&c.to.home, c.uid, gid, calendars::DIR)? {
            let changed = logins.iter().filter(|(old, new)| old != new);
            folders.extend(changed.map(|(old, new)| (calendar(old), calendar(new))));
        }
        let mut changed = BTreeSet::new();
        for (old, new) in folders {
            // As the account's user, so links lead only where the customer may go anyway.
            if !self.has_folder(&c.to.home, c.uid, gid, &old)? {
                continue;
            }
            if !domains::as_user(&c.to.home, c.uid, gid, "mv", &["-T", "--", &old, &new])? {
                return Err(io::Error::other(format!("the folder {old} could not become {new}")));
            }
            changed.extend(new.rsplit_once('/').map(|(folder, _)| folder.to_owned()));
        }
        if !changed.is_empty() {
            // For the same reason as in `settle`.
            let folders: Vec<&str> = ["--"].into_iter().chain(changed.iter().map(String::as_str)).collect();
            if !domains::as_user(&c.to.home, c.uid, gid, "sync", &folders)? {
                panelkeel_log::error!("the new names of the mail folders of {to} may not be on the disk yet");
            }
        }
        sites::rename_logs(c.domains.iter())?;
        let store = |(old, new): &(String, String)| (webmail::store_name(from, old), webmail::store_name(to, new));
        self.rename_webmail(&logins.iter().map(store).collect::<Vec<_>>())
    }
}

fn calendar(login: &str) -> String {
    format!("{}/{login}", calendars::DIR)
}

/// What the tests' system does at the next steps.
#[derive(Default)]
pub struct Fake {
    /// Names of home directories that lead to another one.
    pub links: BTreeMap<String, String>,
    /// How many steps are left until the panel "loses its power".
    pub stop_in: std::cell::Cell<Option<u32>>,
    /// How many steps are left until each one fails.
    pub fail_in: std::cell::Cell<Option<u32>>,
}

impl Fake {
    pub fn step(&self) -> io::Result<()> {
        if let Some(n) = self.stop_in.get() {
            assert!(n > 0, "the power is off");
            self.stop_in.set(Some(n - 1));
        }
        match self.fail_in.get() {
            Some(0) => {
                self.fail_in.set(None);
                Err(io::Error::other("told to fail"))
            }
            n => {
                self.fail_in.set(n.map(|n| n - 1));
                Ok(())
            }
        }
    }
}

impl System for FakeSystem {
    fn rename_user(&mut self, c: &Change, link: bool) -> io::Result<()> {
        self.accounts.renaming.step()?;
        if c.user_changes() {
            self.sites.remove(&c.from.user);
            if let Some(u) = self.users.remove(&c.from.user) {
                self.users.insert(c.to.user.clone(), u);
            }
            let links = &mut self.accounts.renaming.links;
            links.remove(&c.to.home);
            links.remove(&c.from.home);
            if link {
                links.insert(c.from.home.clone(), c.to.home.clone());
            }
        }
        Ok(())
    }
    fn rename_files(&mut self, c: &Change, _: &[(String, String)]) -> io::Result<()> {
        self.accounts.renaming.step()?;
        cron::rename(self, &c.from.user, &c.to.user);
        Ok(())
    }
}

/// Everything is checked before anything changes.
fn plan<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: &str,
    user: Option<String>,
    domain: Option<(String, String)>,
    databases: bool,
) -> Result<Journal, Failure> {
    let state = &p.store.state;
    let a = p.account(account)?.clone();
    let user = user.filter(|u| u != account);
    let domain = domain.filter(|(old, new)| old != new);
    if user.is_none() && domain.is_none() {
        return reject("The account has this name already.");
    }
    if state.renaming.is_some() {
        return reject("Another change of an account's name is not finished yet. Try again in a few minutes.");
    }
    if backup::at_work(state, account) || apps::at_work(state, account) || viruses::at_work(state, account) {
        return reject(
            "A backup, a restore, a conversion, a search for viruses or work on an app is running or waiting. Try \
             again when it is finished.",
        );
    }
    // They have the domain, the folder and the database in what they were built with.
    let built = apps::web_applications(state, account);
    if !built.is_empty() {
        return reject(format!(
            "The account has web applications, which cannot follow to a new name yet: {}. Remove them first, and \
             deploy them again afterwards.",
            built.join(", ")
        ));
    }

    // Their users are locked during the change.
    p.servers_answer(account)?;

    let from = Place { user: account.into(), home: a.home.clone() };
    let mut to = from.clone();
    let mut list = Vec::new();
    if let Some(user) = user {
        if resellers::is_reseller(&p.store.state, account) {
            return reject(
                "The account is a reseller. The names of its packages and feature lists begin with its user name, and \
                 other programs, such as those for billing, use them. So its user name cannot be changed.",
            );
        }
        p.check_new_name(&user, Some(account))?;
        to = Place { home: format!("{}/{user}", root_of(&a.home)), user };
        if !p.system.home_is_free(&to.home).map_err(internal("look at the place for the home directory"))? {
            return reject(format!("Something is at {} already.", to.home));
        }
        if databases {
            let entry =
                |(server, from, to, is_user)| Database { server, postgres: false, is_user, from, to, begun: false };
            list.extend(p.names_after(account, &to.user)?.into_iter().map(entry));
            let entry = |(from, to, is_user)| Database {
                server: own_server(),
                postgres: true,
                is_user,
                from,
                to,
                begun: false,
            };
            list.extend(p.pg_names_after(account, &to.user)?.into_iter().map(entry));
        }
    }
    let domains = match &domain {
        None => BTreeMap::new(),
        Some((old, new)) => domain_names(p, caller, account, &a, old, new)?,
    };
    let state = &p.store.state;
    let since = &state.mail.domains_since;
    let change = Change { uid: a.uid, from, to, domains };
    calendars_are_free(p, account, &change)?;
    Ok(Journal {
        suspended: a.suspension.is_some(),
        was_former: state.account_part.former.contains_key(&change.to.user),
        certificates: p.storage(account),
        logins: webdisk::mine(state, account),
        named: state.account_part.named.get(account).copied(),
        since: change.domains.keys().filter_map(|d| Some((d.clone(), *since.get(d)?))).collect(),
        change,
        saved: false,
        settled: false,
        databases: list,
    })
}

fn calendars_are_free<S: system::System>(p: &Inner<S>, account: &str, c: &Change) -> Result<(), Failure> {
    let gid = p.system.group_id(account).map_err(internal("look up the group"))?;
    let has = |folder: &str| {
        p.system.has_folder(&c.from.home, c.uid, gid, folder).map_err(internal("look into the home directory"))
    };
    if !has(calendars::DIR)? {
        return Ok(());
    }
    for old in mail::logins(&p.store.state, account) {
        let folder = calendar(&login(&old, c));
        if folder != calendar(&old) && has(&folder)? {
            return reject(format!("The folder {}/{folder} exists already. Move it away first.", c.from.home));
        }
    }
    Ok(())
}

fn domain_names<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    account: &str,
    a: &store::Account,
    old: &str,
    new: &str,
) -> Result<BTreeMap<String, String>, Failure> {
    let state = &p.store.state;
    // `domains` has the proof of a customer that the name is theirs.
    let by_customer = !caller.is_administrator() && caller.user == account;
    domains::may_add(p, account, new, by_customer)?;
    if !caller.is_administrator() {
        domains::reseller_may_choose(p, account, new)?;
    }
    dns::may_have(p, account, new, if by_customer { domains::By::Customer } else { domains::By::Administrator })?;
    let map = domains::names_after(p, account, old, new)?;
    dns::renamed_zones(p, account, &map)?;

    let hostname = p.system.hostname().to_ascii_lowercase();
    let is_old = |name: &str| name == old || domains::below(name, old);
    if is_old(&hostname) || dns::all_name_servers(state).any(|n| is_old(&n)) {
        return reject(format!(
            "The name of this server or of a name server is part of “{}”, so the domain must stay with its account.",
            old
        ));
    }
    let mail = state.mail.accounts.get(account);
    let list =
        mail.into_iter().flat_map(|m| &m.lists).find(|l| l.rsplit_once('@').is_some_and(|(_, d)| map.contains_key(d)));
    if let Some(list) = list {
        return reject(format!(
            "The mailing list “{list}” is on this domain, and the list server cannot give a list another name. Delete \
             the domain's lists first. Their members can be exported."
        ));
    }
    if let Some(new) = map.values().find(|d| state.mail.redirects.contains_key(*d)) {
        return reject(format!("The mail for “{new}” is passed on to another server. End that first."));
    }
    let gid = p.system.group_id(account).map_err(internal("look up the group"))?;
    for folder in map.values().flat_map(|new| folders_of(new)) {
        let taken = p.system.has_folder(&a.home, a.uid, gid, &folder);
        if taken.map_err(internal("look into the home directory"))? {
            return reject(format!("The folder {}/{folder} exists already. Move it away first.", a.home));
        }
    }
    Ok(map)
}

pub(super) fn run<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: String,
    user: Option<String>,
    domain: Option<String>,
    databases: bool,
) -> Result<Reply, Failure> {
    caller.need("edit-account")?;
    let main = p.account(&account)?.domain.clone();
    let new = domain.map(|d| validate::domain(&d)).transpose().map_err(Failure::Rejected)?;
    let notes = rename(p, caller, &account, user.clone(), new.map(|new| (main, new)), databases)?;
    let user = user.unwrap_or(account);
    let domain = p.account(&user)?.domain.clone();
    Ok(Reply::Renamed { user, domain, notes })
}

/// One domain of the account. Whether the caller may do that was checked before.
pub(crate) fn run_domain<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: &str,
    old: &str,
    new: &str,
) -> Result<Vec<String>, Failure> {
    rename(p, caller, account, None, Some((old.into(), new.into())), false)
}

fn rename<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: &str,
    user: Option<String>,
    domain: Option<(String, String)>,
    databases: bool,
) -> Result<Vec<String>, Failure> {
    let old = domain.as_ref().map(|(old, _)| old.clone());
    let journal = plan(p, caller, account, user, domain, databases)?;
    let signed: Vec<String> =
        journal.change.domains.keys().filter(|d| dns::has_keys(&p.store.state, d)).cloned().collect();
    let c = &journal.change;
    let gid = p.system.group_id(account).map_err(internal("look up the group"))?;
    let has = |folder: &&str| p.system.has_folder(&c.from.home, c.uid, gid, folder).unwrap_or(true);
    let site_backups = !c.domains.is_empty() && backup::SITE_BACKUPS.iter().any(has);
    let had_zone = old.as_ref().and_then(|d| p.store.state.dns.zones.get(d)).is_some_and(|z| z.owner == account);

    // Whoever asks for another domain sits in front of the panel, and the user with the password stays the same.
    let open = if journal.change.user_changes() { vec![] } else { p.live.of_owner(account) };
    p.renaming = true;
    let done = p.rename_account(&journal);
    p.renaming = false;
    p.live.go_on(open);
    let kept = done?;
    let c = &journal.change;

    let mut notes = Vec::new();
    let mut note = |text: String| notes.push(text);
    if c.user_changes() {
        note(format!(
            "The home directory is {} now. A link leads there from {}, and nobody else can get the user name “{}” \
             while this account exists.",
            c.to.home, c.from.home, c.from.user
        ));
        note(format!("Backups made until now have the user name “{}”.", c.from.user));
    }
    let renamed: Vec<String> = journal
        .databases
        .iter()
        .filter(|d| !kept.iter().any(|(k, _)| k == *d))
        .map(|d| format!("{} → {}", d.from, d.to))
        .collect();
    if !renamed.is_empty() {
        note(format!(
            "Databases and their users have new names, which the customer must write into the settings of every \
             program that uses them: {}.",
            renamed.join(", ")
        ));
    }
    for (d, why) in &kept {
        note(format!("“{}” kept its name: {why}", d.from));
    }
    let digests = journal.logins.with_digest(account).filter(|l| login(l, c) != **l);
    let digests: Vec<String> = digests.map(|l| login(l, c)).collect();
    if !digests.is_empty() {
        note(format!(
            "Digest sign-in to the web disk is off for {}, because it depends on the name. Switching it on again \
             needs the password.",
            digests.join(", ")
        ));
    }
    if !c.domains.is_empty() {
        if site_backups {
            note(
                "Backups of single websites have the old domain. They can be unpacked, but not restored over a \
                 website with a new domain."
                    .into(),
            );
        }
        let sites = apps::site_addresses(&p.store.state, &c.to.user);
        let sites: Vec<String> =
            sites.into_iter().filter(|s| c.domains.values().any(|d| s.split('/').next() == Some(d))).collect();
        if !sites.is_empty() {
            note(format!(
                "WordPress still sends visitors to the old domain until its own address is changed: {}.",
                sites.join(", ")
            ));
        }
        if let Some(new) = old.and_then(|d| c.domains.get(&d)).filter(|_| !had_zone) {
            note(format!("This server has no DNS zone for “{new}”, so its records must be set elsewhere."));
        }
        if !signed.is_empty() {
            note(format!(
                "The zone of the old domain was signed (DNSSEC), and the new one is not. Remove the DS records of {} \
                 at the registrar.",
                signed.join(", ")
            ));
        }
        note("New certificates are requested when the new domain leads to this server.".into());
    }
    Ok(notes)
}

type Kept = Vec<(Database, String)>;

impl<S: system::System> Inner<S> {
    fn journal(&mut self, change: impl FnOnce(&mut Journal)) -> Result<(), Failure> {
        self.store.update(|s| s.renaming.as_deref_mut().map(change)).map_err(internal("save the change")).map(drop)
    }

    /// Returns the databases that kept their names. After any other error, everything is as before.
    fn rename_account(&mut self, j: &Journal) -> Result<Kept, Failure> {
        self.store.update(|s| s.renaming = Some(Box::new(j.clone()))).map_err(internal("save the change"))?;
        let done = self.prepare(j).and_then(|()| self.adopt(&j.change)).and_then(|()| self.give_services_names(j));
        if let Err(e) = done {
            if let Err(undo) = self.undo_renaming() {
                panelkeel_log::error!(
                    "{} got no other name, and is not as before yet. Trying again every minute: {}",
                    j.change.from.user,
                    why(undo)
                );
            }
            return Err(e);
        }
        self.rename_databases()
    }

    /// Nothing of the customer runs any more, and the system has the new names.
    fn prepare(&mut self, j: &Journal) -> Result<(), Failure> {
        let c = &j.change;
        let user = &c.from.user;
        if self.account(user)?.suspension.is_none() {
            let op = AnyOp::SuspendAccount { user: user.clone(), reason: REASON.into(), lock: true, leave_ftp: false };
            self.run(Caller::root(session::How::Local), op)?;
        }
        self.remove_records(user)?;
        if c.user_changes() {
            db::drop_login(self, user)
                .and_then(|()| pg::drop_login(self, user))
                .map_err(internal("close the web tools"))?;
        }
        self.move_everything(c, true).map_err(internal("give the account its new name"))
    }

    fn move_everything(&mut self, c: &Change, link: bool) -> io::Result<()> {
        // The state has the names of one side.
        let state = &self.store.state;
        let (old, new) = (mail::logins(state, &c.from.user), mail::logins(state, &c.to.user));
        let logins: Vec<(String, String)> = match state.accounts.contains_key(&c.from.user) {
            true => old.into_iter().map(|l| (l.clone(), login(&l, c))).collect(),
            false => {
                let back = c.back();
                new.into_iter().map(|l| (login(&l, &back), l)).collect()
            }
        };
        self.system.rename_user(c, link)?;
        self.system.rename_files(c, &logins)?;
        people::rename(self, &c.from.user, &c.to.user)?;
        stats::rename(self, &c.from.user, &c.to.user, &c.domains)
    }

    /// The panel knows the account by its new names from here on.
    fn adopt(&mut self, c: &Change) -> Result<(), Failure> {
        let new = names::renamed(&self.store.state, c).map_err(io::Error::other);
        let saved = new.and_then(|mut new| {
            let former = &mut new.account_part.former;
            if c.user_changes() {
                former.remove(&c.to.user);
                former.insert(c.from.user.clone(), c.to.user.clone());
                new.account_part.named.remove(&c.from.user);
                new.account_part.named.insert(c.to.user.clone(), now());
            }
            // A name can have belonged to somebody else, whose mail is still in the logs.
            for (old, name) in &c.domains {
                if new.mail.domains_since.remove(old).is_some() {
                    new.mail.domains_since.insert(name.clone(), now());
                }
            }
            let back = c.back();
            webdisk::drop_digests(&mut new, &c.to.user, |l| login(l, &back) != l);
            if let Some(j) = &mut new.renaming {
                j.saved = true;
            }
            self.store.update(|s| *s = new)
        });
        saved.map_err(internal("save the new names"))?;
        self.usage.remove(&c.from.user);
        Ok(())
    }

    /// Ends the suspension, also if it ended before or was never complete.
    fn resume(&mut self, user: &str, suspended: bool) -> Result<(), Failure> {
        if !suspended && self.account(user)?.suspension.is_none() {
            let suspension = panelkeel_proto::Suspension { reason: REASON.into(), at: now(), locked: true, ftp: false };
            self.save(|s| {
                if let Some(a) = s.accounts.get_mut(user) {
                    a.suspension = Some(suspension);
                }
            })?;
        }
        self.renew(user, suspended)
    }

    /// Every service gets the new names. Repeatable.
    fn give_services_names(&mut self, j: &Journal) -> Result<(), Failure> {
        let (c, user) = (&j.change, &j.change.to.user);
        ssl::websites_changed(self, user).map_err(internal("make a certificate"))?;
        self.resume(user, j.suspended)?;
        // After the website, so that nobody is sent to one that is not there.
        dns::rename_zones(self, user, &c.domains)?;
        mail::refresh(self).map_err(internal("tell the mail server"))?;
        self.journal(|j| j.settled = true)?;
        self.link_homes(user, &c.to.home);
        if let Err(e) = self.tidy_storage(user, &j.certificates) {
            panelkeel_log::error!("unused certificates of {user} are left over: {e}");
        }
        Ok(())
    }

    /// Everything gets its old names back, however far the change came.
    fn undo_renaming(&mut self) -> Result<(), Failure> {
        let Some(j) = self.store.state.renaming.clone() else { return Ok(()) };
        let (back, user) = (j.change.back(), &j.change.from.user);
        let mut new_keys = Vec::new();
        if j.saved {
            let mut old = names::renamed(&self.store.state, &back)
                .map_err(io::Error::other)
                .map_err(internal("undo the change"))?;
            let former = &mut old.account_part.former;
            if back.user_changes() {
                former.remove(&back.to.user);
                if j.was_former {
                    former.insert(back.from.user.clone(), back.to.user.clone());
                }
            }
            old.account_part.named.remove(&back.from.user);
            old.account_part.named.extend(j.named.map(|at| (user.clone(), at)));
            old.mail.domains_since.retain(|d, _| !back.domains.contains_key(d));
            old.mail.domains_since.extend(j.since.clone());
            webdisk::put_back(&mut old, user, j.logins.clone());
            if let Some(j) = &mut old.renaming {
                j.saved = false;
            }
            self.store.update(|s| *s = old).map_err(internal("undo the change"))?;
            new_keys = self.restore_storage(user, j.certificates.clone()).map_err(internal("undo the change"))?;
        }
        self.move_everything(&back, false).map_err(internal("give the account its old name back"))?;
        dns::rename_zones(self, user, &back.domains)?;
        ssl::websites_changed(self, user).map_err(internal("make a certificate"))?;
        self.resume(user, j.suspended)?;
        self.remove_keys(user, &new_keys);
        self.link_homes(user, &back.to.home);
        self.store.update(|s| s.renaming = None).map_err(internal("save the end of the change"))
    }

    /// One after the other, because each is a change of its own. Returns those that kept their names.
    fn rename_databases(&mut self) -> Result<Kept, Failure> {
        let mut kept = Kept::new();
        while let Some((d, user)) = self
            .store
            .state
            .renaming
            .as_ref()
            .and_then(|j| Some((j.databases.first()?.clone(), j.change.to.user.clone())))
        {
            self.journal(|j| j.databases[0].begun = true)?;
            let (from, to) = (&d.from, &d.to);
            let done = match (d.postgres, d.is_user) {
                (false, is_user) => self
                    .at_server(&d.server, |p| match is_user {
                        false => p.rename_database(from, to, d.begun),
                        true => p.rename_user(&user, from, to, d.begun),
                    })
                    .map_err(internal("read another server's record"))?,
                (true, false) => self.rename_pg_database(from, to, d.begun),
                (true, true) => self.rename_pg_user(&user, from, to, d.begun),
            };
            match done {
                Ok(()) if !d.postgres => apps::database_renamed(self, &user, from, to, d.is_user),
                Ok(()) => {}
                // Its tables may be in two places, so it is tried until the database server answers.
                Err(e) if d.begun => return Err(e),
                Err(e) => {
                    panelkeel_log::error!("{from} could not get the name {to}: {}", why(e.clone()));
                    kept.push((d, why(e)));
                }
            }
            self.journal(|j| drop(j.databases.remove(0)))?;
        }
        self.store.update(|s| s.renaming = None).map_err(internal("save the end of the change"))?;
        Ok(kept)
    }

    /// Ends a change that was cut off, for example by a power failure.
    fn finish_renaming(&mut self) -> Result<(), Failure> {
        let Some(j) = self.store.state.renaming.clone() else { return Ok(()) };
        let user = &j.change.from.user;
        if !j.settled {
            let end = if j.saved { "finished" } else { "undone" };
            panelkeel_log::warn!("the change of the names of {user} was cut off, so it is {end}");
            if !j.saved {
                return self.undo_renaming();
            }
            self.give_services_names(&j)?;
        }
        self.rename_databases().map(drop)
    }
}

/// A mailbox, or the account's own user.
fn login(old: &str, c: &Change) -> String {
    match old.rsplit_once('@') {
        None if old == c.from.user => c.to.user.clone(),
        Some((name, domain)) => format!("{name}@{}", c.domains.get(domain).map_or(domain, String::as_str)),
        None => old.into(),
    }
}

impl<S: system::System> Panel<S> {
    /// At the start, and again until it succeeds.
    pub fn finish_renaming(&self) {
        let mut p = self.lock();
        p.renaming = true;
        let done = p.finish_renaming();
        p.renaming = false;
        if let Err(e) = done {
            panelkeel_log::error!("a change of an account's names could not be ended yet: {}", why(e));
        }
    }
}

#[cfg(test)]
mod tests;
