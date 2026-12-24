//! Rules for databases and database users. The system changes are in `mariadb`.
//!
//! The record in the state file, not a name, decides who owns what. Names
//! still begin with the account's name, so that they cannot collide.

mod adopt;
pub(crate) mod copy;
mod fake;
mod far;
mod mariadb;
mod options;
mod remote;
mod servers;
mod tools;
mod upgrade;

pub use fake::Fake;
pub(crate) use far::lend;
pub use far::{Far, Loan, Remote, Seen};
pub(crate) use mariadb::{Conversation, converse};
pub(crate) use servers::{LOCAL as OWN_SERVER, start, waits};

use crate::security::strength;
use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, internal, random_text, reject, system, validate};
use panelkeel_proto::{Failure, Secret, db::*, security::Use};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

type Privileges = BTreeSet<String>;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    databases: BTreeMap<String, Owned>,
    /// User name, then the owning account.
    users: BTreeMap<String, String>,
    /// Account, then the hosts its users may connect from, as the customer wrote them, and a note for each.
    hosts: BTreeMap<String, BTreeMap<String, String>>,
    /// What an administrator changed in the server's settings.
    settings: BTreeMap<String, String>,
    /// Accounts with a database user of their own name, for the web tools.
    logins: BTreeSet<String>,
    /// The passwords of those users on another server. On this machine they need none.
    login_passwords: BTreeMap<String, Secret>,
    /// Hosts from which the users of every account may connect.
    common_hosts: BTreeSet<String>,
    /// Other database servers. See `servers`.
    profiles: BTreeMap<String, servers::Profile>,
    /// The profile in use, unless it is this machine's own server. All of the above but the settings is about it.
    active: Option<String>,
    /// What accounts have on the servers that are not in use.
    elsewhere: BTreeMap<String, servers::Record>,
    /// Set during a short visit to another server: the profile to go back to.
    away_from: Option<String>,
    last_change: Option<Change>,
    last_upgrade: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Owned {
    owner: String,
    /// User name, then privileges. Users without any are left out.
    grants: BTreeMap<String, Privileges>,
}

/// The privileges that the documentation lists. Nothing else is ever granted.
pub const PRIVILEGES: &[&str] = &[
    "ALTER",
    "ALTER ROUTINE",
    "CREATE",
    "CREATE ROUTINE",
    "CREATE TEMPORARY TABLES",
    "CREATE VIEW",
    "DELETE",
    "DROP",
    "EVENT",
    "EXECUTE",
    "INDEX",
    "INSERT",
    "LOCK TABLES",
    "REFERENCES",
    "SELECT",
    "SHOW VIEW",
    "TRIGGER",
    "UPDATE",
];
const ALL: &str = "ALL PRIVILEGES";

/// The server stores the name of a grant with each underscore escaped, in 64
/// characters. That is why the documentation counts an underscore twice.
const DATABASE_LENGTH: usize = 64;
/// Documented for MariaDB. The server itself accepts more.
const USER_LENGTH: usize = 47;

#[derive(Debug)]
pub enum Fault {
    /// A message for the caller.
    Say(String),
    /// The server's error number and text, for the log.
    Sql(u32, String),
    Io(io::Error),
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl Fault {
    pub(crate) fn say<T>(text: &str) -> Result<T, Self> {
        Err(Self::Say(text.into()))
    }

    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::Say(text) => io::Error::other(text),
            Self::Sql(code, text) => io::Error::other(format!("the database server reported error {code}: {text}")),
            Self::Io(e) => e,
        }
    }
}

pub(crate) fn failed(what: &str) -> impl FnOnce(Fault) -> Failure {
    move |fault| match fault {
        Fault::Say(text) => Failure::Rejected(text),
        other => internal(what)(other.into_io()),
    }
}

/// What this part does to the operating system. Names have been validated.
/// Users always connect from this machine only.
pub trait System {
    /// Everything below is about this server from now on. Nothing means this machine's own.
    fn db_connect(&mut self, server: Option<&Remote>);
    fn db_far(&self) -> Arc<dyn Far>;
    /// The first arguments for a client program that signs in with all privileges.
    fn db_client(&self, server: Option<&Remote>) -> io::Result<Vec<String>>;
    fn db_processes(&self) -> Result<Vec<Process>, Fault>;
    /// Databases and plain users on the server, whoever they belong to.
    fn db_all(&self) -> Result<(Vec<String>, Vec<String>), Fault>;
    /// What a user may do, by the pattern of database names that it was given for.
    fn db_grants(&self, user: &str) -> Result<BTreeMap<String, Privileges>, Fault>;
    /// Takes away what a user may do by one of these patterns.
    fn db_ungrant(&mut self, pattern: &str, user: &str) -> Result<(), Fault>;
    /// Version number and TCP port of the server. The port is 0 if it only has a socket.
    fn db_server(&self) -> Result<(String, u16), Fault>;
    /// Refuses a name that exists.
    fn db_create(&mut self, name: &str) -> Result<(), Fault>;
    /// Succeeds if the database is already gone.
    fn db_drop(&mut self, name: &str) -> Result<(), Fault>;
    /// Moves tables and grants, and leaves the old database unchanged if that fails.
    fn db_rename(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault>;
    /// Finishes a renaming that was cut off anywhere, also after its end.
    fn db_rename_again(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault>;
    /// Whether the database has views, triggers, routines or events, which keep it from getting another name.
    fn db_has_code(&self, name: &str) -> Result<bool, Fault>;
    fn db_user_there(&self, name: &str) -> Result<bool, Fault>;
    fn db_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault>;
    /// Refuses a name that exists.
    fn db_user_create(&mut self, name: &str, password: &str, locked: bool) -> Result<(), Fault>;
    /// Ends the user's connections too. Succeeds if the user is already gone.
    fn db_user_drop(&mut self, name: &str) -> Result<(), Fault>;
    /// `databases` are searched for code that would stop working.
    fn db_user_rename(&mut self, from: &str, to: &str, databases: &[&str]) -> Result<(), Fault>;
    fn db_user_password(&mut self, name: &str, password: &str) -> Result<(), Fault>;
    /// Locks or unlocks the users, and ends the connections of locked ones. Repeatable.
    fn db_users_lock(&mut self, names: &[&str], locked: bool) -> Result<(), Fault>;
    fn db_privileges(&self, database: &str, user: &str) -> Result<Privileges, Fault>;
    /// Replaces the privileges. Taking some away ends the user's connections.
    fn db_grant(&mut self, database: &str, user: &str, privileges: &Privileges) -> Result<(), Fault>;
    fn db_check(&mut self, name: &str, repair: bool) -> Result<Vec<TableMessage>, Fault>;
    /// Whether other computers can reach the server.
    fn db_open_to_network(&self) -> Result<bool, Fault>;
    /// Lets the users in from exactly these hosts, besides this machine. Repeatable.
    fn db_user_hosts(&mut self, users: &[&str], hosts: &[String]) -> Result<(), Fault>;
    /// Counts views, routines and similar that run as a user of this host.
    fn db_code_from(&self, databases: &[&str], host: &str) -> Result<u64, Fault>;
    /// Replaces the panel's settings of the server, after a test. `false` means that it must be restarted by hand.
    fn db_settings(&mut self, settings: &BTreeMap<String, String>) -> Result<bool, Fault>;
    fn db_root_password(&mut self, password: &str) -> Result<(), Fault>;
    /// Settings and counters of the server, by name.
    fn db_status(&self) -> Result<BTreeMap<String, String>, Fault>;
    /// Creates a user that only programs of the system user with the same name can sign in as,
    /// or on another server one with a password. Refuses a name that exists.
    fn db_login_create(&mut self, name: &str, password: Option<&str>) -> Result<(), Fault>;
    /// Starts the web tools of the account, unless they run, and returns their socket.
    fn db_tool(&mut self, account: &str, tool: Tool, password: Option<&str>) -> Result<String, Fault>;
    /// Removes what `db_tool` made. Repeatable.
    fn db_tools_remove(&mut self, account: &str) -> io::Result<()>;
    /// Database, routine and the user that defined it.
    fn db_routines(&self, databases: &[&str]) -> Result<Vec<(String, String, String)>, Fault>;
    fn db_dump(&self, name: &str) -> Result<String, Fault>;

    // ---- for backups ----
    /// Character set and collation of new tables.
    fn db_charset(&self, name: &str) -> Result<(String, String), Fault>;
    /// Refuses a name that exists.
    fn db_create_as(&mut self, name: &str, charset: &str, collation: &str) -> Result<(), Fault>;
    /// How the user's own password is stored, if it is one that can be moved.
    fn db_user_hash(&self, name: &str) -> Result<Option<String>, Fault>;
    fn db_user_create_hash(&mut self, name: &str, hash: &str, locked: bool) -> Result<(), Fault>;
    /// Sets the stored password, and a second one that works beside it.
    fn db_user_hash_set(&mut self, name: &str, hash: &str, second: Option<&str>) -> Result<(), Fault>;
}

const SHORT_PREFIX: Key = Key::main("force_short_prefix", KeyKind::Flag, "0", "databases");
pub const SETTINGS: &[Key] = &[SHORT_PREFIX];

/// The prefix that new names of this account get.
pub(crate) fn prefix(account: &str, size: u8) -> String {
    format!("{}_", account.get(..size.into()).unwrap_or(account))
}

/// Checks a new name, with the prefix. `twice` counts underscores double.
fn check_name(prefix: &str, name: &str, max: usize, twice: bool) -> Result<(), Failure> {
    let rest = name.strip_prefix(prefix).unwrap_or_default();
    if rest.is_empty() {
        return reject(format!("The name must begin with “{prefix}” and continue after it."));
    }
    if !rest.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)) {
        return reject("A name may contain only letters, numbers, dashes and underscores.");
    }
    let length = name.len() + if twice { name.matches('_').count() } else { 0 };
    if length > max {
        let note = if twice { " Each underscore counts as two." } else { "" };
        return reject(format!("The name is too long: {max} characters with the prefix “{prefix}”.{note}"));
    }
    // An account called “performance” would otherwise reach a system database.
    if ["information_schema", "performance_schema"].contains(&name.to_ascii_lowercase().as_str()) {
        return reject("This name is reserved.");
    }
    Ok(())
}

fn check_privileges(wanted: &[String]) -> Result<Privileges, Failure> {
    let mut out = Privileges::new();
    for text in wanted {
        let name = text.trim().to_ascii_uppercase();
        if name == ALL {
            out.extend(PRIVILEGES.iter().map(ToString::to_string));
        } else if PRIVILEGES.contains(&name.as_str()) {
            out.insert(name);
        } else {
            return reject(format!("“{}” is not a privilege that can be given.", text.escape_debug()));
        }
    }
    Ok(out)
}

impl State {
    pub(crate) fn has(&self, account: &str) -> bool {
        self.databases_of(account).next().is_some() || self.users_of(account).next().is_some()
    }

    fn databases_of<'a>(&'a self, account: &'a str) -> impl Iterator<Item = (&'a String, &'a Owned)> {
        self.databases.iter().filter(move |(_, d)| d.owner == account)
    }

    fn users_of<'a>(&'a self, account: &'a str) -> impl Iterator<Item = &'a String> {
        self.users.iter().filter(move |(_, o)| *o == account).map(|(u, _)| u)
    }

    /// The account's own user for the web tools, if it has one.
    fn login<'a>(&self, account: &'a str) -> Option<&'a str> {
        self.logins.contains(account).then_some(account)
    }

    /// The privileges on a database as the server has them, with the account's own user.
    fn all_grants(&self, d: &Owned) -> BTreeMap<String, Privileges> {
        let login = self.login(&d.owner).map(|u| (u.to_owned(), everything()));
        d.grants.clone().into_iter().chain(login).collect()
    }

    fn describe_user(&self, name: &str, owner: &str) -> DatabaseUser {
        let databases = self.databases.iter().filter(|(_, d)| d.grants.contains_key(name));
        DatabaseUser { name: name.into(), owner: owner.into(), databases: databases.map(|(n, _)| n.clone()).collect() }
    }

    /// The gate for every use of a database. One answer for “missing” and “not
    /// yours”, so that nobody can look for other accounts' names.
    pub(crate) fn database(&self, account: &str, name: &str) -> Result<&Owned, Failure> {
        match self.databases.get(name) {
            Some(d) if d.owner == account => Ok(d),
            _ if self.has_elsewhere(account, name, false) => not_here(),
            _ => reject("The account has no database with this name."),
        }
    }

    pub(crate) fn user(&self, account: &str, name: &str) -> Result<(), Failure> {
        match self.users.get(name) {
            Some(owner) if owner == account => Ok(()),
            _ if self.has_elsewhere(account, name, true) => not_here(),
            _ => reject("The account has no database user with this name."),
        }
    }
}

fn not_here<T>() -> Result<T, Failure> {
    reject("This is on another database server than the one in use. The administrator can make that one active first.")
}

fn everything() -> Privileges {
    PRIVILEGES.iter().map(ToString::to_string).collect()
}

fn describe(name: &str, d: &Owned) -> Database {
    Database { name: name.into(), owner: d.owner.clone(), bytes: None, users: d.grants.keys().cloned().collect() }
}

impl<S: system::System> Inner<S> {
    pub(crate) fn db(&self) -> &State {
        &self.store.state.db
    }

    /// Saves a change to this part's record.
    fn save_db(&mut self, change: impl FnOnce(&mut State)) -> io::Result<()> {
        self.store.update(|s| change(&mut s.db))
    }

    /// The customer functions' first step: may the caller use the account, and does it exist?
    pub(crate) fn customer(&self, caller: &Caller, account: &str) -> Result<(), Failure> {
        caller.may_use(account)?;
        self.account(account).map(|_| ())
    }

    /// The account for functions where an administrator may leave it out.
    /// Without one, only full administrators may ask, and the record tells the owner.
    pub(crate) fn owner(
        &self,
        caller: &Caller,
        account: Option<String>,
        recorded: Option<&String>,
    ) -> Result<String, Failure> {
        let account = match (account, recorded) {
            (Some(a), _) => a,
            (None, found) => {
                caller.need("all")?;
                match found {
                    Some(owner) => owner.clone(),
                    None => return reject("No account has a database or database user with this name."),
                }
            }
        };
        self.customer(caller, &account)?;
        Ok(account)
    }

    /// `again`: an earlier try may have been cut off anywhere.
    pub(crate) fn rename_database(&mut self, from: &str, to: &str, again: bool) -> Result<(), Failure> {
        let Some(entry) = self.db().databases.get(from) else { return Ok(()) };
        let grants = self.db().all_grants(entry);
        match again {
            true => self.system.db_rename_again(from, to, &grants),
            false => self.system.db_rename(from, to, &grants),
        }
        .map_err(failed("rename the database"))?;
        let saved = self.save_db(|s| {
            let entry = s.databases.remove(from).unwrap_or_default();
            s.databases.insert(to.into(), entry);
        });
        if let Err(e) = saved {
            undo("the renaming", self.system.db_rename(to, from, &grants));
            return Err(internal("save the new name")(e));
        }
        Ok(())
    }

    pub(crate) fn rename_user(&mut self, account: &str, from: &str, to: &str, again: bool) -> Result<(), Failure> {
        if !self.db().users.contains_key(from) {
            return Ok(());
        }
        let gone = again && !self.system.db_user_there(from).map_err(failed("look up the database user"))?;
        if !gone {
            let databases: Vec<&str> = self.store.state.db.databases_of(account).map(|(n, _)| n.as_str()).collect();
            self.system.db_user_rename(from, to, &databases).map_err(failed("rename the database user"))?;
        }
        let saved = self.save_db(|s| {
            s.users.remove(from);
            s.users.insert(to.into(), account.into());
            for d in s.databases.values_mut() {
                if let Some(g) = d.grants.remove(from) {
                    d.grants.insert(to.into(), g);
                }
            }
        });
        if let Err(e) = saved {
            undo("the renaming", self.system.db_user_rename(to, from, &[]));
            return Err(internal("save the new name")(e));
        }
        Ok(())
    }

    /// Whether every database server where the account has something can be reached and changed now.
    pub(crate) fn servers_answer(&mut self, account: &str) -> Result<(), Failure> {
        let asked = self.at_all_servers(account, |p| {
            if copy::has_nothing_here(p, account) {
                return Ok(());
            }
            p.system.db_server().map(|_| ()).map_err(Fault::into_io)
        });
        asked.or_else(|e| {
            panelkeel_log::error!("a database server of {account} does not answer: {e}");
            reject(
                "A database server where the account has databases or users does not answer. Try again when it does.",
            )
        })
    }

    /// The names that an account's databases and users get when its user name changes: the profile of the server that
    /// has it, old, new, and whether it is a user. Refuses the change if one of them cannot have its new name.
    pub(crate) fn names_after(&mut self, from: &str, to: &str) -> Result<Vec<(String, String, String, bool)>, Failure> {
        let mut all = Vec::new();
        for server in std::iter::once(self.db().active().to_owned()).chain(self.db().servers_with(from)) {
            let there = self.at_server(&server, |p| p.names_here_after(from, to));
            let there = there.map_err(internal("read another server's record"))??;
            all.extend(there.into_iter().map(|(old, new, is_user)| (server.clone(), old, new, is_user)));
        }
        Ok(all)
    }

    fn names_here_after(&self, from: &str, to: &str) -> Result<Vec<(String, String, bool)>, Failure> {
        let mut all = Vec::new();
        for (name, _) in self.db().databases_of(from) {
            let new = copy::with_prefix_of(name, from, to);
            if new != *name {
                self.new_database_name(to, &new, None).map_err(|e| about(name, e))?;
                if self.system.db_has_code(name).map_err(failed("look into the databases"))? {
                    return reject(format!(
                        "The database “{name}” has views, triggers, routines or events, so it cannot be renamed. \
                         Change the user name without renaming the databases."
                    ));
                }
                all.push((name.clone(), new, false));
            }
        }
        for name in self.db().users_of(from) {
            let new = copy::with_prefix_of(name, from, to);
            if new != *name {
                all.push((name.clone(), self.new_user_name(to, &new, None).map_err(|e| about(name, e))?, true));
            }
        }
        Ok(all)
    }

    /// Both forms of the prefix are this account's own; no other may be longer and match.
    pub(crate) fn new_name(
        &self,
        account: &str,
        name: &str,
        size: Option<u8>,
        max: usize,
        twice: bool,
    ) -> Result<String, Failure> {
        let short = prefix(account, 8);
        let long = self.usual_prefix(account);
        let own = [&long, &short].into_iter().find(|p| name.starts_with(p.as_str()));
        let (used, full) = match (own, size) {
            (Some(p), _) => (p.clone(), name.to_owned()),
            // The documentation's example creates “newdb” and does not say what
            // the caller gets. Undocumented: the prefix is added.
            (None, Some(8)) => (short.clone(), format!("{short}{name}")),
            (None, Some(16)) => (long.clone(), format!("{long}{name}")),
            (None, Some(_)) => return reject("The prefix size must be 8 or 16."),
            // Documented for new names of renamed objects: the caller must include it.
            (None, None) => return reject(format!("The name must begin with “{long}”.")),
        };
        check_name(&used, &full, max, twice)?;
        let others = self.store.state.accounts.keys().filter(|a| *a != account);
        if others.into_iter().any(|a| a.len() > account.len() && full.starts_with(&prefix(a, 16))) {
            return reject("The name begins with another account's prefix.");
        }
        Ok(full)
    }

    /// For new names, unless the caller asks for the other length.
    fn usual_prefix(&self, account: &str) -> String {
        prefix(account, if self.store.state.settings.flag(&SHORT_PREFIX) { 8 } else { 16 })
    }

    pub(crate) fn new_database_name(&self, account: &str, name: &str, size: Option<u8>) -> Result<String, Failure> {
        let name = self.new_name(account, name, size, DATABASE_LENGTH, true)?;
        if self.db().databases.contains_key(&name) || self.db().is_elsewhere(&name, false) {
            return reject("A database with this name already exists.");
        }
        Ok(name)
    }

    fn new_user_name(&self, account: &str, name: &str, size: Option<u8>) -> Result<String, Failure> {
        let name = self.new_name(account, name, size, USER_LENGTH, false)?;
        if self.db().users.contains_key(&name) || self.db().is_elsewhere(&name, true) {
            return reject("A database user with this name already exists.");
        }
        Ok(name)
    }

    /// Creates a database with a name that has been checked.
    fn create_database(&mut self, account: &str, name: &str) -> Result<(), Failure> {
        let used = self.db().count_everywhere(account);
        if self.account(account)?.limits.databases.is_some_and(|max| used >= max) {
            return reject("The account has reached its limit of databases.");
        }
        self.system.db_create(name).map_err(failed("create the database"))?;
        if let Some(login) = self.db().login(account)
            && let Err(e) = self.system.db_grant(name, login, &everything())
        {
            undo("the new database", self.system.db_drop(name));
            return Err(failed("open the database for the web tools")(e));
        }
        let entry = Owned { owner: account.into(), ..Owned::default() };
        self.save_db(|s| {
            s.databases.insert(name.into(), entry);
        })
        .map_err(|e| {
            undo("the new database", self.system.db_drop(name));
            internal("save the database")(e)
        })
    }

    fn create_user(&mut self, account: &str, name: &str, password: &str) -> Result<(), Failure> {
        validate::password(password).map_err(Failure::Rejected)?;
        strength::require(self, Use::Mysql, password)?;
        let locked = self.account(account)?.suspension.is_some();
        self.system.db_user_create(name, password, locked).map_err(failed("create the database user"))?;
        let hosts = self.db().server_hosts(account);
        if !hosts.is_empty()
            && let Err(e) = self.system.db_user_hosts(&[name], &hosts)
        {
            undo("the new database user", self.system.db_user_drop(name));
            return Err(failed("let the user in from other computers")(e));
        }
        self.save_db(|s| {
            s.users.insert(name.into(), account.into());
        })
        .map_err(|e| {
            undo("the new database user", self.system.db_user_drop(name));
            internal("save the database user")(e)
        })
    }

    fn set_privileges(&mut self, database: &str, user: &str, wanted: Privileges) -> Result<(), Failure> {
        let before = self.db().databases.get(database).and_then(|d| d.grants.get(user)).cloned().unwrap_or_default();
        self.system.db_grant(database, user, &wanted).map_err(failed("change the privileges"))?;
        self.save_db(|s| {
            if let Some(d) = s.databases.get_mut(database) {
                if wanted.is_empty() {
                    d.grants.remove(user);
                } else {
                    d.grants.insert(user.into(), wanted);
                }
            }
        })
        .map_err(|e| {
            undo("the privileges", self.system.db_grant(database, user, &before));
            internal("save the privileges")(e)
        })
    }

    fn delete_database(&mut self, name: &str) -> Result<(), Fault> {
        let users: Vec<String> =
            self.db().databases.get(name).into_iter().flat_map(|d| self.db().all_grants(d).into_keys()).collect();
        // First the data, so that a refusal leaves the users' access as it was.
        self.system.db_drop(name)?;
        for user in users {
            self.system.db_grant(name, &user, &Privileges::new())?;
        }
        Ok(self.save_db(|s| {
            s.databases.remove(name);
        })?)
    }

    fn delete_user(&mut self, name: &str) -> Result<(), Fault> {
        self.system.db_user_drop(name)?;
        Ok(self.save_db(|s| {
            s.users.remove(name);
            s.databases.values_mut().for_each(|d| {
                d.grants.remove(name);
            });
        })?)
    }

    fn setup(&mut self, account: &str, app: &str) -> Result<Reply, Failure> {
        if app.len() > 6 || !app.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return reject("The prefix may have up to 6 letters and numbers.");
        }
        let app = if app.is_empty() { String::new() } else { format!("{app}_") };
        let random = |length, letters: &[u8]| random_text(length, letters).map_err(internal("generate a name"));
        const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let name = format!("{app}{}", random(20, LOWER)?);
        let database = self.new_database_name(account, &name, Some(16))?;
        let user = self.new_user_name(account, &format!("{app}{}", random(20, LOWER)?), Some(16))?;
        // No quotes, backslashes or $, which break configuration files.
        const MIXED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#%+,-./:=?@^_~";
        let password = Secret(random(30, MIXED)?);
        let (_, port) = self.system.db_server().map_err(failed("ask the database server"))?;
        self.create_database(account, &database)?;
        let rest = self
            .create_user(account, &user, &password.0)
            .and_then(|()| self.set_privileges(&database, &user, check_privileges(&[ALL.into()])?));
        if let Err(e) = rest {
            if self.db().users.contains_key(&user) {
                undo("the new database user", self.delete_user(&user));
            }
            undo("the new database", self.delete_database(&database));
            return Err(e);
        }
        Ok(Reply::Setup { database, user, password, port })
    }

    fn reapply(&mut self, account: &str) -> Result<(), Fault> {
        let mut users: Vec<String> = self.db().users_of(account).cloned().collect();
        let grants: Vec<(String, String, Privileges)> = self
            .db()
            .databases_of(account)
            .flat_map(|(d, o)| {
                users.iter().map(|u| (d.clone(), u.clone(), o.grants.get(u).cloned().unwrap_or_default()))
            })
            .collect();
        for (database, user, privileges) in grants {
            self.system.db_grant(&database, &user, &privileges)?;
        }
        let hosts = self.db().server_hosts(account);
        self.system.db_user_hosts(&users.iter().map(String::as_str).collect::<Vec<_>>(), &hosts)?;
        if let Some(login) = self.db().login(account) {
            let databases: Vec<String> = self.db().databases_of(account).map(|(d, _)| d.clone()).collect();
            for database in databases {
                self.system.db_grant(&database, login, &everything())?;
            }
            users.push(login.into());
        }
        let locked = self.store.state.accounts.get(account).is_some_and(|a| a.suspension.is_some());
        let names: Vec<&str> = users.iter().map(String::as_str).collect();
        self.system.db_users_lock(&names, locked)
    }
}

/// Says which name an error is about.
pub(crate) fn about(name: &str, e: Failure) -> Failure {
    match e {
        Failure::Rejected(why) => Failure::Rejected(format!("“{name}” cannot get its new name: {why}")),
        other => other,
    }
}

/// Reports a step that could not be taken back. The caller gets the first error.
pub(crate) fn undo(what: &str, result: Result<(), Fault>) {
    if let Err(fault) = result {
        panelkeel_log::error!("could not undo {what}: {}", fault.into_io());
    }
}

/// Whether the account has this database, or this database user.
pub(crate) fn is_own<S: system::System>(p: &Inner<S>, account: &str, name: &str, is_user: bool) -> bool {
    if is_user { p.db().user(account, name).is_ok() } else { p.db().database(account, name).is_ok() }
}

/// A user of its own for an app on one database, which is made first if it is new.
/// Both names have been checked. Takes everything back if a step fails. Returns where the server is.
pub(crate) fn for_app<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    database: &str,
    user: &str,
    new: bool,
    password: &str,
) -> Result<(Option<String>, u16), Failure> {
    let place = place(p)?;
    if new {
        p.create_database(account, database)?;
    }
    let rest = p
        .create_user(account, user, password)
        .and_then(|()| p.set_privileges(database, user, check_privileges(&[ALL.into()])?));
    if let Err(e) = rest {
        if p.db().users.contains_key(user) {
            undo("the new database user", p.delete_user(user));
        }
        if new {
            undo("the new database", p.delete_database(database));
        }
        return Err(e);
    }
    Ok(place)
}

/// The host of the server in use, unless it is this machine's own, and its port.
pub(crate) fn place<S: system::System>(p: &Inner<S>) -> Result<(Option<String>, u16), Failure> {
    let (_, port) = p.system.db_server().map_err(failed("ask the database server"))?;
    Ok((p.db().is_remote().then(|| p.db().server_host()), port))
}

/// The complete names of a database and its user for an app, which have the same
/// name, and whether each is taken.
pub(crate) fn name_for_app<S: system::System>(
    p: &Inner<S>,
    account: &str,
    app: &str,
) -> Result<(String, bool, bool), Failure> {
    let name = p.new_name(account, app, Some(16), USER_LENGTH.min(DATABASE_LENGTH), true)?;
    let database = p.db().databases.contains_key(&name) || p.db().is_elsewhere(&name, false);
    let user = p.db().users.contains_key(&name) || p.db().is_elsewhere(&name, true);
    Ok((name, database, user))
}

/// Deletes a database, or a database user, that another part made for the
/// account. The customer may have deleted it already.
pub(crate) fn delete_own<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    name: &str,
    is_user: bool,
) -> io::Result<()> {
    if let Some(server) = p.db().server_of(account, name, is_user) {
        return p.at_server(&server, |p| delete_own(p, account, name, is_user))?;
    }
    match (is_own(p, account, name, is_user), is_user) {
        (false, _) => Ok(()),
        (true, true) => p.delete_user(name).map_err(Fault::into_io),
        (true, false) => p.delete_database(name).map_err(Fault::into_io),
    }
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Everything => {
            caller.need("all")?;
            let s = p.db();
            Ok(Reply::Everything {
                databases: s.databases.iter().map(|(n, d)| describe(n, d)).collect(),
                users: s.users.iter().map(|(n, o)| s.describe_user(n, o)).collect(),
            })
        }
        Op::Server { account } => {
            match account {
                Some(a) => caller.need("mysql-info").or_else(|_| p.customer(caller, &a))?,
                None => caller.need("all")?,
            }
            let (version, _) = p.system.db_server().map_err(failed("ask the database server"))?;
            let s = p.db();
            Ok(Reply::Server { version, host: s.server_host(), remote: s.is_remote() })
        }
        Op::Overview { account } => {
            caller.need("mysql-info")?;
            p.account(&account)?;
            Ok(Reply::Databases(p.db().databases_of(&account).map(|(n, d)| describe(n, d)).collect()))
        }
        Op::Restrictions { account } => {
            p.customer(caller, &account)?;
            Ok(Reply::Restrictions {
                prefix: p.usual_prefix(&account),
                database_length: DATABASE_LENGTH as u64,
                user_length: USER_LENGTH as u64,
            })
        }
        Op::Databases { account } => {
            p.customer(caller, &account)?;
            let mut all: Vec<Database> = p.db().databases_of(&account).map(|(n, d)| describe(n, d)).collect();
            let names: Vec<&str> = all.iter().map(|d| d.name.as_str()).collect();
            let sizes = p.system.db_sizes(&names).map_err(failed("measure the databases"))?;
            for d in &mut all {
                d.bytes = sizes.get(&d.name).copied();
            }
            Ok(Reply::Databases(all))
        }
        Op::Users { account } => {
            p.customer(caller, &account)?;
            let s = p.db();
            Ok(Reply::Users(s.users_of(&account).map(|u| s.describe_user(u, &account)).collect()))
        }
        Op::CreateDatabase { account, name, prefix_size } => {
            p.customer(caller, &account)?;
            let name = p.new_database_name(&account, &name, Some(prefix_size))?;
            p.create_database(&account, &name)?;
            Ok(Reply::Done)
        }
        Op::DeleteDatabase { account, name } => {
            p.customer(caller, &account)?;
            p.db().database(&account, &name)?;
            p.delete_database(&name).map_err(failed("delete the database"))?;
            Ok(Reply::Done)
        }
        Op::RenameDatabase { account, from, to } => {
            let account = p.owner(caller, account, p.db().databases.get(&from).map(|d| &d.owner))?;
            p.db().database(&account, &from)?;
            let to = p.new_database_name(&account, &to, None)?;
            p.rename_database(&from, &to, false)?;
            Ok(Reply::Done)
        }
        Op::CreateUser { account, name, password, prefix_size } => {
            p.customer(caller, &account)?;
            let name = p.new_user_name(&account, &name, Some(prefix_size))?;
            p.create_user(&account, &name, &password.0)?;
            Ok(Reply::Done)
        }
        Op::DeleteUser { account, name } => {
            p.customer(caller, &account)?;
            p.db().user(&account, &name)?;
            p.delete_user(&name).map_err(failed("delete the database user"))?;
            Ok(Reply::Done)
        }
        Op::RenameUser { account, from, to } => {
            let account = p.owner(caller, account, p.db().users.get(&from))?;
            p.db().user(&account, &from)?;
            let to = p.new_user_name(&account, &to, None)?;
            p.rename_user(&account, &from, &to, false)?;
            Ok(Reply::Done)
        }
        Op::SetPassword { account, name, password } => {
            let account = p.owner(caller, account, p.db().users.get(&name))?;
            p.db().user(&account, &name)?;
            validate::password(&password.0).map_err(Failure::Rejected)?;
            strength::require(p, Use::Mysql, &password.0)?;
            p.system.db_user_password(&name, &password.0).map_err(failed("change the password"))?;
            Ok(Reply::Done)
        }
        Op::Privileges { account, database, user } => {
            p.customer(caller, &account)?;
            p.db().database(&account, &database)?;
            p.db().user(&account, &user)?;
            let found = p.system.db_privileges(&database, &user).map_err(failed("read the privileges"))?;
            let all = PRIVILEGES.iter().all(|x| found.contains(*x));
            Ok(Reply::Names(if all { vec![ALL.into()] } else { found.into_iter().collect() }))
        }
        Op::SetPrivileges { account, database, user, privileges } => {
            p.customer(caller, &account)?;
            p.db().database(&account, &database)?;
            p.db().user(&account, &user)?;
            p.set_privileges(&database, &user, check_privileges(&privileges)?)?;
            Ok(Reply::Done)
        }
        Op::Reapply { account } => {
            p.customer(caller, &account)?;
            p.reapply(&account).map_err(failed("update the privileges"))?;
            Ok(Reply::Done)
        }
        Op::Check { account, name, repair } => {
            p.customer(caller, &account)?;
            p.db().database(&account, &name)?;
            p.system.db_check(&name, repair).map(Reply::Tables).map_err(failed("check the database"))
        }
        Op::Routines { account, user } => {
            p.customer(caller, &account)?;
            if let Some(u) = &user {
                p.db().user(&account, u)?;
            }
            let databases: Vec<&str> = p.db().databases_of(&account).map(|(n, _)| n.as_str()).collect();
            let found = p.system.db_routines(&databases).map_err(failed("list the routines"))?;
            let wanted =
                |definer: &str| user.as_ref().is_none_or(|u| definer.rsplit_once('@').is_some_and(|(by, _)| by == u));
            Ok(Reply::Names(
                found.into_iter().filter(|(_, _, by)| wanted(by)).map(|(d, r, _)| format!("{d}.{r}")).collect(),
            ))
        }
        Op::DumpSchema { account, name } => {
            p.customer(caller, &account)?;
            p.db().database(&account, &name)?;
            p.system.db_dump(&name).map(Reply::Text).map_err(failed("write out the database's structure"))
        }
        Op::Setup { account, prefix } => {
            p.customer(caller, &account)?;
            p.setup(&account, &prefix)
        }
        Op::Hosts { account } => {
            p.customer(caller, &account)?;
            Ok(Reply::Hosts(p.db().hosts.get(&account).cloned().unwrap_or_default()))
        }
        Op::AddHost { account, host } => {
            p.customer(caller, &account)?;
            p.add_host(&account, &host)
        }
        Op::SetHostNote { account, host, note } => {
            p.customer(caller, &account)?;
            p.set_host_note(&account, &host, note)
        }
        Op::RemoveHost { account, host } => {
            p.customer(caller, &account)?;
            p.remove_host(&account, &host)
        }
        // The published chart does not list these three, so only full administrators may call them.
        Op::ChangeSettings { settings } => {
            caller.need("all")?;
            p.need_own_server()?;
            p.change_settings(settings)
        }
        Op::SetRootPassword { password } => {
            caller.need("all")?;
            validate::password(&password.0).map_err(Failure::Rejected)?;
            if password.0.chars().count() < 12 {
                return reject("The password of the server's root user must have at least 12 characters.");
            }
            strength::require(p, Use::Mysql, &password.0)?;
            p.system.db_root_password(&password.0).map_err(failed("change the password"))?;
            Ok(Reply::Done)
        }
        Op::Advice => {
            caller.need("all")?;
            p.need_own_server()?;
            let status = p.system.db_status().map_err(failed("ask the database server"))?;
            Ok(Reply::Advice(options::advice(&status)))
        }
        Op::Settings => {
            caller.need("all")?;
            p.need_own_server()?;
            let status = p.system.db_status().map_err(failed("ask the database server"))?;
            Ok(Reply::Settings(options::current(&status, &p.db().settings)))
        }
        Op::OpenTool { account, tool } => {
            p.customer(caller, &account)?;
            p.open_tool(&account, tool)
        }
        Op::ToolInUse { account } => {
            p.customer(caller, &account)?;
            p.active(&account)?;
            Ok(Reply::Done)
        }
        // The other servers and versions have no documented privilege of their own.
        other => {
            caller.need("all")?;
            match other {
                Op::Versions => p.database_versions(),
                Op::StartUpgrade { version } => p.start_upgrade(version),
                Op::UpgradeStatus { id } => p.upgrade_status(&id),
                Op::Processes => {
                    p.system.db_processes().map(Reply::Processes).map_err(failed("list the running queries"))
                }
                Op::Unowned => p.unowned().map(|(databases, users)| Reply::Unowned { databases, users }),
                Op::Adopt { account, databases, users } => p.adopt_databases(&account, databases, users),
                Op::CommonHosts => Ok(Reply::Names(p.db().common_hosts.iter().cloned().collect())),
                op => servers::run(p, op),
            }
        }
    }
}

/// Runs once the account exists. An error undoes the whole creation.
pub(crate) fn account_created<S: system::System>(_: &mut Inner<S>, _user: &str) -> io::Result<()> {
    Ok(())
}

/// Takes away the web tools' own database users. They get others when somebody opens them.
pub(crate) fn drop_login<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.at_all_servers(user, |p| drop_login_here(p, user))
}

fn drop_login_here<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    // The web tools first: they must not run without their user.
    p.system.db_tools_remove(user)?;
    if p.db().logins.contains(user) {
        p.system.db_user_drop(user).map_err(Fault::into_io)?;
        p.save_db(|s| {
            s.logins.remove(user);
            s.login_passwords.remove(user);
        })?;
    }
    Ok(())
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
/// An account without databases never needs the server.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.at_all_servers(user, |p| remove_here(p, user))
}

fn remove_here<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let users: Vec<String> = p.db().users_of(user).cloned().collect();
    let databases: Vec<String> = p.db().databases_of(user).map(|(n, _)| n.clone()).collect();
    // Each step is saved, so a removal that stops halfway can be repeated.
    for name in users {
        p.delete_user(&name).map_err(Fault::into_io)?;
    }
    drop_login_here(p, user)?;
    for name in databases {
        p.delete_database(&name).map_err(Fault::into_io)?;
    }
    if p.db().hosts.contains_key(user) {
        p.save_db(|s| {
            s.hosts.remove(user);
        })?;
    }
    Ok(())
}

/// Runs after an account is suspended (`true`) or unsuspended. Must be repeatable.
pub(crate) fn account_suspended<S: system::System>(p: &mut Inner<S>, user: &str, suspended: bool) -> io::Result<()> {
    p.at_all_servers(user, |p| {
        let state = &p.store.state.db;
        let users: Vec<&str> = state.users_of(user).map(String::as_str).chain(state.login(user)).collect();
        if users.is_empty() {
            return Ok(());
        }
        p.system.db_users_lock(&users, suspended).map_err(Fault::into_io)
    })
}

#[cfg(test)]
mod far_tests;
#[cfg(test)]
mod tests;
