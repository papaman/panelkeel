//! Rules for PostgreSQL databases and their users. The system changes are in `postgres`.
//!
//! Names and ownership follow the same rules as in `db`. A user has everything
//! in a database or nothing, as documented. Everything in a database belongs to
//! one role that nobody can sign in as, so that all its users share it.

pub(crate) mod copy;
mod postgres;

use crate::db::{Fault, about, copy::with_prefix_of, failed, prefix, undo};
use crate::security::strength;
use crate::{Caller, FakeSystem, Inner, internal, random_text, reject, system, validate};
use panelkeel_proto::{Failure, pg::*, security::Use};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    databases: BTreeMap<String, Owned>,
    /// User name, then the owning account.
    users: BTreeMap<String, String>,
    /// Accounts with a database user of their own name, for the web tool.
    logins: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Owned {
    owner: String,
    /// The role that everything in the database belongs to.
    role: String,
    users: BTreeSet<String>,
}

/// The server cuts longer names off.
const LENGTH: usize = 63;

/// Databases and the role that owns what is in them.
pub type Roles = BTreeMap<String, String>;

/// What this part does to the operating system. Names have been validated.
pub trait System {
    /// Refuses a name that exists.
    fn pg_create(&mut self, name: &str, role: &str) -> Result<(), Fault>;
    /// Ends all connections to it. Succeeds if the database is already gone.
    fn pg_drop(&mut self, name: &str, role: &str, others: &Roles) -> Result<(), Fault>;
    /// Ends all connections to it.
    fn pg_rename(&mut self, from: &str, to: &str) -> Result<(), Fault>;
    /// Finishes a renaming that was cut off anywhere, also after its end.
    fn pg_rename_again(&mut self, from: &str, to: &str) -> Result<(), Fault>;
    fn pg_user_there(&self, name: &str) -> Result<bool, Fault>;
    fn pg_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault>;
    /// Refuses a name that exists.
    fn pg_user_create(&mut self, name: &str, password: &str, locked: bool) -> Result<(), Fault>;
    /// Creates a user that only programs of the system user with the same name can sign in as. Refuses a name that exists.
    fn pg_login_create(&mut self, name: &str) -> Result<(), Fault>;
    /// Ends the user's connections and gives what the user made to the databases' own roles.
    /// Succeeds if the user is already gone.
    fn pg_user_drop(&mut self, name: &str, all: &Roles) -> Result<(), Fault>;
    fn pg_user_rename(&mut self, from: &str, to: &str) -> Result<(), Fault>;
    /// How the password is stored. Nothing if it has another form than the panel's.
    fn pg_user_hash(&self, name: &str) -> Result<Option<String>, Fault>;
    fn pg_user_password(&mut self, name: &str, password: &str) -> Result<(), Fault>;
    /// Locks or unlocks the users, and ends the connections of locked ones. Repeatable.
    fn pg_users_lock(&mut self, names: &[&str], locked: bool) -> Result<(), Fault>;
    /// Gives access or takes it away. Repeatable.
    fn pg_access(&mut self, database: &str, role: &str, user: &str, allowed: bool) -> Result<(), Fault>;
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

    /// The account's own user for the web tool, if it has one.
    fn login<'a>(&self, account: &'a str) -> Option<&'a str> {
        self.logins.contains(account).then_some(account)
    }

    fn describe_user(&self, name: &str, owner: &str) -> DatabaseUser {
        let databases = self.databases.iter().filter(|(_, d)| d.users.contains(name));
        DatabaseUser { name: name.into(), owner: owner.into(), databases: databases.map(|(n, _)| n.clone()).collect() }
    }

    /// One answer for “missing” and “not yours”, so that nobody can look for other accounts' names.
    fn database(&self, account: &str, name: &str) -> Result<&Owned, Failure> {
        match self.databases.get(name) {
            Some(d) if d.owner == account => Ok(d),
            _ => reject("The account has no PostgreSQL database with this name."),
        }
    }

    fn user(&self, account: &str, name: &str) -> Result<(), Failure> {
        match self.users.get(name) {
            Some(owner) if owner == account => Ok(()),
            _ => reject("The account has no PostgreSQL user with this name."),
        }
    }

    /// Of every account, because any user can leave its name in another
    /// database, for example by having been given a privilege there.
    fn roles(&self) -> Roles {
        self.databases.iter().map(|(n, d)| (n.clone(), d.role.clone())).collect()
    }
}

fn describe(name: &str, d: &Owned) -> Database {
    Database { name: name.into(), owner: d.owner.clone(), bytes: None, users: d.users.iter().cloned().collect() }
}

fn check_password(password: &str) -> Result<(), Failure> {
    validate::password(password).map_err(Failure::Rejected)?;
    let hash = password.strip_prefix("md5").is_some_and(|h| h.len() == 32 && h.bytes().all(|c| c.is_ascii_hexdigit()));
    // The server would take these as finished hashes.
    if hash || password.starts_with("SCRAM-SHA-256$") {
        return reject("The database server cannot use this password. Choose another one.");
    }
    Ok(())
}

impl<S: system::System> Inner<S> {
    fn pg(&self) -> &State {
        &self.store.state.pg
    }

    fn save_pg(&mut self, change: impl FnOnce(&mut State)) -> io::Result<()> {
        self.store.update(|s| change(&mut s.pg))
    }

    fn new_pg_name(&self, account: &str, name: &str, given: bool) -> Result<String, Failure> {
        // Documented: the caller includes the prefix. Undocumented: a new name
        // without it gets it, as for the other database server.
        let name = self.new_name(account, name, (!given).then_some(16), LENGTH, false)?;
        // Users and databases have separate names on the server.
        Ok(name)
    }

    fn new_pg_database(&self, account: &str, name: &str, given: bool) -> Result<String, Failure> {
        let name = self.new_pg_name(account, name, given)?;
        if self.pg().databases.contains_key(&name) {
            return reject("A PostgreSQL database with this name already exists.");
        }
        Ok(name)
    }

    fn new_pg_user(&self, account: &str, name: &str, given: bool) -> Result<String, Failure> {
        let name = self.new_pg_name(account, name, given)?;
        if self.pg().users.contains_key(&name) {
            return reject("A PostgreSQL user with this name already exists.");
        }
        Ok(name)
    }

    fn create_pg_database(&mut self, account: &str, name: &str) -> Result<(), Failure> {
        self.room_for_pg_database(account)?;
        self.add_pg_database(account, name)
    }

    fn add_pg_database(&mut self, account: &str, name: &str) -> Result<(), Failure> {
        let random = random_text(16, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("generate a name"))?;
        // No account's user can have this name, because account names have no dash.
        let role = format!("panelkeel-db-{random}");
        self.system.pg_create(name, &role).map_err(failed("create the database"))?;
        if let Some(login) = self.pg().login(account)
            && let Err(e) = self.system.pg_access(name, &role, login, true)
        {
            undo("the new database", self.system.pg_drop(name, &role, &Roles::new()));
            return Err(failed("open the database for the web tool")(e));
        }
        let entry = Owned { owner: account.into(), role: role.clone(), users: BTreeSet::new() };
        self.save_pg(|s| {
            s.databases.insert(name.into(), entry);
        })
        .map_err(|e| {
            undo("the new database", self.system.pg_drop(name, &role, &Roles::new()));
            internal("save the database")(e)
        })
    }

    fn create_pg_user(&mut self, account: &str, name: &str, password: &str) -> Result<(), Failure> {
        check_password(password)?;
        self.add_pg_user(account, name, password)
    }

    /// `password` can also be the form that the server stores.
    fn add_pg_user(&mut self, account: &str, name: &str, password: &str) -> Result<(), Failure> {
        let locked = self.account(account)?.suspension.is_some();
        self.system.pg_user_create(name, password, locked).map_err(failed("create the database user"))?;
        self.save_pg(|s| {
            s.users.insert(name.into(), account.into());
        })
        .map_err(|e| {
            undo("the new database user", self.system.pg_user_drop(name, &Roles::new()));
            internal("save the database user")(e)
        })
    }

    /// `again`: an earlier try may have been cut off anywhere.
    pub(crate) fn rename_pg_user(&mut self, account: &str, from: &str, to: &str, again: bool) -> Result<(), Failure> {
        if !self.pg().users.contains_key(from) {
            return Ok(());
        }
        if !again || self.system.pg_user_there(from).map_err(failed("look up the database user"))? {
            self.system.pg_user_rename(from, to).map_err(failed("rename the database user"))?;
        }
        let saved = self.save_pg(|s| {
            s.users.remove(from);
            s.users.insert(to.into(), account.into());
            for d in s.databases.values_mut() {
                if d.users.remove(from) {
                    d.users.insert(to.into());
                }
            }
        });
        if let Err(e) = saved {
            undo("the renaming", self.system.pg_user_rename(to, from));
            return Err(internal("save the new name")(e));
        }
        Ok(())
    }

    /// The same as `names_after` for the other database server.
    pub(crate) fn pg_names_after(&self, from: &str, to: &str) -> Result<Vec<(String, String, bool)>, Failure> {
        let mut all = Vec::new();
        let databases = self.pg().databases_of(from).map(|(name, _)| (name, false));
        for (name, is_user) in databases.chain(self.pg().users_of(from).map(|name| (name, true))) {
            let new = with_prefix_of(name, from, to);
            if new != *name {
                let checked = match is_user {
                    true => self.new_pg_user(to, &new, true),
                    false => self.new_pg_database(to, &new, true),
                };
                all.push((name.clone(), checked.map_err(|e| about(name, e))?, is_user));
            }
        }
        Ok(all)
    }

    fn delete_pg_database(&mut self, name: &str) -> Result<(), Fault> {
        let mut others = self.pg().roles();
        let Some(role) = others.remove(name) else { return Ok(()) };
        self.system.pg_drop(name, &role, &others)?;
        Ok(self.save_pg(|s| {
            s.databases.remove(name);
        })?)
    }

    fn delete_pg_user(&mut self, name: &str) -> Result<(), Fault> {
        let roles = self.pg().roles();
        self.system.pg_user_drop(name, &roles)?;
        Ok(self.save_pg(|s| {
            s.users.remove(name);
            s.databases.values_mut().for_each(|d| {
                d.users.remove(name);
            });
        })?)
    }

    fn change_pg_access(&mut self, database: &str, user: &str, allowed: bool) -> Result<(), Failure> {
        let Some(entry) = self.pg().databases.get(database).cloned() else { return reject("The database is gone.") };
        let before = entry.users.contains(user);
        self.system.pg_access(database, &entry.role, user, allowed).map_err(failed("change the privileges"))?;
        self.save_pg(|s| {
            if let Some(d) = s.databases.get_mut(database) {
                if allowed {
                    d.users.insert(user.into());
                } else {
                    d.users.remove(user);
                }
            }
        })
        .map_err(|e| {
            undo("the privileges", self.system.pg_access(database, &entry.role, user, before));
            internal("save the privileges")(e)
        })
    }

    /// Makes sure that the account has a database user of its own name, for the web tool.
    pub(crate) fn prepare_pg_login(&mut self, account: &str) -> Result<(), Failure> {
        let databases: Vec<(String, String)> =
            self.pg().databases_of(account).map(|(n, d)| (n.clone(), d.role.clone())).collect();
        if databases.is_empty() {
            return reject("The account has no PostgreSQL database yet.");
        }
        if self.pg().logins.contains(account) {
            return Ok(());
        }
        self.system.pg_login_create(account).map_err(failed("create the user for the web tool"))?;
        let ready = databases.iter().try_for_each(|(d, role)| self.system.pg_access(d, role, account, true));
        let ready = ready.and_then(|()| {
            Ok(self.save_pg(|s| {
                s.logins.insert(account.into());
            })?)
        });
        ready.map_err(|e| {
            undo("the user for the web tool", self.system.pg_user_drop(account, &self.store.state.pg.roles()));
            failed("open the databases for the web tool")(e)
        })
    }

    fn reapply_pg(&mut self, account: &str) -> Result<(), Fault> {
        let mut users: Vec<String> = self.pg().users_of(account).cloned().collect();
        let databases: Vec<(String, Owned)> =
            self.pg().databases_of(account).map(|(n, d)| (n.clone(), d.clone())).collect();
        for (database, d) in &databases {
            for user in &users {
                self.system.pg_access(database, &d.role, user, d.users.contains(user))?;
            }
        }
        if let Some(login) = self.pg().login(account) {
            for (database, d) in &databases {
                self.system.pg_access(database, &d.role, login, true)?;
            }
            users.push(login.into());
        }
        let locked = self.store.state.accounts.get(account).is_some_and(|a| a.suspension.is_some());
        let users: Vec<&str> = users.iter().map(String::as_str).collect();
        self.system.pg_users_lock(&users, locked)
    }
}

/// Like the function of the other database server.
pub(crate) fn for_app<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    database: &str,
    user: &str,
    new: bool,
    password: &str,
) -> Result<(), Failure> {
    if new {
        p.create_pg_database(account, database)?;
    }
    let rest = p.create_pg_user(account, user, password).and_then(|()| p.change_pg_access(database, user, true));
    if let Err(e) = rest {
        if p.pg().users.contains_key(user) {
            undo("the new database user", p.delete_pg_user(user));
        }
        if new {
            undo("the new database", p.delete_pg_database(database));
        }
        return Err(e);
    }
    Ok(())
}

/// The complete names of a database and its user for an app, and whether each is taken.
pub(crate) fn names_for_app<S: system::System>(
    p: &Inner<S>,
    account: &str,
    app: &str,
) -> Result<([String; 2], [bool; 2]), Failure> {
    let (database, user) =
        (p.new_pg_name(account, app, false)?, p.new_pg_name(account, &format!("{app}_user"), false)?);
    let taken = [p.pg().databases.contains_key(&database), p.pg().users.contains_key(&user)];
    Ok(([database, user], taken))
}

pub(crate) fn is_own<S: system::System>(p: &Inner<S>, account: &str, name: &str, is_user: bool) -> bool {
    if is_user { p.pg().user(account, name).is_ok() } else { p.pg().database(account, name).is_ok() }
}

/// Deletes what `for_app` made. The customer may have deleted it already.
pub(crate) fn delete_own<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    name: &str,
    is_user: bool,
) -> io::Result<()> {
    match (is_own(p, account, name, is_user), is_user) {
        (false, _) => Ok(()),
        (true, true) => p.delete_pg_user(name).map_err(Fault::into_io),
        (true, false) => p.delete_pg_database(name).map_err(Fault::into_io),
    }
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Everything => {
            caller.need("all")?;
            let s = p.pg();
            Ok(Reply::Everything {
                databases: s.databases.iter().map(|(n, d)| describe(n, d)).collect(),
                users: s.users.iter().map(|(n, o)| s.describe_user(n, o)).collect(),
            })
        }
        Op::Restrictions { account } => {
            p.customer(caller, &account)?;
            Ok(Reply::Restrictions { prefix: prefix(&account, 16), length: LENGTH as u64 })
        }
        Op::Databases { account } => {
            p.customer(caller, &account)?;
            let mut all: Vec<Database> = p.pg().databases_of(&account).map(|(n, d)| describe(n, d)).collect();
            let names: Vec<&str> = all.iter().map(|d| d.name.as_str()).collect();
            // An account without databases gets an answer without a server too.
            let sizes = match names.as_slice() {
                [] => BTreeMap::new(),
                names => p.system.pg_sizes(names).map_err(failed("measure the databases"))?,
            };
            for d in &mut all {
                d.bytes = sizes.get(&d.name).copied();
            }
            Ok(Reply::Databases(all))
        }
        Op::Users { account } => {
            p.customer(caller, &account)?;
            let s = p.pg();
            Ok(Reply::Users(s.users_of(&account).map(|u| s.describe_user(u, &account)).collect()))
        }
        Op::CreateDatabase { account, name } => {
            p.customer(caller, &account)?;
            let name = p.new_pg_database(&account, &name, false)?;
            p.create_pg_database(&account, &name)?;
            Ok(Reply::Done)
        }
        Op::DeleteDatabase { account, name } => {
            p.customer(caller, &account)?;
            p.pg().database(&account, &name)?;
            p.delete_pg_database(&name).map_err(failed("delete the database"))?;
            Ok(Reply::Done)
        }
        Op::RenameDatabase { account, from, to } => {
            let account = p.owner(caller, account, p.pg().databases.get(&from).map(|d| &d.owner))?;
            p.pg().database(&account, &from)?;
            let to = p.new_pg_database(&account, &to, true)?;
            p.rename_pg_database(&from, &to, false)?;
            Ok(Reply::Done)
        }
        Op::CreateUser { account, name, password } => {
            p.customer(caller, &account)?;
            let name = p.new_pg_user(&account, &name, false)?;
            strength::require(p, Use::Postgres, &password.0)?;
            p.create_pg_user(&account, &name, &password.0)?;
            Ok(Reply::Done)
        }
        Op::DeleteUser { account, name } => {
            p.customer(caller, &account)?;
            p.pg().user(&account, &name)?;
            p.delete_pg_user(&name).map_err(failed("delete the database user"))?;
            Ok(Reply::Done)
        }
        Op::RenameUser { account, from, to, password } => {
            let account = p.owner(caller, account, p.pg().users.get(&from))?;
            p.pg().user(&account, &from)?;
            let to = p.new_pg_user(&account, &to, true)?;
            if let Some(new) = &password {
                check_password(&new.0)?;
                strength::require(p, Use::Postgres, &new.0)?;
            }
            p.rename_pg_user(&account, &from, &to, false)?;
            if let Some(new) = password
                && let Err(e) = p.system.pg_user_password(&to, &new.0)
            {
                panelkeel_log::error!("the user has its new name, but not its new password: {}", e.into_io());
                return reject("The user was renamed, but keeps the old password. Set the password again.");
            }
            Ok(Reply::Done)
        }
        Op::SetPassword { account, name, password } => {
            let account = p.owner(caller, account, p.pg().users.get(&name))?;
            p.pg().user(&account, &name)?;
            check_password(&password.0)?;
            strength::require(p, Use::Postgres, &password.0)?;
            p.system.pg_user_password(&name, &password.0).map_err(failed("change the password"))?;
            Ok(Reply::Done)
        }
        Op::Access { account, database, user, allowed } => {
            p.customer(caller, &account)?;
            p.pg().database(&account, &database)?;
            p.pg().user(&account, &user)?;
            p.change_pg_access(&database, &user, allowed)?;
            Ok(Reply::Done)
        }
        Op::Reapply { account } => {
            p.customer(caller, &account)?;
            p.reapply_pg(&account).map_err(failed("update the privileges"))?;
            Ok(Reply::Done)
        }
    }
}

/// Takes away the web tool's own database user. It gets another one when somebody opens it.
pub(crate) fn drop_login<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.pg().logins.contains(user) {
        let roles = p.pg().roles();
        p.system.pg_user_drop(user, &roles).map_err(Fault::into_io)?;
        p.save_pg(|s| {
            s.logins.remove(user);
        })?;
    }
    Ok(())
}

/// Runs before the system user goes. An account without databases never needs the server.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let users: Vec<String> = p.pg().users_of(user).cloned().collect();
    let databases: Vec<String> = p.pg().databases_of(user).map(|(n, _)| n.clone()).collect();
    // Each step is saved, so a removal that stops halfway can be repeated.
    for name in users {
        p.delete_pg_user(&name).map_err(Fault::into_io)?;
    }
    drop_login(p, user)?;
    for name in databases {
        p.delete_pg_database(&name).map_err(Fault::into_io)?;
    }
    Ok(())
}

/// Runs after an account is suspended (`true`) or unsuspended. Must be repeatable.
pub(crate) fn account_suspended<S: system::System>(p: &mut Inner<S>, user: &str, suspended: bool) -> io::Result<()> {
    let state = &p.store.state.pg;
    let users: Vec<&str> = state.users_of(user).map(String::as_str).chain(state.login(user)).collect();
    if users.is_empty() {
        return Ok(());
    }
    p.system.pg_users_lock(&users, suspended).map_err(Fault::into_io)
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// Stands for a machine without this database server.
    pub missing: bool,
    /// Name, then the role that owns what is in it.
    pub databases: BTreeMap<String, String>,
    /// User name, then password and whether it is locked.
    pub users: BTreeMap<String, (String, bool)>,
    /// Role and user.
    pub access: BTreeSet<(String, String)>,
}

impl Fake {
    fn here(&self) -> Result<(), Fault> {
        if self.missing { Fault::say("This server has no PostgreSQL.") } else { Ok(()) }
    }
}

impl System for FakeSystem {
    fn pg_create(&mut self, name: &str, role: &str) -> Result<(), Fault> {
        self.pg.here()?;
        if self.pg.databases.contains_key(name) {
            return Fault::say("exists");
        }
        self.pg.databases.insert(name.into(), role.into());
        Ok(())
    }
    fn pg_drop(&mut self, name: &str, role: &str, _: &Roles) -> Result<(), Fault> {
        self.pg.here()?;
        self.pg.databases.remove(name);
        self.pg.access.retain(|(r, _)| r != role);
        Ok(())
    }
    fn pg_rename(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        self.accounts.renaming.step().map_err(Fault::Io)?;
        self.pg.here()?;
        let role = self.pg.databases.remove(from).unwrap_or_default();
        self.pg.databases.insert(to.into(), role);
        Ok(())
    }
    fn pg_rename_again(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        if self.pg.databases.contains_key(to) { self.pg.here() } else { self.pg_rename(from, to) }
    }
    fn pg_user_there(&self, name: &str) -> Result<bool, Fault> {
        self.pg.here()?;
        Ok(self.pg.users.contains_key(name))
    }
    fn pg_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault> {
        self.pg.here()?;
        Ok(names.iter().map(|n| (n.to_string(), 7_000_000)).collect())
    }
    fn pg_user_create(&mut self, name: &str, password: &str, locked: bool) -> Result<(), Fault> {
        self.pg.here()?;
        if self.pg.users.contains_key(name) {
            return Fault::say("exists");
        }
        self.pg.users.insert(name.into(), (password.into(), locked));
        Ok(())
    }
    fn pg_login_create(&mut self, name: &str) -> Result<(), Fault> {
        self.pg_user_create(name, "only by the socket", false)
    }
    fn pg_user_drop(&mut self, name: &str, _: &Roles) -> Result<(), Fault> {
        self.pg.here()?;
        self.pg.users.remove(name);
        self.pg.access.retain(|(_, u)| u != name);
        Ok(())
    }
    fn pg_user_rename(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        self.pg.here()?;
        let entry = self.pg.users.remove(from).unwrap_or_default();
        self.pg.users.insert(to.into(), entry);
        let renamed = |u: String| if u == from { to.to_owned() } else { u };
        self.pg.access = std::mem::take(&mut self.pg.access).into_iter().map(|(r, u)| (r, renamed(u))).collect();
        Ok(())
    }
    fn pg_user_hash(&self, name: &str) -> Result<Option<String>, Fault> {
        self.pg.here()?;
        // The tests' passwords are their own hash if they look like one.
        Ok(self.pg.users.get(name).map(|(p, _)| p.clone()).filter(|p| copy::is_hash(p)))
    }
    fn pg_user_password(&mut self, name: &str, password: &str) -> Result<(), Fault> {
        self.pg.here()?;
        if let Some(u) = self.pg.users.get_mut(name) {
            u.0 = password.into();
        }
        Ok(())
    }
    fn pg_users_lock(&mut self, names: &[&str], locked: bool) -> Result<(), Fault> {
        self.pg.here()?;
        for (_, u) in self.pg.users.iter_mut().filter(|(n, _)| names.contains(&n.as_str())) {
            u.1 = locked;
        }
        Ok(())
    }
    fn pg_access(&mut self, _: &str, role: &str, user: &str, allowed: bool) -> Result<(), Fault> {
        self.pg.here()?;
        let pair = (role.to_owned(), user.to_owned());
        if allowed {
            self.pg.access.insert(pair)
        } else {
            self.pg.access.remove(&pair)
        };
        Ok(())
    }
}
