//! The databases and database users of one account, for its backups.

use super::{Fault, Owned, Privileges, check_name, check_privileges, failed, prefix, undo};
use crate::backup::{Move, Notes};
use crate::{Inner, internal, random_text, reject, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

const MODULE: &str = "Mysql";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    pub databases: BTreeMap<String, Database>,
    /// User name, then how its password is stored. Nothing if that is not known.
    pub users: BTreeMap<String, Option<Secret>>,
    /// Other computers that may connect, and a note for each.
    pub hosts: BTreeMap<String, String>,
    /// What this copy does not have, for people.
    #[serde(skip)]
    pub left_out: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Database {
    pub charset: String,
    pub collation: String,
    pub grants: BTreeMap<String, Privileges>,
    /// The profile of the database server that has it now.
    #[serde(skip)]
    pub server: String,
}

/// How a program loads a database: as one of the account's own database users.
#[derive(Debug, Clone)]
pub struct Access {
    pub user: String,
    pub password: Secret,
    /// The user's own password, which works all the time.
    pub hash: Option<Secret>,
    /// The server on another machine, if it is there.
    pub server: Option<super::far::Remote>,
}

/// The form that the server stores: a star and 40 hexadecimal digits.
pub(crate) fn is_hash(text: &str) -> bool {
    let digits = text.strip_prefix('*').unwrap_or_default();
    digits.len() == 40 && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_word(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Everything the account has, on all servers. An archive holds each name once; the active server comes first.
pub(crate) fn export<S: system::System>(p: &mut Inner<S>, user: &str) -> Result<Copy, Failure> {
    let mut copy = export_here(p, user)?;
    for server in p.db().servers_with(user) {
        let there =
            p.at_server(&server, |p| export_here(p, user)).map_err(internal("read another server's record"))??;
        for (name, d) in there.databases {
            match copy.databases.entry(name) {
                Entry::Occupied(e) => {
                    copy.left_out.push(format!("the database {} on the server “{server}”", e.key()));
                }
                Entry::Vacant(e) => {
                    e.insert(d);
                }
            }
        }
        for (name, hash) in there.users {
            match copy.users.entry(name) {
                Entry::Occupied(e) => copy
                    .left_out
                    .push(format!("the password of the database user {} on the server “{server}”", e.key())),
                Entry::Vacant(e) => {
                    e.insert(hash);
                }
            }
        }
        copy.hosts.extend(there.hosts.into_iter().filter(|(h, _)| !copy.hosts.contains_key(h)).collect::<Vec<_>>());
    }
    Ok(copy)
}

/// What the account has on the active server.
pub(crate) fn export_here<S: system::System>(p: &mut Inner<S>, user: &str) -> Result<Copy, Failure> {
    let server = p.db().active().to_owned();
    let mut copy = Copy { hosts: p.db().hosts.get(user).cloned().unwrap_or_default(), ..Copy::default() };
    for (name, d) in p.db().databases_of(user) {
        let (charset, collation) = p.system.db_charset(name).map_err(failed("read a database"))?;
        copy.databases
            .insert(name.clone(), Database { charset, collation, grants: d.grants.clone(), server: server.clone() });
    }
    for name in p.db().users_of(user) {
        let hash = p.system.db_user_hash(name).map_err(failed("read a database user"))?;
        copy.users.insert(name.clone(), hash.map(Secret));
    }
    Ok(copy)
}

/// The statements that make these users and privileges, for other tools. This server never runs them.
pub(crate) fn statements(copy: &Copy) -> String {
    let mut out = String::new();
    for (user, hash) in &copy.users {
        if let Some(h) = hash.as_ref().filter(|h| is_hash(&h.0)) {
            out += &format!("GRANT USAGE ON *.* TO '{user}'@'localhost' IDENTIFIED BY PASSWORD '{}';\n", h.0);
        }
    }
    for (name, d) in &copy.databases {
        for (user, privileges) in &d.grants {
            let list = privileges.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
            out += &format!("GRANT {list} ON `{}`.* TO '{user}'@'localhost';\n", name.replace('_', "\\_"));
        }
    }
    out
}

pub(crate) fn count<S>(p: &Inner<S>, user: &str) -> u64 {
    p.store.state.db.count_everywhere(user)
}

/// The name that something has here. Another account name changes the beginning.
pub(crate) fn renamed(name: &str, to: &Move) -> String {
    with_prefix_of(name, &to.old_user, &to.user)
}

pub(crate) fn with_prefix_of(name: &str, old: &str, new: &str) -> String {
    for size in [16, 8] {
        if old != new
            && let Some(rest) = name.strip_prefix(&prefix(old, size))
        {
            return format!("{}{rest}", prefix(new, size));
        }
    }
    name.into()
}

/// Makes the users and the empty databases. Returns the databases to fill: the name in the archive and the one here.
pub(crate) fn import<S: system::System>(
    p: &mut Inner<S>,
    to: &Move,
    copy: &Copy,
    notes: &mut Notes,
) -> Vec<(String, String)> {
    let account = &to.user;
    if copy.databases.is_empty() && copy.users.is_empty() && copy.hosts.is_empty() {
        return vec![];
    }
    for (old, hash) in &copy.users {
        let what = format!("The database user {old}");
        let done = own_name(p, account, &renamed(old, to), false).and_then(|name| {
            user(p, account, &name, hash.as_ref())?;
            Ok(name)
        });
        let Some(name) = notes.failure(MODULE, &what, done) else { continue };
        if hash.as_ref().is_none_or(|h| !is_hash(&h.0)) {
            notes.add(MODULE, Outcome::Altered, format!("{what} has a new, unknown password. Set one."));
        }
        if name != *old {
            notes.add(
                MODULE,
                Outcome::Altered,
                format!("{what} is now {name}. Programs that use it need the new name."),
            );
        }
    }
    notes.failure(MODULE, "The access from other computers", hosts(p, account, &copy.hosts));
    let mut out = Vec::new();
    for (old, d) in &copy.databases {
        let what = format!("The database {old}");
        let done = own_name(p, account, &renamed(old, to), true).and_then(|name| {
            if p.db().database(account, &name).is_err() {
                database(p, account, &name, d)?;
            }
            Ok(name)
        });
        let Some(name) = notes.failure(MODULE, &what, done) else { continue };
        if name != *old {
            notes.add(
                MODULE,
                Outcome::Altered,
                format!("{what} is now {name}. Programs that use it need the new name."),
            );
        }
        out.push((old.clone(), name));
    }
    out
}

/// Gives the privileges of the archive. After the data, so that nobody uses a database that is half full.
pub(crate) fn grant<S: system::System>(p: &mut Inner<S>, to: &Move, name: &str, d: &Database, notes: &mut Notes) {
    for (user, privileges) in &d.grants {
        let user = renamed(user, to);
        let done = p.db().user(&to.user, &user).and_then(|()| {
            let wanted: Vec<String> = privileges.iter().cloned().collect();
            p.set_privileges(name, &user, check_privileges(&wanted)?)
        });
        notes.failure(MODULE, &format!("The privileges of {user} on {name}"), done);
    }
}

/// A name that the account may use, whether it is new or not.
fn own_name<S: system::System>(p: &Inner<S>, account: &str, name: &str, database: bool) -> Result<String, Failure> {
    let (max, twice) = if database { (super::DATABASE_LENGTH, true) } else { (super::USER_LENGTH, false) };
    let name = p.new_name(account, name, None, max, twice)?;
    let own = prefix(account, if name.starts_with(&prefix(account, 16)) { 16 } else { 8 });
    check_name(&own, &name, max, twice)?;
    Ok(name)
}

fn user<S: system::System>(p: &mut Inner<S>, account: &str, name: &str, hash: Option<&Secret>) -> Result<(), Failure> {
    let hash = hash.filter(|h| is_hash(&h.0));
    match p.db().users.get(name) {
        Some(owner) if owner != account => return reject("Another account has a database user with this name."),
        Some(_) => {
            let Some(hash) = hash else { return Ok(()) };
            return p.system.db_user_hash_set(name, &hash.0, None).map_err(failed("set the password"));
        }
        None => {}
    }
    let locked = p.account(account)?.suspension.is_some();
    let made = match hash {
        Some(h) => p.system.db_user_create_hash(name, &h.0, locked),
        None => {
            let password = random_text(30, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                .map_err(internal("generate a password"))?;
            p.system.db_user_create(name, &password, locked)
        }
    };
    made.map_err(failed("create the database user"))?;
    p.save_db(|s| {
        s.users.insert(name.into(), account.into());
    })
    .map_err(|e| {
        undo("the new database user", p.system.db_user_drop(name));
        internal("save the database user")(e)
    })
}

/// Lets the account's users in from the hosts of the archive, besides those that it has now.
fn hosts<S: system::System>(p: &mut Inner<S>, account: &str, wanted: &BTreeMap<String, String>) -> Result<(), Failure> {
    let there = p.db().server_hosts(account);
    if !there.is_empty() {
        // The users that were made a moment ago do not have them yet.
        let users: Vec<String> = p.db().users_of(account).cloned().collect();
        let users: Vec<&str> = users.iter().map(String::as_str).collect();
        p.system.db_user_hosts(&users, &there).map_err(failed("let the users in from other computers"))?;
    }
    for (host, note) in wanted {
        if p.db().hosts.get(account).is_none_or(|h| !h.contains_key(host)) {
            p.add_host(account, host)?;
            p.set_host_note(account, host, note.clone())?;
        }
    }
    Ok(())
}

fn database<S: system::System>(p: &mut Inner<S>, account: &str, name: &str, d: &Database) -> Result<(), Failure> {
    if p.db().databases.contains_key(name) {
        return reject("Another account has a database with this name.");
    }
    let used = p.db().count_everywhere(account);
    if p.account(account)?.limits.databases.is_some_and(|max| used >= max) {
        return reject("The account has reached its limit of databases.");
    }
    let made = if is_word(&d.charset) && is_word(&d.collation) {
        p.system.db_create_as(name, &d.charset, &d.collation)
    } else {
        p.system.db_create(name)
    };
    made.map_err(failed("create the database"))?;
    let entry = Owned { owner: account.into(), ..Owned::default() };
    p.save_db(|s| {
        s.databases.insert(name.into(), entry);
    })
    .map_err(|e| {
        undo("the new database", p.system.db_drop(name));
        internal("save the database")(e)
    })
}

/// Refuses a database that the account has on another server than the one in use.
pub(crate) fn must_be_here<S>(p: &Inner<S>, account: &str, name: &str) -> Result<(), Failure> {
    let db = &p.store.state.db;
    if db.server_of(account, name, false).is_some() { db.database(account, name).map(|_| ()) } else { Ok(()) }
}

/// Makes a database of the account empty. Its users keep their access.
pub(crate) fn empty<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    name: &str,
    d: &Database,
) -> Result<(), Failure> {
    p.db().database(account, name)?;
    p.system.db_drop(name).map_err(failed("empty the database"))?;
    let made = if is_word(&d.charset) && is_word(&d.collation) {
        p.system.db_create_as(name, &d.charset, &d.collation)
    } else {
        p.system.db_create(name)
    };
    made.map_err(failed("create the database"))
}

/// Lets one of the account's database users in with a second, random password,
/// so that a program can fill the database with exactly that user's rights.
/// Code in the dump then belongs to a user that stays.
pub(crate) fn open<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    name: &str,
    d: &Database,
    to: &Move,
) -> Result<Access, Failure> {
    p.db().database(account, name)?;
    if p.account(account)?.suspension.is_some() {
        return reject("The account is suspended, so its database users cannot sign in.");
    }
    let server = p.db().remote_of(p.db().active());
    let password = Secret(
        random_text(40, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            .map_err(internal("generate a password"))?,
    );
    let named = d.grants.iter().max_by_key(|(_, g)| g.len()).map(|(u, _)| renamed(u, to));
    let mine: Vec<String> = p.db().users_of(account).cloned().collect();
    let user = named.filter(|u| mine.contains(u)).or_else(|| mine.first().cloned());
    let access = match user {
        Some(user) => match p.system.db_user_hash(&user).map_err(failed("read a database user"))? {
            Some(hash) => {
                p.system.db_user_hash_set(&user, &hash, Some(&password.0)).map_err(failed("open the database"))?;
                Some(Access { user, password: password.clone(), hash: Some(Secret(hash)), server: server.clone() })
            }
            None => None,
        },
        None => None,
    };
    let access = match access {
        Some(a) => a,
        None => {
            let user = format!("{}restore", prefix(account, 16));
            if p.db().users.contains_key(&user) {
                return reject("No database user of the account can load the database.");
            }
            // Left over if the panel was stopped in the middle.
            p.system.db_user_drop(&user).map_err(failed("open the database"))?;
            p.system.db_user_create(&user, &password.0, false).map_err(failed("open the database"))?;
            Access { user, password, hash: None, server }
        }
    };
    let all = super::PRIVILEGES.iter().map(ToString::to_string).collect();
    p.system.db_grant(name, &access.user, &all).map_err(failed("open the database"))?;
    Ok(access)
}

/// Takes back what `open` did.
pub(crate) fn close<S: system::System>(p: &mut Inner<S>, name: &str, access: &Access) {
    let before = p.db().databases.get(name).and_then(|d| d.grants.get(&access.user)).cloned().unwrap_or_default();
    let done: Result<(), Fault> = match &access.hash {
        Some(hash) => p
            .system
            .db_user_hash_set(&access.user, &hash.0, None)
            .and_then(|()| p.system.db_grant(name, &access.user, &before)),
        None => {
            p.system.db_grant(name, &access.user, &Privileges::new()).and_then(|()| p.system.db_user_drop(&access.user))
        }
    };
    undo("the access for loading a database", done);
}

/// After a stop in the middle of a restore: every user has its own password and privileges again.
pub(crate) fn repair<S: system::System>(p: &mut Inner<S>, account: &str) {
    let users: Vec<String> = p.db().users_of(account).cloned().collect();
    let mut done = Ok(());
    for u in &users {
        if let Ok(Some(hash)) = p.system.db_user_hash(u) {
            done = done.and(p.system.db_user_hash_set(u, &hash, None));
        }
    }
    let temporary = format!("{}restore", prefix(account, 16));
    if !users.contains(&temporary) {
        done = done.and(p.system.db_user_drop(&temporary));
    }
    undo("the access for loading a database", done.and_then(|()| p.reapply(account)));
}

/// Whether there is nothing to ask the database server for. Some servers have none.
pub(crate) fn is_empty<S: system::System>(p: &Inner<S>, user: &str) -> bool {
    has_nothing_here(p, user) && p.db().servers_with(user).is_empty()
}

pub(super) fn has_nothing_here<S: system::System>(p: &Inner<S>, user: &str) -> bool {
    let db = p.db();
    db.databases_of(user).next().is_none()
        && db.users_of(user).next().is_none()
        && !db.hosts.contains_key(user)
        && db.login(user).is_none()
}

pub(crate) fn names<S>(p: &Inner<S>, user: &str) -> Vec<String> {
    p.store.state.db.databases_of(user).map(|(n, _)| n.clone()).collect()
}

pub(crate) fn users<S>(p: &Inner<S>, user: &str) -> Vec<String> {
    p.store.state.db.users_of(user).cloned().collect()
}

/// A database like this one, with another name and nobody who may use it.
pub(crate) fn like<S: system::System>(p: &Inner<S>, account: &str, old: &str, new: &str) -> Result<Copy, Failure> {
    p.db().database(account, old)?;
    let (charset, collation) = p.system.db_charset(old).map_err(failed("read a database"))?;
    let database = Database { charset, collation, ..Database::default() };
    Ok(Copy { databases: [(new.to_owned(), database)].into(), ..Copy::default() })
}

/// Gives databases and users to another account. They keep their names and
/// passwords, so that a website finds them where they were. A user keeps its
/// privileges only where it goes with the database.
pub(crate) fn hand_over<S: system::System>(
    p: &mut Inner<S>,
    from: &str,
    to: &str,
    databases: &[String],
    users: &[String],
    notes: &mut Notes,
) -> Result<(), Failure> {
    let mut lost = vec![];
    for (name, d) in p.db().databases_of(from) {
        let goes = databases.contains(name);
        lost.extend(d.grants.keys().filter(|u| users.contains(u) != goes).map(|u| (name.clone(), u.clone())));
    }
    for name in databases {
        p.db().database(from, name)?;
    }
    for name in users {
        p.db().user(from, name)?;
    }
    for (database, user) in &lost {
        p.set_privileges(database, user, Privileges::new())?;
        let text = format!("{user} cannot use {database} any more, because they are in different accounts now.");
        notes.add(MODULE, Outcome::Altered, text);
    }
    if let Some(login) = p.db().login(from).map(str::to_owned) {
        for name in databases {
            p.system.db_grant(name, &login, &Privileges::new()).map_err(failed("change the privileges"))?;
        }
    }
    p.save_db(|s| {
        for name in databases {
            if let Some(d) = s.databases.get_mut(name) {
                d.owner = to.into();
            }
        }
        for name in users {
            s.users.insert(name.clone(), to.into());
        }
    })
    .map_err(internal("save the change"))?;
    // Also takes the old account's other computers away from the users.
    p.reapply(to).map_err(failed("change the database users"))
}
