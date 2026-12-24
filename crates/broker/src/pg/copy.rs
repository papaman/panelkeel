//! The PostgreSQL databases and users of one account, for its backups.
//!
//! Dumps are made and loaded by the account's own system user, whom the server
//! knows by its socket, with a database user that has no rights elsewhere. So
//! code in a customer's database never runs with the server's rights.

use super::{prefix, undo};
use crate::backup::{Move, Notes};
use crate::db::{copy::renamed, failed};
use crate::{Inner, internal, random_text, reject, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MODULE: &str = "Postgres";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    /// Database, then the users with access.
    pub databases: BTreeMap<String, BTreeSet<String>>,
    /// User name, then how its password is stored. Nothing if that is not known.
    pub users: BTreeMap<String, Option<Secret>>,
}

/// The form that the server stores: `SCRAM-SHA-256$ROUNDS:SALT$KEY:KEY`.
pub(super) fn is_hash(text: &str) -> bool {
    let parts: Vec<&str> = text.split(['$', ':']).collect();
    let base64 = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    // More rounds than this would let a sign-in use up a processor.
    let rounds = |t: &str| t.parse::<u32>().is_ok_and(|n| (4096..=100_000).contains(&n));
    match parts.as_slice() {
        ["SCRAM-SHA-256", n, salt, one, two] => {
            text.len() < 400 && rounds(n) && base64(salt) && base64(one) && base64(two)
        }
        _ => false,
    }
}

/// Nothing if the account has none, so that a server without PostgreSQL is not asked.
pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Result<Option<Copy>, Failure> {
    let mut copy = Copy::default();
    for (name, d) in p.pg().databases_of(user) {
        copy.databases.insert(name.clone(), d.users.clone());
    }
    for name in p.pg().users_of(user) {
        let hash = p.system.pg_user_hash(name).map_err(failed("read a database user"))?;
        copy.users.insert(name.clone(), hash.map(Secret));
    }
    Ok((!copy.databases.is_empty() || !copy.users.is_empty()).then_some(copy))
}

/// Lets the account's own user in, also while the account is suspended.
pub(crate) fn open<S: system::System>(p: &mut Inner<S>, account: &str) -> Result<(), Failure> {
    p.prepare_pg_login(account)?;
    if p.account(account)?.suspension.is_some() {
        p.system.pg_users_lock(&[account], false).map_err(failed("open the database"))?;
    }
    Ok(())
}

/// Takes back what `open` did.
pub(crate) fn close<S: system::System>(p: &mut Inner<S>, account: &str) {
    if p.account(account).is_ok_and(|a| a.suspension.is_some()) {
        undo("the access for a backup", p.system.pg_users_lock(&[account], true));
    }
}

pub(crate) fn import_users<S: system::System>(p: &mut Inner<S>, to: &Move, copy: &Copy, notes: &mut Notes) {
    for (old, hash) in &copy.users {
        let what = format!("The PostgreSQL user {old}");
        let hash = hash.as_ref().filter(|h| is_hash(&h.0));
        let Some(name) = notes.failure(MODULE, &what, user(p, &to.user, &renamed(old, to), hash)) else { continue };
        if hash.is_none() {
            notes.add(MODULE, Outcome::Altered, format!("{what} has a new, unknown password. Set one."));
        }
        changed_name(&what, old, &name, notes);
    }
}

fn changed_name(what: &str, old: &str, name: &str, notes: &mut Notes) {
    if name != old {
        let text = format!("{what} is now {name}. Programs that use it need the new name.");
        notes.add(MODULE, Outcome::Altered, text);
    }
}

fn user<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    name: &str,
    hash: Option<&Secret>,
) -> Result<String, Failure> {
    let name = p.new_pg_name(account, name, true)?;
    if p.pg().users.contains_key(&name) {
        p.pg().user(account, &name)?;
        if let Some(h) = hash {
            p.system.pg_user_password(&name, &h.0).map_err(failed("set the password"))?;
        }
        return Ok(name);
    }
    let password = match hash {
        Some(h) => h.0.clone(),
        None => random_text(30, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            .map_err(internal("generate a password"))?,
    };
    p.add_pg_user(account, &name, &password)?;
    Ok(name)
}

fn temporary(account: &str) -> String {
    format!("{}panelkeel_restore", prefix(account, 16))
}

/// Removes what a stop in the middle of a restore left over.
pub(crate) fn repair<S: system::System>(p: &mut Inner<S>, account: &str) {
    let temporary = temporary(account);
    if p.pg().database(account, &temporary).is_ok() {
        undo("an unfinished database", p.delete_pg_database(&temporary));
    }
    close(p, account);
}

/// A database that is being filled. It takes the place of the one with the
/// final name only when it is complete, so a bad archive destroys nothing.
pub(crate) struct Filling {
    pub name: String,
    pub temporary: String,
}

pub(crate) fn begin<S: system::System>(p: &mut Inner<S>, to: &Move, old: &str) -> Result<Filling, Failure> {
    let account = &to.user;
    let name = p.new_pg_name(account, &renamed(old, to), true)?;
    let temporary = temporary(account);
    if p.pg().databases.contains_key(&temporary) {
        return reject(format!("A restore needs the name “{temporary}”. Rename or delete that database."));
    }
    if p.pg().databases.contains_key(&name) {
        p.pg().database(account, &name)?;
    } else {
        p.room_for_pg_database(account)?;
    }
    p.add_pg_database(account, &temporary)?;
    if let Err(e) = open(p, account) {
        undo("the unfinished database", p.delete_pg_database(&temporary));
        return Err(e);
    }
    Ok(Filling { name, temporary })
}

/// Puts the new database in its place, or removes it if it was not filled.
pub(crate) fn finish<S: system::System>(
    p: &mut Inner<S>,
    to: &Move,
    f: &Filling,
    old: &str,
    users: &BTreeSet<String>,
    filled: Result<(), Failure>,
    notes: &mut Notes,
) {
    let what = format!("The PostgreSQL database {old}");
    let placed = filled.and_then(|()| {
        p.delete_pg_database(&f.name).map_err(failed("replace the database"))?;
        p.rename_pg_database(&f.temporary, &f.name, false)
    });
    if placed.is_err() {
        undo("the unfinished database", p.delete_pg_database(&f.temporary));
    }
    if notes.failure(MODULE, &what, placed).is_none() {
        return;
    }
    notes.add(MODULE, Outcome::Restored, format!("{what} was filled."));
    changed_name(&what, old, &f.name, notes);
    for user in users {
        let user = renamed(user, to);
        let done = p.pg().user(&to.user, &user).and_then(|()| p.change_pg_access(&f.name, &user, true));
        notes.failure(MODULE, &format!("The access of {user} to {}", f.name), done);
    }
}

impl<S: system::System> Inner<S> {
    pub(super) fn room_for_pg_database(&self, account: &str) -> Result<(), Failure> {
        // Documented: the package's limit counts each type of database on its own.
        let used = self.pg().databases_of(account).count() as u64;
        if self.account(account)?.limits.databases.is_some_and(|max| used >= max) {
            return reject("The account has reached its limit of databases.");
        }
        Ok(())
    }

    /// `again`: an earlier try may have been cut off anywhere.
    pub(crate) fn rename_pg_database(&mut self, from: &str, to: &str, again: bool) -> Result<(), Failure> {
        if !self.pg().databases.contains_key(from) {
            return Ok(());
        }
        match again {
            true => self.system.pg_rename_again(from, to),
            false => self.system.pg_rename(from, to),
        }
        .map_err(failed("rename the database"))?;
        let saved = self.save_pg(|s| {
            if let Some(d) = s.databases.remove(from) {
                s.databases.insert(to.into(), d);
            }
        });
        saved.map_err(|e| {
            undo("the renaming", self.system.pg_rename(to, from));
            internal("save the new name")(e)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_finished_hashes_are_taken() {
        let good = "SCRAM-SHA-256$4096:c2FsdA==$a2V5+/k=:c2Vj";
        assert!(is_hash(good));
        for bad in [
            "",
            "secret",
            "md5d41d8cd98f00b204e9800998ecf8427e",
            "SCRAM-SHA-256$4096:c2FsdA==$a2V5",
            "SCRAM-SHA-256$4096:c2FsdA==$a2V5:x'; DROP",
            "SCRAM-SHA-256$2000000000:c2FsdA==$a2V5:c2Vj",
        ] {
            assert!(!is_hash(bad), "{bad}");
        }
    }
}
