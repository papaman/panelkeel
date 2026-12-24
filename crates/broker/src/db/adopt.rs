//! Databases and users that somebody made on the server without the panel, and
//! how an administrator gives them to an account.

use super::{Fault, PRIVILEGES, Privileges, failed, mariadb, prefix, undo};
use crate::{Inner, internal, reject, system};
use panelkeel_proto::{Failure, db::Reply};
use std::collections::{BTreeMap, BTreeSet};

impl<S: system::System> Inner<S> {
    pub(super) fn unowned(&self) -> Result<(Vec<String>, Vec<String>), Failure> {
        let (mut databases, mut users) = self.system.db_all().map_err(failed("list the databases"))?;
        let s = self.db();
        databases.retain(|d| !s.databases.contains_key(d));
        // An account's name is kept for its own user of the web tools.
        users.retain(|u| !s.users.contains_key(u) && !self.store.state.accounts.contains_key(u));
        databases.sort();
        users.sort();
        Ok((databases, users))
    }

    fn check_adopted(&self, account: &str, what: &str, name: &str, free: &[String]) -> Result<(), Failure> {
        let shown = name.escape_debug();
        if !free.iter().any(|f| f == name) {
            return reject(format!(
                "There is no {what} “{shown}” without an account. Users with more than plain access to whole databases \
                 are left out."
            ));
        }
        if !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)) || name.len() > 64 {
            return reject(format!("The name of the {what} “{shown}” has characters that the panel cannot use."));
        }
        let mut others = self.store.state.accounts.keys().filter(|a| *a != account);
        if others.any(|a| name.starts_with(&prefix(a, 16)) && !name.starts_with(&prefix(account, 16))) {
            return reject(format!("The name of the {what} “{shown}” begins with another account's prefix."));
        }
        Ok(())
    }

    pub(super) fn adopt_databases(
        &mut self,
        account: &str,
        databases: Vec<String>,
        users: Vec<String>,
    ) -> Result<Reply, Failure> {
        self.account(account)?;
        if databases.is_empty() && users.is_empty() {
            return reject("Name at least one database or database user.");
        }
        let (free_databases, free_users) = self.unowned()?;
        databases.iter().try_for_each(|d| self.check_adopted(account, "database", d, &free_databases))?;
        users.iter().try_for_each(|u| self.check_adopted(account, "database user", u, &free_users))?;
        let theirs: BTreeSet<&String> =
            databases.iter().chain(self.db().databases_of(account).map(|(n, _)| n)).collect();
        let mut grants = BTreeMap::<String, BTreeMap<String, Privileges>>::new();
        let mut loose = vec![];
        for user in &free_users {
            let given = self.system.db_grants(user).map_err(failed("read the privileges"))?;
            for (pattern, privileges) in given {
                let adopted = users.contains(user);
                // By hand, a name is mostly written as it is. Then each “_” in it stands for any character, so
                // the rights are given anew for this database alone.
                let database = match adopted {
                    true => theirs.iter().find(|d| mariadb::pattern(d) == pattern || ***d == pattern),
                    false => theirs.iter().find(|d| mariadb::covers(&pattern, d)),
                };
                match (database, adopted) {
                    (Some(d), true) => {
                        let known = privileges.into_iter().filter(|p| PRIVILEGES.contains(&p.as_str()));
                        grants.entry(d.to_string()).or_default().entry(user.clone()).or_default().extend(known);
                        if mariadb::pattern(d) != pattern {
                            loose.push((pattern, user.clone()));
                        }
                    }
                    // The customer could set a password for this user, and so reach what is not theirs.
                    (None, true) => {
                        return reject(format!(
                            "The database user “{user}” may also use “{}”, which would not belong to the account.",
                            pattern.escape_debug()
                        ));
                    }
                    (Some(d), false) => {
                        return reject(format!(
                            "The database user “{user}” may use the database “{d}”. Give both to the account, \
                             or take the access away first."
                        ));
                    }
                    (None, false) => {}
                }
            }
        }
        let names: Vec<&str> = users.iter().map(String::as_str).collect();
        let locked = self.account(account)?.suspension.is_some();
        let hosts = self.db().server_hosts(account);
        let login = self.db().login(account).map(str::to_owned);
        let done = (|| -> Result<(), Fault> {
            for (database, given) in &grants {
                for (user, privileges) in given {
                    self.system.db_grant(database, user, privileges)?;
                }
            }
            for (pattern, user) in &loose {
                self.system.db_ungrant(pattern, user)?;
            }
            for database in login.iter().flat_map(|_| &databases) {
                self.system.db_grant(database, account, &super::everything())?;
            }
            // The entries for other computers can have rights and passwords of their own, so they are replaced.
            self.system.db_user_hosts(&names, &hosts)?;
            self.system.db_users_lock(&names, locked)?;
            Ok(self.save_db(|s| {
                for d in &databases {
                    s.databases.entry(d.clone()).or_default().owner = account.into();
                }
                s.users.extend(users.iter().map(|u| (u.clone(), account.to_owned())));
                for (database, given) in grants.clone() {
                    let given = given.into_iter().filter(|(_, g)| !g.is_empty());
                    s.databases.entry(database).or_default().grants.extend(given);
                }
            })?)
        })();
        if let Err(e) = done {
            // Nobody but the account's own user got anything new.
            for database in login.iter().flat_map(|_| &databases) {
                undo("the access of the web tools", self.system.db_grant(database, account, &Privileges::new()));
            }
            return match e {
                Fault::Io(e) => Err(internal("save the new owner")(e)),
                e => Err(failed("give the databases to the account")(e)),
            };
        }
        Ok(Reply::Done)
    }
}
