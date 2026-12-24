//! A database server for the tests, which only remembers.

use super::far::{Far, Remote, Seen};
use super::upgrade::Found;
use super::{Fault, Privileges, System, copy, mariadb};
use crate::FakeSystem;
use panelkeel_proto::db::{Process, Progress, TableMessage, Tool};
use panelkeel_proto::{Secret, link};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// Stands for a machine without a database server.
    pub missing: bool,
    pub fail_grants: bool,
    pub databases: BTreeSet<String>,
    /// Databases with views and the like.
    pub with_code: BTreeSet<String>,
    /// User name, then password and whether it is locked.
    pub users: BTreeMap<String, (String, bool)>,
    /// Database and user, then privileges.
    pub grants: BTreeMap<(String, String), Privileges>,
    /// Users that may connect from elsewhere, and from where.
    pub hosts: BTreeMap<String, Vec<String>>,
    pub fail_hosts: bool,
    pub open: bool,
    pub settings: BTreeMap<String, String>,
    pub root_password: Option<String>,
    /// Accounts whose web tools run.
    pub tools: BTreeSet<String>,
    /// The host in use, if it is another machine, and what is on the servers that are not in use.
    pub at: Option<String>,
    pub others: BTreeMap<Option<String>, Content>,
    /// Other machines that do not answer any more.
    pub silent: BTreeSet<String>,
    pub far: Arc<FakeFar>,
}

type Content = (
    BTreeSet<String>,
    BTreeMap<String, (String, bool)>,
    BTreeMap<(String, String), Privileges>,
    BTreeMap<String, Vec<String>>,
);

/// Other machines, as the tests want them.
#[derive(Default)]
pub struct FakeFar {
    /// By host: the password of the user, and what a test finds. Others do not answer.
    pub servers: Mutex<BTreeMap<String, (String, Seen)>>,
    /// What a machine answers over SSH, one after the other, and what it was asked.
    pub answers: Mutex<Vec<String>>,
    pub asked: Mutex<Vec<link::Ssh>>,
    pub upgrades: Mutex<BTreeMap<String, (String, Found)>>,
}

impl Far for FakeFar {
    fn test(&self, server: &Remote) -> Result<Seen, Fault> {
        match self.servers.lock().unwrap().get(&server.host) {
            Some((password, seen)) if *password == server.password.0 => Ok(seen.clone()),
            Some(_) => Fault::say("The database server does not accept the user or the password."),
            None => Fault::say("The database server did not answer."),
        }
    }
    fn ssh(&self, task: link::Ssh) -> io::Result<link::Answer> {
        self.asked.lock().unwrap().push(task);
        let mut answers = self.answers.lock().unwrap();
        if answers.is_empty() {
            return Ok(link::Answer::Problem("told to fail".into()));
        }
        let output = Secret(answers.remove(0));
        Ok(link::Answer::Ran { output, key: "ssh-ed25519 AAAA".into(), fingerprint: "SHA256:abc".into() })
    }
    fn forget(&self) {}
    fn start_upgrade(&self, id: &str, task: &str) -> io::Result<u32> {
        let found = Found { progress: Progress::Running, log: "Looking.\n".into(), errors: String::new() };
        self.upgrades.lock().unwrap().insert(id.into(), (task.into(), found));
        Ok(4242)
    }
    fn upgrade(&self, id: &str) -> io::Result<Option<Found>> {
        Ok(self.upgrades.lock().unwrap().get(id).map(|(_, f)| f.clone()))
    }
    fn system(&self) -> io::Result<(String, String)> {
        Ok(("ubuntu".into(), "noble".into()))
    }
}

impl Fake {
    fn here(&self) -> Result<(), Fault> {
        if self.at.as_ref().is_some_and(|host| self.silent.contains(host)) {
            return Fault::say("The database server did not answer.");
        }
        if self.missing { Fault::say("This server has no database server.") } else { Ok(()) }
    }

    fn known(&self, user: &str) -> Result<(), Fault> {
        self.here()?;
        if self.users.contains_key(user) { Ok(()) } else { Err(Fault::Sql(1396, "no such user".into())) }
    }
}

impl System for FakeSystem {
    fn db_connect(&mut self, server: Option<&Remote>) {
        let next = server.map(|s| s.host.clone());
        if next == self.db.at {
            return;
        }
        let db = &mut self.db;
        let (d, u, g, h) = db.others.remove(&next).unwrap_or_default();
        let before = (
            std::mem::replace(&mut db.databases, d),
            std::mem::replace(&mut db.users, u),
            std::mem::replace(&mut db.grants, g),
            std::mem::replace(&mut db.hosts, h),
        );
        let old = std::mem::replace(&mut db.at, next);
        db.others.insert(old, before);
    }
    fn db_far(&self) -> Arc<dyn Far> {
        self.db.far.clone()
    }
    fn db_client(&self, server: Option<&Remote>) -> io::Result<Vec<String>> {
        Ok(server.map(|s| format!("--host={}", s.host)).into_iter().collect())
    }
    fn db_processes(&self) -> Result<Vec<Process>, Fault> {
        self.db.here()?;
        let one = Process {
            id: 7,
            user: "abc_app".into(),
            host: "localhost".into(),
            database: Some("abc_shop".into()),
            command: "Query".into(),
            seconds: 3,
            state: Some("Sending data".into()),
            statement: Some("SELECT 1".into()),
        };
        Ok(vec![one])
    }
    fn db_all(&self) -> Result<(Vec<String>, Vec<String>), Fault> {
        self.db.here()?;
        Ok((self.db.databases.iter().cloned().collect(), self.db.users.keys().cloned().collect()))
    }
    fn db_grants(&self, user: &str) -> Result<BTreeMap<String, Privileges>, Fault> {
        self.db.known(user)?;
        let own = self.db.grants.iter().filter(|((_, u), _)| u == user);
        // A name after “~” stands for one that was given without escaping it.
        let written = |d: &str| d.strip_prefix('~').map_or_else(|| mariadb::pattern(d), str::to_owned);
        Ok(own.map(|((d, _), g)| (written(d), g.clone())).collect())
    }
    fn db_ungrant(&mut self, pattern: &str, user: &str) -> Result<(), Fault> {
        self.db.known(user)?;
        self.db.grants.remove(&(format!("~{pattern}"), user.to_owned()));
        Ok(())
    }
    fn db_server(&self) -> Result<(String, u16), Fault> {
        self.db.here()?;
        Ok(("10.11.14".into(), 3306))
    }
    fn db_create(&mut self, name: &str) -> Result<(), Fault> {
        self.db.here()?;
        if self.db.databases.insert(name.into()) { Ok(()) } else { Fault::say("exists") }
    }
    fn db_drop(&mut self, name: &str) -> Result<(), Fault> {
        self.db.here()?;
        self.db.databases.remove(name);
        Ok(())
    }
    fn db_rename(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault> {
        self.accounts.renaming.step().map_err(Fault::Io)?;
        self.db_create(to)?;
        for (user, g) in grants {
            self.db_grant(from, user, &Privileges::new())?;
            self.db_grant(to, user, g)?;
        }
        self.db_drop(from)
    }
    fn db_rename_again(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault> {
        self.db.here()?;
        if self.db.databases.contains(to) { Ok(()) } else { self.db_rename(from, to, grants) }
    }
    fn db_has_code(&self, name: &str) -> Result<bool, Fault> {
        self.db.here()?;
        Ok(self.db.with_code.contains(name))
    }
    fn db_user_there(&self, name: &str) -> Result<bool, Fault> {
        self.db.here()?;
        Ok(self.db.users.contains_key(name))
    }
    fn db_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault> {
        self.db.here()?;
        Ok(names.iter().map(|n| (n.to_string(), 16384)).collect())
    }
    fn db_user_create(&mut self, name: &str, password: &str, locked: bool) -> Result<(), Fault> {
        self.db.here()?;
        if self.db.users.contains_key(name) {
            return Fault::say("exists");
        }
        self.db.users.insert(name.into(), (password.into(), locked));
        Ok(())
    }
    fn db_user_drop(&mut self, name: &str) -> Result<(), Fault> {
        self.db.here()?;
        self.db.users.remove(name);
        self.db.hosts.remove(name);
        self.db.grants.retain(|(_, u), _| u != name);
        Ok(())
    }
    fn db_user_rename(&mut self, from: &str, to: &str, _: &[&str]) -> Result<(), Fault> {
        self.accounts.renaming.step().map_err(Fault::Io)?;
        self.db.known(from)?;
        let entry = self.db.users.remove(from).unwrap_or_default();
        self.db.users.insert(to.into(), entry);
        if let Some(hosts) = self.db.hosts.remove(from) {
            self.db.hosts.insert(to.into(), hosts);
        }
        let renamed = |u: String| if u == from { to.to_owned() } else { u };
        self.db.grants =
            std::mem::take(&mut self.db.grants).into_iter().map(|((d, u), g)| ((d, renamed(u)), g)).collect();
        Ok(())
    }
    fn db_user_password(&mut self, name: &str, password: &str) -> Result<(), Fault> {
        self.db.known(name)?;
        if let Some(u) = self.db.users.get_mut(name) {
            u.0 = password.into();
        }
        Ok(())
    }
    fn db_users_lock(&mut self, names: &[&str], locked: bool) -> Result<(), Fault> {
        self.db.here()?;
        for (_, u) in self.db.users.iter_mut().filter(|(n, _)| names.contains(&n.as_str())) {
            u.1 = locked;
        }
        Ok(())
    }
    fn db_privileges(&self, database: &str, user: &str) -> Result<Privileges, Fault> {
        self.db.here()?;
        Ok(self.db.grants.get(&(database.into(), user.into())).cloned().unwrap_or_default())
    }
    fn db_grant(&mut self, database: &str, user: &str, privileges: &Privileges) -> Result<(), Fault> {
        self.db.known(user)?;
        if self.db.fail_grants && !privileges.is_empty() {
            return Err(Fault::Io(io::Error::other("told to fail")));
        }
        self.db.grants.insert((database.into(), user.into()), privileges.clone());
        self.db.grants.retain(|_, g| !g.is_empty());
        Ok(())
    }
    fn db_check(&mut self, _: &str, _: bool) -> Result<Vec<TableMessage>, Fault> {
        self.db.here()?;
        Ok(vec![TableMessage { table: "table1".into(), kind: "status".into(), text: "OK".into() }])
    }
    fn db_open_to_network(&self) -> Result<bool, Fault> {
        self.db.here()?;
        Ok(self.db.open)
    }
    fn db_user_hosts(&mut self, users: &[&str], hosts: &[String]) -> Result<(), Fault> {
        for user in users {
            self.db.known(user)?;
            if self.db.fail_hosts {
                return Err(Fault::Io(io::Error::other("told to fail")));
            }
            self.db.hosts.insert(user.to_string(), hosts.to_vec());
        }
        Ok(())
    }
    fn db_code_from(&self, databases: &[&str], _: &str) -> Result<u64, Fault> {
        self.db.here()?;
        Ok(databases.len() as u64)
    }
    fn db_settings(&mut self, settings: &BTreeMap<String, String>) -> Result<bool, Fault> {
        self.db.here()?;
        self.db.settings = settings.clone();
        Ok(true)
    }
    fn db_root_password(&mut self, password: &str) -> Result<(), Fault> {
        self.db.here()?;
        self.db.root_password = Some(password.into());
        Ok(())
    }
    fn db_status(&self) -> Result<BTreeMap<String, String>, Fault> {
        self.db.here()?;
        let all = [("data", 4u64 << 30), ("memory", 16 << 30), ("innodb_buffer_pool_size", 128 << 20)];
        Ok(all.map(|(n, v)| (n.to_owned(), v.to_string())).into())
    }
    fn db_login_create(&mut self, name: &str, password: Option<&str>) -> Result<(), Fault> {
        self.db_user_create(name, password.unwrap_or("only by the socket"), false)
    }
    fn db_tool(&mut self, account: &str, _: Tool, _: Option<&str>) -> Result<String, Fault> {
        self.db.tools.insert(account.into());
        Ok(format!("/run/php/panelkeel-{account}-db.sock"))
    }
    fn db_tools_remove(&mut self, account: &str) -> io::Result<()> {
        self.db.tools.remove(account);
        Ok(())
    }
    fn db_routines(&self, databases: &[&str]) -> Result<Vec<(String, String, String)>, Fault> {
        self.db.here()?;
        let users: Vec<&String> = self.db.users.keys().collect();
        Ok(databases
            .iter()
            .flat_map(|d| users.iter().map(|u| (d.to_string(), format!("by_{u}"), format!("{u}@localhost"))))
            .collect())
    }
    fn db_charset(&self, _: &str) -> Result<(String, String), Fault> {
        self.db.here()?;
        Ok(("utf8mb4".into(), "utf8mb4_general_ci".into()))
    }
    fn db_create_as(&mut self, name: &str, _: &str, _: &str) -> Result<(), Fault> {
        self.db_create(name)
    }
    /// The tests' passwords are their own hash if they look like one.
    fn db_user_hash(&self, name: &str) -> Result<Option<String>, Fault> {
        self.db.known(name)?;
        let digest = |p: &str| format!("*{}", crate::hash(p)[..40].to_uppercase());
        Ok(self.db.users.get(name).map(|(p, _)| if copy::is_hash(p) { p.clone() } else { digest(p) }))
    }
    fn db_user_create_hash(&mut self, name: &str, hash: &str, locked: bool) -> Result<(), Fault> {
        self.db_user_create(name, hash, locked)
    }
    fn db_user_hash_set(&mut self, name: &str, hash: &str, _: Option<&str>) -> Result<(), Fault> {
        self.db_user_password(name, hash)
    }
    fn db_dump(&self, name: &str) -> Result<String, Fault> {
        self.db.here()?;
        Ok(format!("CREATE DATABASE `{name}`;\n"))
    }
}
