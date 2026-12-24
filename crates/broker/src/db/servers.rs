//! Which database servers the panel knows, and which one is active.
//!
//! New databases are made on the active server. Those on the others stay there
//! and go on working. The panel keeps a record for each server, so that the
//! end or the suspension of an account counts everywhere.

use super::far::{Remote, Seen};
use super::{Owned, State, failed};
use crate::{Caller, Inner, Panel, internal, now, random_text, reject, system, validate};
use panelkeel_proto::db::{Change, KnownServer, Op, Progress, Reply, Server, SshLogin, Step};
use panelkeel_proto::link::{self, Answer, Root};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// The name of this machine's own server.
pub(crate) const LOCAL: &str = "localhost";
const MOST_SERVERS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    server: Server,
    /// From the last test.
    #[serde(default)]
    version: String,
    #[serde(default)]
    supported: bool,
    #[serde(default)]
    seen_as: String,
}

/// What the accounts have on a server that is not active.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    databases: BTreeMap<String, Owned>,
    users: BTreeMap<String, String>,
    hosts: BTreeMap<String, BTreeMap<String, String>>,
    logins: BTreeSet<String>,
    login_passwords: BTreeMap<String, Secret>,
}

impl Record {
    fn owns(&self, account: &str, name: &str, is_user: bool) -> bool {
        match is_user {
            true => self.users.get(name).is_some_and(|o| o == account),
            false => self.databases.get(name).is_some_and(|d| d.owner == account),
        }
    }

    fn has(&self, account: &str) -> bool {
        self.databases.values().any(|d| d.owner == account)
            || self.users.values().any(|o| o == account)
            || self.hosts.contains_key(account)
            || self.logins.contains(account)
    }
}

impl Profile {
    fn remote(&self) -> Remote {
        Remote {
            host: self.server.host.clone(),
            port: self.server.port,
            user: self.server.user.clone(),
            password: self.server.password.clone(),
            seen_as: self.seen_as.clone(),
        }
    }
}

impl State {
    pub(crate) fn active(&self) -> &str {
        self.active.as_deref().unwrap_or(LOCAL)
    }

    pub(super) fn remote_of(&self, name: &str) -> Option<Remote> {
        self.profiles.get(name).map(Profile::remote)
    }

    fn remote(&self) -> Option<Remote> {
        self.profiles.get(self.active()).map(Profile::remote)
    }

    /// Makes another server the active one: its record takes the place of the one before.
    pub(super) fn change_to(&mut self, name: &str) {
        let before = Record {
            databases: std::mem::take(&mut self.databases),
            users: std::mem::take(&mut self.users),
            hosts: std::mem::take(&mut self.hosts),
            logins: std::mem::take(&mut self.logins),
            login_passwords: std::mem::take(&mut self.login_passwords),
        };
        let old = self.active().to_owned();
        if before != Record::default() {
            self.elsewhere.insert(old, before);
        }
        let next = self.elsewhere.remove(name).unwrap_or_default();
        (self.databases, self.users, self.hosts) = (next.databases, next.users, next.hosts);
        (self.logins, self.login_passwords) = (next.logins, next.login_passwords);
        self.active = (name != LOCAL).then(|| name.into());
    }

    /// The other servers where the account has something.
    pub(super) fn servers_with(&self, account: &str) -> Vec<String> {
        self.elsewhere.iter().filter(|(_, r)| r.has(account)).map(|(n, _)| n.clone()).collect()
    }

    /// Another server than the active one where the account has this.
    pub(super) fn server_of(&self, account: &str, name: &str, is_user: bool) -> Option<String> {
        let here = if is_user { self.user(account, name).is_ok() } else { self.database(account, name).is_ok() };
        if here {
            None
        } else {
            self.elsewhere.iter().find(|(_, r)| r.owns(account, name, is_user)).map(|(n, _)| n.clone())
        }
    }

    pub(super) fn has_elsewhere(&self, account: &str, name: &str, is_user: bool) -> bool {
        self.elsewhere.values().any(|r| r.owns(account, name, is_user))
    }

    pub(super) fn is_elsewhere(&self, name: &str, is_user: bool) -> bool {
        self.elsewhere
            .values()
            .any(|r| if is_user { r.users.contains_key(name) } else { r.databases.contains_key(name) })
    }

    /// Databases of the account on all servers, for its limit.
    pub(super) fn count_everywhere(&self, account: &str) -> u64 {
        let others = self.elsewhere.values().flat_map(|r| r.databases.values()).filter(|d| d.owner == account);
        (self.databases_of(account).count() + others.count()) as u64
    }

    pub(super) fn is_remote(&self) -> bool {
        self.active.is_some()
    }

    /// The name that programs on this machine use for the active server.
    pub(crate) fn server_host(&self) -> String {
        self.profiles.get(self.active()).map_or(LOCAL.into(), |p| p.server.host.clone())
    }

    /// Where programs connect that take a name and a port in one.
    pub(crate) fn server_address(&self) -> Option<String> {
        let server = &self.profiles.get(self.active())?.server;
        let host = if server.host.contains(':') { format!("[{}]", server.host) } else { server.host.clone() };
        Some(if server.port == 3306 { host } else { format!("{host}:{}", server.port) })
    }

    pub(super) fn seen_as(&self) -> Option<&str> {
        self.profiles.get(self.active()).map(|p| p.seen_as.as_str())
    }

    fn known(&self, name: &str) -> KnownServer {
        let active = self.active() == name;
        let databases = match self.elsewhere.get(name) {
            _ if active => self.databases.len(),
            Some(r) => r.databases.len(),
            None => 0,
        };
        let one = |server, version, supported| KnownServer {
            name: name.into(),
            local: name == LOCAL,
            active,
            server,
            version,
            supported,
            databases: databases as u64,
        };
        match self.profiles.get(name) {
            Some(p) => one(p.server.clone(), p.version.clone(), p.supported),
            None => {
                let server = Server {
                    host: LOCAL.into(),
                    port: 3306,
                    user: "root".into(),
                    password: Secret(String::new()),
                    note: "The database server of this machine".into(),
                };
                one(server, String::new(), true)
            }
        }
    }
}

/// These wait for other machines, so they run without the broker's lock.
pub(crate) fn waits(op: &Op) -> bool {
    matches!(
        op,
        Op::TestServer { .. }
            | Op::UseServer { .. }
            | Op::EditServer { .. }
            | Op::AddServerOverSsh { .. }
            | Op::SetCommonHosts { .. }
    )
}

fn check_name(name: &str) -> Result<(), Failure> {
    validate::line("name", name, 64).map_err(Failure::Rejected)?;
    if name.trim() != name || name.is_empty() {
        return reject("The profile needs a name without spaces around it.");
    }
    if name.eq_ignore_ascii_case(LOCAL) {
        return reject("“localhost” is the name of this machine's own server.");
    }
    Ok(())
}

fn check_host(host: &str) -> Result<String, Failure> {
    let host = host.trim().to_ascii_lowercase();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let ip = ip.to_canonical();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return reject("This is not the address of another machine. The profile “localhost” is for this one.");
        }
        return Ok(ip.to_string());
    }
    if host == LOCAL || host.ends_with(".localhost") {
        return reject("The profile “localhost” is already there for this machine.");
    }
    validate::domain(&host).map_err(Failure::Rejected)
}

fn check_port(port: u16) -> Result<(), Failure> {
    if port == 0 { reject("The port must be from 1 to 65535.") } else { Ok(()) }
}

fn check_secret(what: &str, text: &str) -> Result<(), Failure> {
    if text.len() > 1000 || text.chars().any(char::is_control) {
        return reject(format!("The {what} is too long, or has characters that cannot be used."));
    }
    Ok(())
}

fn check(server: &mut Server) -> Result<(), Failure> {
    server.host = check_host(&server.host)?;
    check_port(server.port)?;
    validate::line("user", &server.user, 80).map_err(Failure::Rejected)?;
    if server.user.is_empty() {
        return reject("Name the user of the database server.");
    }
    if server.password.0.is_empty() {
        return reject("The user of another database server needs a password.");
    }
    check_secret("password", &server.password.0)?;
    // Documented: up to 255 characters.
    validate::line("description", &server.note, 255).map_err(Failure::Rejected)
}

fn missing<T>() -> Result<T, Failure> {
    reject("There is no profile with this name.")
}

fn refused(seen: &Seen) -> Result<(), Failure> {
    if seen.problems.is_empty() {
        return Ok(());
    }
    reject(format!("The panel cannot use this database server: {}.", seen.problems.join("; ")))
}

impl<S: system::System> Inner<S> {
    /// For what only this machine's own server can do.
    pub(super) fn need_own_server(&self) -> Result<(), Failure> {
        if self.db().is_remote() {
            return reject(
                "Another machine's database server is in use, and its settings can only be seen and changed there.",
            );
        }
        Ok(())
    }

    /// The first arguments for a client program that reads the databases of a profile.
    pub(crate) fn database_client(&self, server: &str) -> io::Result<Vec<String>> {
        self.system.db_client(self.db().remote_of(server).as_ref())
    }

    fn connect_active(&mut self) {
        let server = self.db().remote();
        self.system.db_connect(server.as_ref());
    }

    fn go_to(&mut self, name: &str, home: Option<String>) -> io::Result<()> {
        self.save_db(|s| {
            s.change_to(name);
            s.away_from = home;
        })?;
        self.connect_active();
        Ok(())
    }

    /// Back to the active server, if a step elsewhere was interrupted.
    pub(super) fn come_home(&mut self) -> io::Result<()> {
        match self.db().away_from.clone() {
            Some(home) => self.go_to(&home, None),
            None => Ok(()),
        }
    }

    /// Does something on one of the other servers, with its record.
    pub(crate) fn at_server<T>(&mut self, name: &str, work: impl FnOnce(&mut Self) -> T) -> io::Result<T> {
        let home = self.db().active().to_owned();
        if home == name {
            return Ok(work(self));
        }
        self.go_to(name, Some(home))?;
        let done = work(self);
        self.come_home()?;
        Ok(done)
    }

    /// Runs on the active server and on each other one where the account has something. Returns the first error.
    pub(super) fn at_all_servers(
        &mut self,
        account: &str,
        mut work: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.come_home()?;
        let mut done = work(self);
        for name in self.db().servers_with(account) {
            let there = self
                .at_server(&name, &mut work)
                .and_then(|r| r)
                .map_err(|e| io::Error::other(format!("on the database server of the profile “{name}”: {e}")));
            done = done.and(there);
        }
        done
    }

    fn save_test(&mut self, name: &str, tested: &Remote, seen: &Seen) -> Result<(), Failure> {
        self.save_db(|s| {
            // It can have been changed meanwhile. The active one keeps its host, because its users have it too.
            let active = s.active() == name;
            if let Some(p) = s.profiles.get_mut(name)
                && (&p.server.host, p.server.port) == (&tested.host, tested.port)
            {
                p.version = seen.version.clone();
                p.supported = seen.problems.is_empty();
                if !active && !seen.seen_as.is_empty() && !s.elsewhere.contains_key(name) {
                    p.seen_as = seen.seen_as.clone();
                }
            }
        })
        .map_err(internal("save the profile"))
    }
}

/// Once, when the broker starts.
pub(crate) fn start<S: system::System>(p: &mut Inner<S>) {
    if let Err(e) = p.come_home() {
        panelkeel_log::error!("the record of the database servers could not be put in order: {e}");
    }
    p.connect_active();
}

/// The operations that need no other machine.
pub(super) fn run<S: system::System>(p: &mut Inner<S>, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Servers => {
            let s = p.db();
            let names = std::iter::once(LOCAL).chain(s.profiles.keys().map(String::as_str));
            Ok(Reply::Servers(names.map(|n| s.known(n)).collect()))
        }
        Op::AddServer { name, mut server } => {
            check_name(&name)?;
            check(&mut server)?;
            add(p, name, Profile { server, version: String::new(), supported: false, seen_as: String::new() })
        }
        Op::RemoveServer { name } => {
            if name == LOCAL {
                return reject("The profile of this machine's own server cannot be deleted.");
            }
            if !p.db().profiles.contains_key(&name) {
                return missing();
            }
            let known = p.db().known(&name);
            if known.active {
                return reject("This is the active profile. Activate another one first.");
            }
            if let Some(r) = p.db().elsewhere.get(&name) {
                let owners = r.databases.values().map(|d| &d.owner).chain(r.users.values()).chain(&r.logins);
                let owners: BTreeSet<&str> = owners.chain(r.hosts.keys()).map(String::as_str).collect();
                return reject(format!(
                    "Accounts still have databases or users on this server: {}. \
                     Activate the profile and delete them, or the panel would forget them.",
                    owners.into_iter().take(20).collect::<Vec<_>>().join(", ")
                ));
            }
            p.save_db(|s| {
                s.profiles.remove(&name);
            })
            .map_err(internal("delete the profile"))?;
            p.system.db_far().forget();
            Ok(Reply::Servers(vec![known]))
        }
        Op::ServerChange => Ok(Reply::ServerChange(p.db().last_change.clone())),
        _ => Err(Failure::AccessDenied),
    }
}

fn add<S: system::System>(p: &mut Inner<S>, name: String, profile: Profile) -> Result<Reply, Failure> {
    if p.db().profiles.contains_key(&name) {
        return reject("There is a profile with this name already.");
    }
    if p.db().profiles.len() >= MOST_SERVERS {
        return reject(format!("There can be up to {MOST_SERVERS} profiles."));
    }
    // Two records for one server would forget each other's names.
    if p.db().profiles.values().any(|o| is_same(&o.server, &profile.server)) {
        return reject("There is a profile for this server already.");
    }
    p.save_db(|s| {
        s.profiles.insert(name.clone(), profile);
    })
    .map_err(internal("save the profile"))?;
    Ok(Reply::Servers(vec![p.db().known(&name)]))
}

fn is_same(a: &Server, b: &Server) -> bool {
    (&a.host, a.port) == (&b.host, b.port)
}

impl<S: system::System> Panel<S> {
    /// The operations of `waits`. The caller's rights have been checked.
    pub(crate) fn run_far(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        caller.need("all")?;
        match op {
            Op::TestServer { name } => {
                if name != LOCAL {
                    refused(&self.test_server(&name)?)?;
                } else {
                    self.lock()
                        .at_server(LOCAL, |p| p.system.db_server().map(|_| ()))
                        .map_err(internal("read the record of the server"))?
                        .map_err(failed("ask the database server"))?;
                }
                Ok(Reply::Done)
            }
            Op::UseServer { name } => self.use_server(&name),
            Op::EditServer { name, host, port, user, password, note } => {
                let change = |s: &mut Server| {
                    s.host = host.clone().unwrap_or(s.host.clone());
                    s.port = port.unwrap_or(s.port);
                    s.user = user.clone().unwrap_or(s.user.clone());
                    s.password = password.clone().unwrap_or(s.password.clone());
                    s.note = note.clone().unwrap_or(s.note.clone());
                };
                self.edit_server(&name, change)
            }
            Op::AddServerOverSsh { name, host, port, user, login, root } => {
                self.add_over_ssh(name, &host, port, user, login, root)
            }
            Op::SetCommonHosts { hosts } => self.set_common_hosts(&hosts),
            _ => Err(Failure::AccessDenied),
        }
    }

    fn test_server(&self, name: &str) -> Result<Seen, Failure> {
        let (server, far) = {
            let p = self.lock();
            let Some(profile) = p.db().profiles.get(name) else { return missing() };
            (profile.remote(), p.system.db_far())
        };
        let seen = far.test(&server).map_err(failed("test the database server"))?;
        self.lock().save_test(name, &server, &seen)?;
        Ok(seen)
    }

    /// Undocumented: the whole change is over when this answers. The documented function to watch it then tells how it went.
    fn use_server(&self, name: &str) -> Result<Reply, Failure> {
        let known = name == LOCAL || self.lock().db().profiles.contains_key(name);
        if !known {
            return missing();
        }
        let step = |title: &str| Step { name: title.into(), started: now(), ended: None, progress: Progress::Running };
        {
            let mut p = self.lock();
            if p.db().last_change.as_ref().is_some_and(|c| c.progress == Progress::Running && now() - c.started < 300) {
                return reject("Another profile is being activated. Try again in a moment.");
            }
            let steps = vec![step("Testing the database server")];
            let change =
                Change { server: name.into(), started: now(), ended: None, progress: Progress::Running, steps };
            p.save_db(|s| s.last_change = Some(change)).map_err(internal("save the change"))?;
        }
        let tested = if name == LOCAL {
            let mut p = self.lock();
            p.at_server(LOCAL, |p| p.system.db_server().map(|_| ()))
                .map_err(internal("read the record of the server"))
                .and_then(|r| r.map_err(failed("ask the database server")))
        } else {
            self.test_server(name).and_then(|seen| refused(&seen))
        };
        let mut p = self.lock();
        let _ = p.save_db(|s| advance(s, tested.is_ok(), Some(step("Using it for new databases"))));
        let result = tested.and_then(|()| {
            // It can have been deleted or changed while it was tested.
            if name != LOCAL && !p.db().profiles.get(name).is_some_and(|x| x.supported && !x.seen_as.is_empty()) {
                return reject("The profile changed meanwhile. Try again.");
            }
            if p.db().active() == name {
                return Ok(());
            }
            if p.store.state.backup.changes_databases() {
                return reject(
                    "A restore or a conversion is changing databases at the moment. Try again when it is done.",
                );
            }
            p.go_to(name, None).map_err(internal("use the database server"))
        });
        if p.db().last_change.as_ref().is_some_and(|c| c.progress == Progress::Running) {
            let _ = p.save_db(|s| advance(s, result.is_ok(), None));
        }
        result.map(|()| Reply::Done)
    }

    fn edit_server(&self, name: &str, change: impl Fn(&mut Server)) -> Result<Reply, Failure> {
        if name == LOCAL {
            return reject("The profile of this machine's own server cannot be changed.");
        }
        let (old, new, in_use, far) = {
            let p = self.lock();
            let Some(profile) = p.db().profiles.get(name) else { return missing() };
            let mut new = profile.clone();
            change(&mut new.server);
            check(&mut new.server)?;
            let moved = !is_same(&new.server, &profile.server);
            let in_use = p.db().active() == name || p.db().elsewhere.contains_key(name);
            if moved && in_use {
                return reject(
                    "Accounts have databases on this server, so its host and port must stay. \
                     Make another profile for the new one.",
                );
            }
            let others = p.db().profiles.iter().filter(|(n, _)| *n != name);
            if others.into_iter().any(|(_, o)| is_same(&o.server, &new.server)) {
                return reject("There is a profile for this server already.");
            }
            if moved {
                (new.version, new.supported, new.seen_as) = (String::new(), false, String::new());
            }
            (profile.server.clone(), new, in_use, p.system.db_far())
        };
        if in_use && (&old.user, &old.password) != (&new.server.user, &new.server.password) {
            // A wrong password would lock the panel out of the customers' databases.
            refused(&far.test(&new.remote()).map_err(failed("test the database server"))?)?;
        }
        let mut p = self.lock();
        if p.db().profiles.get(name).is_none_or(|now| now.server != old) {
            return reject("The profile changed meanwhile. Try again.");
        }
        p.save_db(|s| {
            s.profiles.insert(name.into(), new);
        })
        .map_err(internal("save the profile"))?;
        far.forget();
        p.connect_active();
        Ok(Reply::Servers(vec![p.db().known(name)]))
    }

    fn add_over_ssh(
        &self,
        name: String,
        host: &str,
        port: u16,
        user: String,
        login: SshLogin,
        root: Option<Root>,
    ) -> Result<Reply, Failure> {
        check_name(&name)?;
        let host = check_host(host)?;
        check_port(port)?;
        let plain = |c: u8| c.is_ascii_alphanumeric() || b"_.-".contains(&c);
        if user.is_empty() || user.len() > 64 || user.starts_with('-') || !user.bytes().all(plain) {
            return reject("The SSH user may have letters, digits, dots, dashes and underscores.");
        }
        let login = match login {
            SshLogin::Password(p) => {
                check_secret("password", &p.0)?;
                link::Login::Password(p)
            }
            SshLogin::Key { file, passphrase } => {
                check_secret("passphrase", &passphrase.0)?;
                link::Login::Key { key: crate::backup::private_key(&file)?, passphrase }
            }
        };
        let root = if user == "root" { None } else { root };
        if user != "root" && root.is_none() {
            return reject("A user other than root needs a way to become root: “sudo” or “su”.");
        }
        if let Some(r) = &root {
            check_secret("password for root", &r.password.0)?;
        }
        let far = {
            let p = self.lock();
            if p.db().profiles.contains_key(&name) {
                return reject("There is a profile with this name already.");
            }
            p.system.db_far()
        };
        let mut task =
            link::Ssh { host: host.clone(), port, user, login, root, known: None, command: link::Command::Address };
        let mut print = String::new();
        let mut run = |command: link::Command| -> Result<String, Failure> {
            task.command = command;
            match far.ssh(task.clone()).map_err(internal("reach the other server"))? {
                Answer::Ran { output, key, fingerprint } => {
                    task.known = Some(key);
                    print = fingerprint;
                    Ok(output.0)
                }
                Answer::Problem(why) => reject(format!("The other server could not be prepared: {why}.")),
                Answer::Connected => reject("The other server could not be prepared."),
            }
        };
        let from = run(link::Command::Address)?;
        // What the other machine says is not trusted, and goes into a statement.
        let from = from.split_whitespace().next().and_then(|a| a.parse::<std::net::IpAddr>().ok());
        let Some(from) = from.map(|a| a.to_canonical()) else {
            return reject("The other server does not say from which address this machine connects.");
        };
        let asked = "SELECT VERSION(), @@port, @@skip_networking, COALESCE(@@bind_address, '*');";
        let answer = run(link::Command::Sql(Secret(asked.into())))?;
        let answer: Vec<&str> = answer.trim_end().lines().last().unwrap_or_default().split('\t').collect();
        let [version, port, off, address] = answer[..] else {
            return reject("The database server there gave an unexpected answer.");
        };
        if !version.contains("MariaDB") {
            return reject("The database server there is not MariaDB, the only kind that is supported.");
        }
        let Ok(port @ 1..) = port.parse::<u16>() else {
            return reject("The database server there has no port for the network.");
        };
        let own = |a: &str| a == LOCAL || a.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
        let closed = off != "0" || address.split(',').all(|a| own(a.trim()));
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let random = |n, letters: &[u8]| random_text(n, letters).map_err(internal("generate a password"));
        let user = format!("panelkeel_{}", random(8, LETTERS)?);
        let password = random(40, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")?;
        // Known here before it exists there, so that it is never forgotten.
        let note = "Created via SSH".into();
        let server = Server { host, port, user: user.clone(), password: Secret(password.clone()), note };
        let profile = Profile { server, version: String::new(), supported: false, seen_as: String::new() };
        add(&mut self.lock(), name.clone(), profile)?;
        // Letters, digits and an address: nothing here needs an escape.
        let make = format!(
            "CREATE USER '{user}'@'{from}' IDENTIFIED VIA mysql_native_password USING PASSWORD('{password}');\n\
             GRANT ALL PRIVILEGES ON *.* TO '{user}'@'{from}' WITH GRANT OPTION;"
        );
        let made = run(link::Command::Sql(Secret(make)));
        let mut p = self.lock();
        if let Err(e) = made {
            p.save_db(|s| {
                s.profiles.remove(&name);
            })
            .map_err(internal("delete the profile"))?;
            return Err(e);
        }
        Ok(Reply::ServerMade { server: p.db().known(&name), fingerprint: print, closed })
    }
}

/// Ends the running step, and the whole change if it failed or nothing follows.
fn advance(s: &mut State, good: bool, next: Option<Step>) {
    let Some(change) = &mut s.last_change else { return };
    let progress = if good { Progress::Done } else { Progress::Failed };
    if let Some(step) = change.steps.last_mut() {
        (step.ended, step.progress) = (Some(now()), progress);
    }
    match next {
        Some(step) if good => change.steps.push(step),
        _ => (change.ended, change.progress) = (Some(now()), progress),
    }
}
