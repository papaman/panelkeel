//! The only part of the panel that runs as root.

mod access;
pub mod accounts;
pub mod apps;
pub mod backup;
pub mod calendars;
pub mod certificates;
pub mod cron;
pub mod dav;
pub mod db;
pub mod delivery;
pub mod dns;
pub mod domains;
#[cfg(test)]
mod every;
pub mod external;
pub mod features;
pub mod files;
pub mod ftp;
pub mod hooks;
pub mod integration;
pub mod ipv6;
pub mod lists;
mod lookup;
pub mod mail;
pub mod mailbox;
mod mailserver;
mod nameserver;
pub mod nodes;
pub mod people;
pub mod personal;
pub mod pg;
pub mod plugins;
pub mod profile;
pub mod protection;
pub mod quota;
pub mod record;
pub mod resellers;
pub mod security;
pub mod server;
pub mod session;
pub mod settings;
pub mod setup;
pub mod sites;
pub mod software;
pub mod ssh;
pub mod ssl;
pub mod stats;
pub mod store;
pub mod system;
pub mod terminal;
pub mod validate;
pub mod web;
pub mod webdisk;
pub mod webmail;
pub mod webserver;
mod zone;

use panelkeel_proto::security::Use;
use panelkeel_proto::*;
use sha2::{Digest, Sha256};
use sites::Site;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use store::{Account, State, Store, Token};
use system::System;

/// Privileges from the public reference chart. "all" implies the others.
pub const ACLS: &[&str] = &[
    "acct-summary",
    "add-pkg",
    "add-pkg-ip",
    "add-pkg-shell",
    "all",
    "allow-addoncreate",
    "allow-emaillimits-pkgs",
    "allow-parkedcreate",
    "allow-shell",
    "allow-unlimited-bw-pkgs",
    "allow-unlimited-disk-pkgs",
    "allow-unlimited-pkgs",
    "assign-root-account-enhancements",
    "basic-system-info",
    "basic-whm-functions",
    "clustering",
    "connected-applications",
    "cors-proxy-get",
    "cpanel-api",
    "cpanel-integration",
    "create-acct",
    "create-dns",
    "create-user-session",
    "demo-setup",
    "digest-auth",
    "edit-account",
    "edit-dns",
    "edit-mx",
    "edit-pkg",
    "file-restore",
    "generate-email-config",
    "kill-acct",
    "kill-dns",
    "limit-bandwidth",
    "list-accts",
    "list-pkgs",
    "locale-edit",
    "mailcheck",
    "manage-api-tokens",
    "manage-dns-records",
    "manage-oidc",
    "manage-styles",
    "mysql-info",
    "news",
    "ns-config",
    resellers::ACL,
    "park-dns",
    "passwd",
    "public-contact",
    "quota",
    "rearrange-accts",
    "resftp",
    "restart",
    "show-bandwidth",
    "ssl",
    "ssl-buy",
    "ssl-gencrt",
    "ssl-info",
    "stats",
    "status",
    "suspend-acct",
    "thirdparty",
    "track-email",
    "upgrade-account",
    "viewglobalpackages",
];

const USAGE_LIFETIME: Duration = Duration::from_secs(300);

pub struct Panel<S> {
    inner: Mutex<Inner<S>>,
    /// Not in there, because nothing runs a program of others while the state is locked.
    runner: Box<dyn panelkeel_runner::Runner>,
    server: server::Live,
    /// One new job at a time.
    software: Mutex<()>,
    /// Rings when there may be something new to do for backups.
    bell: Condvar,
    busy: files::Busy,
    /// Held while the mail log is read.
    delivery: Mutex<delivery::Told>,
    checks: ssl::dcv::Running,
    /// Held while another server gets the settings of accounts.
    telling: Mutex<()>,
}

struct Inner<S> {
    store: Store,
    system: S,
    usage: HashMap<String, (Instant, (u64, u64))>,
    live: session::Live,
    autossl: Option<ssl::Agent>,
    mail: mail::Live,
    apps: apps::Live,
    hooks: hooks::Live,
    backup: backup::Live,
    /// Accounts whose files are on their way to another disk.
    moving: BTreeSet<String>,
    /// Set while the panel itself changes an account's names, see `accounts::renaming`.
    renaming: bool,
    outbox: personal::Outbox,
    /// Accounts whose disk space reached a step, with the event for hooks.
    disk_levels: Vec<(String, &'static str)>,
    lists: lists::Live,
    profile: profile::Live,
    nodes: nodes::Live,
}

struct Caller {
    /// The account that this is about, also where a team user is at work.
    user: String,
    acls: BTreeSet<String>,
    how: session::How,
    /// Which accounts the caller may act on. The privileges say what it may do with them.
    reach: access::Reach,
    /// Set for a team user of the account, who may do only what their roles open.
    member: Option<people::Member>,
    /// Set for the owner of a mailbox of the account, by the name that signs in: see `access::mailbox`.
    mailbox: Option<String>,
    /// The only proof is a program that runs as the account's user. A team user can have such programs too.
    program: bool,
}

impl Caller {
    fn has(&self, acl: &str) -> bool {
        self.acls.contains("all") || self.acls.contains(acl)
    }

    fn need(&self, acl: &str) -> Result<(), Failure> {
        if self.has(acl) { Ok(()) } else { Err(Failure::MissingPrivilege(acl.into())) }
    }
}

fn reject<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Rejected(message.into()))
}

/// Hides details of an internal error from remote callers but keeps them in the log.
fn internal(what: &str) -> impl FnOnce(io::Error) -> Failure {
    move |e| {
        panelkeel_log::error!("{what}: {e}");
        let number = panelkeel_log::current().map(|c| format!(" under number {}", c.request)).unwrap_or_default();
        Failure::Rejected(format!("The server could not {what}. The panel's log has the details{number}."))
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn random_text(len: usize, alphabet: &[u8]) -> io::Result<String> {
    // Rejects bytes past the last full multiple, so that every character is equally likely.
    let limit = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut b = [0u8; 64];
        getrandom::fill(&mut b).map_err(io::Error::other)?;
        for x in b {
            if (x as usize) < limit && out.len() < len {
                out.push(alphabet[x as usize % alphabet.len()] as char);
            }
        }
    }
    Ok(out)
}

fn hash(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 (RFC 2104). No separate crate: `sha2`'s version does not match
/// the `hmac` crate's, and the construction is short.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; BLOCK];
    let mut outer = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner[i] ^= k[i];
        outer[i] ^= k[i];
    }
    let first = Sha256::digest([&inner[..], message].concat());
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest([&outer[..], &first[..]].concat()));
    out
}

impl<S: System> Panel<S> {
    pub fn new(store: Store, system: S) -> Self {
        let mut inner = Inner {
            store,
            system,
            usage: HashMap::new(),
            live: Default::default(),
            autossl: None,
            mail: Default::default(),
            apps: Default::default(),
            hooks: Default::default(),
            backup: Default::default(),
            moving: Default::default(),
            renaming: false,
            outbox: Default::default(),
            disk_levels: vec![],
            lists: Default::default(),
            profile: Default::default(),
            nodes: Default::default(),
        };
        db::start(&mut inner);
        let runner = Box::new(panelkeel_runner::Service(panelkeel_runner::DEFAULT_SOCKET.into()));
        Self {
            inner: Mutex::new(inner),
            runner,
            server: Default::default(),
            software: Mutex::new(()),
            bell: Condvar::new(),
            busy: Default::default(),
            delivery: Default::default(),
            checks: Default::default(),
            telling: Default::default(),
        }
    }

    /// Another way to run the programs of others.
    pub fn with_runner(self, runner: impl panelkeel_runner::Runner + 'static) -> Self {
        Self { runner: Box::new(runner), ..self }
    }

    /// `peer_is_root` must come from the kernel, not from the message.
    pub fn handle(&self, request: Request, peer_is_root: bool) -> Outcome {
        self.handle_with_file(request, peer_is_root).0
    }

    /// The file, if any, holds the rest of the answer.
    pub fn handle_with_file(&self, request: Request, peer_is_root: bool) -> (Outcome, Option<File>) {
        match self.answer(request, peer_is_root) {
            Ok((reply, file)) => (Ok(reply), file),
            Err(e) => (Err(e), None),
        }
    }

    fn answer(&self, request: Request, peer_is_root: bool) -> Result<(Reply, Option<File>), Failure> {
        // Before taking the lock, because checking a password is slow on purpose.
        let verified = self.check_password(&request.auth)?;
        let Request { auth, op } = request;
        // A terminal asks by itself whether it may go on, which must not keep a forgotten session open.
        let waits = matches!(op, Op::Terminal(panelkeel_proto::terminal::Op::StillOpen { used: false, .. }));
        self.run_with_file(&auth, op, |inner| {
            let caller = inner.authenticate(&auth, peer_is_root, verified.clone())?;
            if !waits {
                session::was_used(inner, &caller);
            }
            Ok(caller)
        })
    }

    /// Like `run`, with the file that holds the rest of some answers.
    fn run_with_file(
        &self,
        auth: &Auth,
        op: Op,
        caller: impl Fn(&mut Inner<S>) -> Result<Caller, Failure>,
    ) -> Result<(Reply, Option<File>), Failure> {
        let log = matches!(op, Op::Accounts(panelkeel_proto::accounts::Op::Log { .. }));
        if !log && !matches!(op, Op::Backup(_) | Op::Transfer(_) | Op::Terminal(_)) {
            if let Op::Nodes(panelkeel_proto::nodes::Op::Stream { .. }) = op {
                let who = caller(&mut self.lock())?;
                security::twofactor::gate(&self.lock(), &who, &op)?;
                let file = self.open_mail_folder(&who, op)?;
                return Ok((Reply::Nodes(panelkeel_proto::nodes::Reply::Stream), Some(file)));
            }
            let away = self.away_account(&op);
            let outcome = self.run(auth, op, caller);
            self.deliver();
            return self.told(away, outcome).map(|r| (r, None));
        }
        let who = {
            let mut inner = self.lock();
            let who = caller(&mut inner)?;
            security::twofactor::gate(&inner, &who, &op)?;
            who
        };
        if log {
            return self.send_log(&who, op);
        }
        if let Op::Terminal(_) = op {
            return self.terminal(&who, op);
        }
        if let Op::Transfer(_) = op { self.run_transfer(who, op) } else { self.run_backup(who, op) }
    }

    /// Every operation of a caller, with its hooks around it.
    fn run(&self, auth: &Auth, op: Op, caller: impl Fn(&mut Inner<S>) -> Result<Caller, Failure>) -> Outcome {
        if let Op::Hooks(panelkeel_proto::hooks::Op::After { ticket, output }) = op {
            return self.function_ended(&ticket, output.0);
        }
        let mut inner = self.lock();
        let who = caller(&mut inner)?;
        security::twofactor::gate(&inner, &who, &op)?;
        match op {
            Op::Files(_) => return self.work_on_files(inner, &who, op),
            Op::Leech(_) => return self.leech(inner, &who, op).map(Reply::Leech),
            Op::Dav { .. } | Op::Calendars(panelkeel_proto::calendars::Op::Work { .. }) => {
                return self.work_for_dav(inner, &who, op);
            }
            _ if session::asks_password(&op) => {
                drop(inner);
                return self.with_password(&who, auth, op);
            }
            Op::Hooks(_) => {
                session::gate(&who, &Op::Privileges)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Hooks(op) = op else { return Err(Failure::AccessDenied) };
                return self.hook_operation(who, op);
            }
            Op::Plugins(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Plugins(op) = op else { return Err(Failure::AccessDenied) };
                return self.plugin_operation(who, auth, op);
            }
            // Asks customers' processes, and must not keep everyone waiting for them.
            Op::Apps(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Apps(op) = op else { return Err(Failure::AccessDenied) };
                return self.apps(&who, op).map(Reply::Apps);
            }
            // The same.
            Op::WebApps(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::WebApps(op) = op else { return Err(Failure::AccessDenied) };
                return self.web_apps(&who, op).map(Reply::WebApps);
            }
            Op::Accounts(panelkeel_proto::accounts::Op::Move { .. }) => {
                return self.with_hooks(inner, who, op, &caller, |who, op| {
                    let Op::Accounts(panelkeel_proto::accounts::Op::Move { account, root }) = op else {
                        return Err(Failure::AccessDenied);
                    };
                    self.move_home(who, account, root).map(Reply::AccountPart)
                });
            }
            // Many messages take their time.
            Op::Accounts(panelkeel_proto::accounts::Op::WriteTo { .. }) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Accounts(panelkeel_proto::accounts::Op::WriteTo { to, letter, send }) = op else {
                    return Err(Failure::AccessDenied);
                };
                return self.write_to(&who, to, &letter, send).map(Reply::AccountPart);
            }
            // Reads long logs.
            Op::Delivery(op) => {
                drop(inner);
                return self.run_delivery(&who, op).map(Reply::Delivery);
            }
            // Asks the network.
            Op::Ssl(op @ (panelkeel_proto::ssl::Op::CheckHttp { .. } | panelkeel_proto::ssl::Op::CheckDns { .. })) => {
                drop(inner);
                return self.check_domains(&who, op).map(Reply::Ssl);
            }
            // Asks Mailman, which can be slow.
            Op::Lists(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Lists(op) = op else { return Err(Failure::AccessDenied) };
                return self.lists(&who, op).map(Reply::Lists);
            }
            // Asks other machines.
            Op::Db(ref o) if db::waits(o) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Db(op) = op else { return Err(Failure::AccessDenied) };
                let mut hooked = match &op {
                    panelkeel_proto::db::Op::UseServer { name } => {
                        let data = serde_json::json!({ "profile_name": name });
                        self.event("Whostmgr", "RemoteMySQL::activate_profile", None, |_| data)
                    }
                    _ => hooks::Hooked::default(),
                };
                self.begin_stage(&hooked, "pre")?;
                let result = self.run_far(&who, op).map(Reply::Db);
                // Documented with a result, but not what it looks like.
                hooked.add_data(&serde_json::json!({ "result": u8::from(result.is_ok()) }));
                self.end_stage(hooked, "post", None);
                return result;
            }
            // Both ask programs of others.
            Op::External(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::External(op) = op else { return Err(Failure::AccessDenied) };
                return self.external(&who, op, auth.ip()).map(Reply::External);
            }
            Op::Integration(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                accounts::moving::not_moving(&inner, &op)?;
                drop(inner);
                let Op::Integration(op) = op else { return Err(Failure::AccessDenied) };
                return self.integration(&who, op).map(Reply::Integration);
            }
            // Asks name servers far away.
            Op::Lookup(_) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                drop(inner);
                let Op::Lookup(op) = op else { return Err(Failure::AccessDenied) };
                return self.look_up(&who, op).map(Reply::Lookup);
            }
            // These take long and need little of the state, so they lock it only for moments.
            Op::Server(_) => {
                return self.with_hooks(inner, who, op, &caller, |who, op| {
                    let Op::Server(op) = op else { return Err(Failure::AccessDenied) };
                    self.run_server(who, op)
                });
            }
            Op::Software(op) => {
                drop(inner);
                return self.run_software(&who, op);
            }
            Op::Ipv6(op) => {
                drop(inner);
                return self.run_ipv6(&who, op);
            }
            Op::Profile(op) => {
                drop(inner);
                return self.run_profile(&who, op).map(Reply::Profile);
            }
            // The messages can be on another server.
            Op::Mail(ref about) if nodes::is_remote(&inner, about) => {
                session::gate(&who, &op)?;
                access::check(&inner, &who, &op)?;
                accounts::moving::not_moving(&inner, &op)?;
                drop(inner);
                return self.ask_keeper(&who, about).map(Reply::Mail);
            }
            // Asks other servers.
            Op::Nodes(op) => {
                drop(inner);
                return self.run_nodes(&who, op).map(Reply::Nodes);
            }
            Op::Protection(op) => {
                drop(inner);
                return self.protect(&who, op);
            }
            _ => {}
        }
        // A customer adding a new domain must first prove, off the lock (the
        // proof waits on the network, which the lock must not), that the account
        // owns the domain. The run below checks access again and everything else.
        if let Op::Domains(dop) = &op
            && let Some((account, domain)) = domains::domain_to_prove(&who, dop)
        {
            session::gate(&who, &op)?;
            access::check(&inner, &who, &op)?;
            // Nobody should be asked for a proof that would not help.
            domains::not_common(&inner, &domain)?;
            let state = &inner.store.state;
            let our_addresses = domains::our_addresses(state);
            let our_nameservers = resellers::name_servers(state, &account);
            let settings = state.settings.clone();
            let secret = state.verify_secret.clone();
            let m = inner.system.machine();
            drop(inner);
            domains::prove(m.as_ref(), &our_addresses, &our_nameservers, &settings, &account, &domain, &secret)?;
            inner = self.lock();
        }
        let event = server::account_event(&op);
        let removes = matches!(op, Op::RemoveAccount { .. });
        let hooked = hooks::of(&inner, &who, &op);
        if hooked.is_empty() {
            let outcome = inner.run(who, op);
            drop(inner);
            if removes {
                self.settle_soon();
            }
            self.tell_if_done(event, &outcome);
            return outcome;
        }
        drop(inner);
        hooked.before(&*self.runner)?;
        let outcome = {
            // Much can have changed meanwhile, also what the caller may do.
            let mut inner = self.lock();
            let who = caller(&mut inner)?;
            security::twofactor::gate(&inner, &who, &op)?;
            inner.run(who, op)
        };
        if removes {
            self.settle_soon();
        }
        self.tell_if_done(event, &outcome);
        hooked.after(&*self.runner, &outcome);
        outcome
    }

    /// For parts that lock the state for themselves.
    fn with_hooks(
        &self,
        inner: std::sync::MutexGuard<'_, Inner<S>>,
        who: Caller,
        op: Op,
        caller: &impl Fn(&mut Inner<S>) -> Result<Caller, Failure>,
        work: impl FnOnce(&Caller, Op) -> Outcome,
    ) -> Outcome {
        session::gate(&who, &op)?;
        access::check(&inner, &who, &op)?;
        let hooked = hooks::of(&inner, &who, &op);
        drop(inner);
        if hooked.is_empty() {
            return work(&who, op);
        }
        hooked.before(&*self.runner)?;
        let who = {
            // Much can have changed meanwhile, also what the caller may do.
            let mut inner = self.lock();
            let who = caller(&mut inner)?;
            security::twofactor::gate(&inner, &who, &op)?;
            session::gate(&who, &op)?;
            access::check(&inner, &who, &op)?;
            who
        };
        let outcome = work(&who, op);
        hooked.after(&*self.runner, &outcome);
        outcome
    }

    fn tell_if_done(&self, event: Option<server::Notice>, outcome: &Outcome) {
        if let (Some(event), Ok(_)) = (event, outcome) {
            self.tell(&event);
        }
    }

    /// Whether somebody with this name can sign in here.
    fn knows(&self, user: &str) -> bool {
        let state = &self.lock().store.state;
        let mailbox = || state.mail.accounts.values().any(|m| m.boxes.contains_key(user));
        user == "root" || state.accounts.contains_key(user) || mailbox() || people::account_of(state, user).is_some()
    }

    /// For tests in other crates.
    pub fn with_system(&self, with: impl FnOnce(&mut S)) {
        with(&mut self.lock().system);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<S>> {
        // A panic in one request must not stop the others; the state is only
        // replaced after a complete write, so it is still consistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<S: System> Inner<S> {
    fn authenticate(
        &mut self,
        auth: &Auth,
        peer_is_root: bool,
        verified: Option<session::Verified>,
    ) -> Result<Caller, Failure> {
        match auth {
            Auth::LocalRoot if peer_is_root => Ok(Caller::root(session::How::Local)),
            // The others are for their own sockets only.
            Auth::LocalRoot | Auth::AutoSsl | Auth::LoginGuard | Auth::Transport => Err(Failure::AccessDenied),
            Auth::Token { user, token, ip } => {
                let wanted = hash(token);
                let found = self.store.state.tokens.get(user).and_then(|t| t.values().find(|t| t.hash == wanted));
                let ip = match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
                    v4 => *v4,
                };
                match found {
                    Some(t)
                        if t.expires_at.is_none_or(|e| e > now())
                            && (t.allowed_ips.is_empty() || t.allowed_ips.iter().any(|n| n.contains(&ip))) =>
                    {
                        resellers::caller(&self.store.state, user, Some(&t.acls), session::How::Token)
                            .ok_or(Failure::AccessDenied)
                    }
                    _ => Err(Failure::AccessDenied),
                }
            }
            other => session::authenticate(self, other, verified),
        }
    }

    fn run(&mut self, caller: Caller, op: Op) -> Outcome {
        session::gate(&caller, &op)?;
        access::check(self, &caller, &op)?;
        accounts::moving::not_moving(self, &op)?;
        match op {
            Op::ServerInfo => Ok(Reply::ServerInfo { hostname: self.system.hostname(), load: self.system.load() }),
            Op::Privileges => Ok(Reply::Privileges(ACLS.iter().map(|a| (a.to_string(), caller.has(a))).collect())),
            Op::ListAccounts { search } => {
                caller.need("list-accts")?;
                self.accounts(&caller, search)
            }
            Op::AccountSummary { search } => {
                caller.need("acct-summary")?;
                match self.accounts(&caller, Some(search))? {
                    Reply::Accounts(a) if a.is_empty() => reject("The account does not exist."),
                    found => Ok(found),
                }
            }
            Op::CheckUsername { user } => {
                caller.need("create-acct")?;
                self.check_username(&user)?;
                Ok(Reply::Done)
            }
            Op::CreateAccount { user, domain, password, contact_email, package } => {
                caller.need("create-acct")?;
                let owner = caller.user.clone();
                self.create(&caller, owner, user, &domain, password, contact_email, package, None, Default::default())
            }
            Op::SuspendAccount { user, reason, lock, leave_ftp } => {
                caller.need("suspend-acct")?;
                let uid = self.account(&user)?.uid;
                validate::line("suspension reason", &reason, 1000).map_err(Failure::Rejected)?;
                if self.account(&user)?.suspension.is_some() {
                    return reject("The account is already suspended.");
                }
                let site = self.site(&user, true)?;
                accounts::notices::write(self, &site.owner).map_err(internal("write the page for visitors"))?;
                self.system
                    .publish_site(&site)
                    .and_then(|_| self.system.suspend_user(&user, uid))
                    .map_err(internal("suspend the account"))?;
                self.save(|s| {
                    if let Some(a) = s.accounts.get_mut(&user) {
                        a.suspension = Some(Suspension { reason, at: now(), locked: lock, ftp: leave_ftp });
                    }
                })?;
                self.parts_suspended(&user, true).map_err(internal("suspend every part of the account"))?;
                Ok(Reply::Done)
            }
            Op::UnsuspendAccount { user } => {
                caller.need("suspend-acct")?;
                let shell = security::jail::shell(self, &user, self.account(&user)?.limits.shell);
                match &self.account(&user)?.suspension {
                    None => return reject("The account is not suspended."),
                    Some(s) if s.locked && !caller.is_administrator() => {
                        return reject(
                            "The administrator has locked this suspension, so only an administrator can end it.",
                        );
                    }
                    Some(_) => {}
                }
                let site = self.site(&user, false)?;
                self.system
                    .unsuspend_user(&user)
                    .and_then(|()| self.system.set_shell(&user, shell))
                    .and_then(|()| self.system.publish_site(&site))
                    .map_err(internal("unsuspend the account"))?;
                self.save(|s| {
                    if let Some(a) = s.accounts.get_mut(&user) {
                        a.suspension = None;
                    }
                })?;
                self.parts_suspended(&user, false).map_err(internal("unsuspend every part of the account"))?;
                Ok(Reply::Done)
            }
            Op::RemoveAccount { user, keep_dns } => {
                caller.need("kill-acct")?;
                let uid = self.account(&user)?.uid;
                resellers::may_remove(&self.store.state, &user)?;
                let websites: Vec<String> = domains::websites(self, &user).into_iter().map(|w| w.name).collect();
                let former = accounts::moving::former_names(&self.store.state, &user);
                if keep_dns {
                    dns::give_to_root(self, &user)?;
                }
                self.parts_removed(&user).map_err(internal("remove every part of the account"))?;
                // First, because PHP-FPM does not start with a pool for a missing user.
                self.system.withdraw_site(&user).map_err(internal("remove the website"))?;
                self.system.remove_logs(&websites).map_err(internal("remove the logs"))?;
                // A missing system user means an earlier removal was interrupted.
                if self.system.user_exists(&user).map_err(internal("look up the user"))? {
                    // Limits go by user id, which a later user may get.
                    quota::enforce(self, uid, None).map_err(internal("remove the disk limit"))?;
                    self.system.remove_user(&user, uid).map_err(internal("remove the account"))?;
                }
                self.usage.remove(&user);
                for name in former.iter().chain([&user]) {
                    self.system.link_home(name, None).map_err(internal("remove the link to the home directory"))?;
                }
                self.save(|s| {
                    s.accounts.remove(&user);
                })
            }
            Op::SetPassword { user, password } => {
                caller.need("passwd")?;
                if user == "root" {
                    session::set_root_password(self, &caller, &password)?;
                    return Ok(Reply::Done);
                }
                self.set_password(&user, &password)
            }
            Op::ChangePackage { user, package } => {
                caller.need("upgrade-account")?;
                let package = resellers::find_package(&self.store.state, &caller, &package)?;
                let limits = self.package(&package)?.clone();
                let old = self.account(&user)?.limits.clone();
                resellers::may_choose(
                    &self.store.state,
                    &caller,
                    &limits,
                    Some(&old),
                    resellers::For::AccountByPackage,
                )?;
                let promise = resellers::Promise::new(&user, &package, &limits);
                resellers::within_limits(self, &caller, vec![promise])?;
                self.change_limits(&user, limits, |a| a.package = package).map(|()| Reply::Done)
            }
            Op::ListPackages => {
                // Whoever changes a package must see it.
                if !caller.has("edit-pkg") {
                    caller.need("list-pkgs")?;
                }
                let state = &self.store.state;
                let visible = state.packages.iter().filter(|(n, _)| resellers::sees_package(state, &caller, n));
                Ok(Reply::Packages(visible.map(|(n, l)| (n.clone(), l.clone())).collect()))
            }
            Op::AddPackage { name, limits } => {
                caller.need("add-pkg")?;
                validate::package(&name).map_err(Failure::Rejected)?;
                quota::check_limits(&limits)?;
                accounts::check_extensions(self, &limits, &Limits::default())?;
                let name = resellers::new_package_name(&caller, &name);
                validate::package(&name).map_err(Failure::Rejected)?;
                resellers::may_choose(&self.store.state, &caller, &limits, None, resellers::For::Package)?;
                if self.store.state.packages.contains_key(&name) {
                    return reject("A package with this name already exists.");
                }
                self.save(|s| {
                    s.packages.insert(name.clone(), limits);
                })?;
                Ok(Reply::Package(name))
            }
            Op::EditPackage { name, limits } => {
                caller.need("edit-pkg")?;
                self.edit_package(&caller, &name, limits)
            }
            Op::RemovePackage { name } => {
                // The public chart has this under "add-pkg", and older tokens for this server under "edit-pkg".
                if !caller.has("edit-pkg") {
                    caller.need("add-pkg")?;
                }
                let name = resellers::own_package(&self.store.state, &caller, &name)?;
                if self.store.state.accounts.values().any(|a| a.package == name) {
                    return reject("The package is in use by an account.");
                }
                self.save(|s| {
                    s.packages.remove(&name);
                })
            }
            Op::CreateToken { name, acls, expires_at, allowed_ips } => {
                caller.need("manage-api-tokens")?;
                self.create_token(&caller, name, acls, expires_at, allowed_ips)
            }
            Op::ListTokens => {
                caller.need("manage-api-tokens")?;
                let tokens = self.store.state.tokens.get(&caller.user);
                Ok(Reply::Tokens(tokens.into_iter().flatten().map(|(n, t)| token_info(n, t)).collect()))
            }
            Op::RevokeTokens { names } => {
                caller.need("manage-api-tokens")?;
                let mine = self.store.state.tokens.get(&caller.user);
                if names.is_empty() {
                    return reject("Name at least one token.");
                }
                if let Some(missing) = names.iter().find(|n| !mine.is_some_and(|t| t.contains_key(*n))) {
                    return reject(format!("There is no token named “{missing}”."));
                }
                self.save(|s| {
                    if let Some(t) = s.tokens.get_mut(&caller.user) {
                        t.retain(|n, _| !names.contains(n));
                    }
                })
            }
            Op::Dns(op) => {
                let reply = dns::run(self, &caller, op)?;
                // Where mail goes depends on the MX records. The zone is already served, so an error does not undo it.
                if matches!(reply, panelkeel_proto::dns::Reply::Changed { .. })
                    && let Err(e) = mail::refresh(self)
                {
                    panelkeel_log::error!("mail: the new routing is not in use: {e}");
                }
                Ok(Reply::Dns(reply))
            }
            Op::Ssl(op) => ssl::run(self, &caller, op).map(Reply::Ssl),
            Op::Db(op) => db::run(self, &caller, op).map(Reply::Db),
            Op::Pg(op) => pg::run(self, &caller, op).map(Reply::Pg),
            Op::Domains(op) => domains::run(self, &caller, op).map(Reply::Domains),
            Op::Accounts(op) => accounts::run(self, &caller, op).map(Reply::AccountPart),
            Op::Quota(op) => quota::run(self, &caller, op).map(Reply::Quota),
            Op::Setup(op) => setup::run(self, &caller, op).map(Reply::Setup),
            Op::Session(op) => session::run(self, &caller, op).map(Reply::Session),
            Op::MailServer(op) => mailserver::run(self, &caller, op).map(Reply::MailServer),
            Op::Mail(op) => mail::run(self, &caller, op).map(Reply::Mail),
            Op::Ftp(op) => ftp::run(self, &caller, op).map(Reply::Ftp),
            Op::People(op) => people::run(self, &caller, op).map(Reply::People),
            Op::WebDisk(op) => webdisk::run(self, &caller, op).map(Reply::WebDisk),
            Op::Calendars(op) => calendars::run(self, &caller, op).map(Reply::Calendars),
            // `Panel::work_for_dav` does these.
            Op::Dav { .. } => Err(Failure::AccessDenied),
            Op::Cron(op) => cron::run(self, &caller, op).map(Reply::Cron),
            Op::SshPort => self.system.ssh_port().map(Reply::SshPort).map_err(internal("ask the SSH server")),
            // Handled in `Panel::work_on_files`, without the lock.
            Op::Files(_) => Err(Failure::AccessDenied),
            Op::Security(op) => security::run(self, &caller, op).map(Reply::Security),
            Op::Backup(op) => backup::run(self, &caller, op).map(Reply::Backup),
            Op::Resellers(op) => resellers::run(self, &caller, op),
            Op::Features(op) => features::run(self, &caller, op).map(Reply::Features),
            // Taken out before, because hooks do not run while the state is locked.
            Op::Hooks(_) | Op::Plugins(_) => Err(Failure::AccessDenied),
            Op::Web(op) => web::run(self, &caller, op).map(Reply::Web),
            Op::WebServer(op) => webserver::run(self, op).map(Reply::WebServer),
            Op::Stats(op) => stats::run(self, &caller, op).map(Reply::Stats),
            Op::Mailbox(op) => mailbox::run(self, &caller, op).map(Reply::Mailbox),
            Op::Personal(op) => personal::run(self, &caller, op).map(Reply::Personal),
            Op::Settings(op) => settings::run(self, &caller, op).map(Reply::Settings),
            // Only `Panel::run_server` does these.
            Op::Server(_) | Op::Software(_) => Err(Failure::AccessDenied),
            // Only `Panel::run_ipv6` does these.
            Op::Ipv6(_) => Err(Failure::AccessDenied),
            // These wait for other servers, so `Panel::answer` keeps them away from the lock.
            Op::Transfer(_) => Err(Failure::AccessDenied),
            // The answer needs a file, so `Panel::run_with_file` takes it.
            Op::Terminal(_) | Op::Leech(_) => Err(Failure::AccessDenied),
            // `Panel::run` takes these.
            Op::Profile(_) | Op::Nodes(_) => Err(Failure::AccessDenied),
            Op::Apps(_)
            | Op::WebApps(_)
            | Op::Lists(_)
            | Op::Lookup(_)
            | Op::Delivery(_)
            | Op::External(_)
            | Op::Integration(_)
            | Op::Protection(_) => Err(Failure::AccessDenied),
        }
    }

    fn parts_created(&mut self, user: &str) -> io::Result<()> {
        dns::account_created(self, user)?;
        ssl::account_created(self, user)?;
        db::account_created(self, user)?;
        session::account_created(self, user)?;
        mail::account_created(self, user)
    }

    /// Tries every part, and returns the first error.
    fn parts_removed(&mut self, user: &str) -> io::Result<()> {
        let people = people::account_removed(self, user);
        let dav = webdisk::account_removed(self, user).and(calendars::account_removed(self, user));
        let ftp = ftp::account_removed(self, user);
        // First, because it still needs the user, and its databases go with `db`.
        let apps = apps::account_removed(self, user);
        // While the websites are still known.
        let security = security::account_removed(self, user);
        let protection = protection::account_removed(self, user);
        let backup = backup::account_removed(self, user);
        let mail = mail::account_removed(self, user);
        let session = session::account_removed(self, user);
        let db = db::account_removed(self, user);
        let pg = pg::account_removed(self, user);
        let ssl = ssl::account_removed(self, user);
        let dns = dns::account_removed(self, user);
        let domains = domains::account_removed(self, user);
        let web = web::account_removed(self, user).and(stats::account_removed(self, user));
        let personal = personal::account_removed(self, user);
        let others = external::account_removed(self, user).and(integration::account_removed(self, user));
        let ipv6 = ipv6::account_removed(self, user);
        let nodes = nodes::account_removed(self, user);
        let status = resellers::account_removed(self, user).and(features::account_removed(self, user));
        let status = status.and(accounts::account_removed(self, user));
        let parts = apps.and(backup).and(security).and(protection).and(mail).and(status).and(session).and(db).and(pg);
        parts
            .and(ssl)
            .and(dns)
            .and(domains)
            .and(web)
            .and(ftp)
            .and(dav)
            .and(people)
            .and(personal)
            .and(ipv6)
            .and(others)
            .and(nodes)
    }

    fn parts_suspended(&mut self, user: &str, suspended: bool) -> io::Result<()> {
        let apps = apps::account_suspended(self, user, suspended);
        let mail = mail::account_suspended(self, user, suspended);
        let session = session::account_suspended(self, user, suspended);
        let db = db::account_suspended(self, user, suspended);
        let pg = pg::account_suspended(self, user, suspended);
        let ssl = ssl::account_suspended(self, user, suspended);
        let dns = dns::account_suspended(self, user, suspended);
        apps.and(mail).and(session).and(db).and(pg).and(ssl).and(dns)
    }

    /// Accounts get what changed in the package, and keep what was changed for them alone.
    fn edit_package(&mut self, caller: &Caller, name: &str, limits: Limits) -> Outcome {
        quota::check_limits(&limits)?;
        let name = resellers::own_package(&self.store.state, caller, name)?;
        let old = self.package(&name)?.clone();
        accounts::check_extensions(self, &limits, &old)?;
        resellers::may_choose(&self.store.state, caller, &limits, Some(&old), resellers::For::Package)?;
        let using = self.store.state.accounts.iter().filter(|(_, a)| a.package == name);
        let mut accounts = Vec::new();
        for (user, a) in using {
            accounts.push((user.clone(), a.owner.clone(), a.limits.clone(), quota::merged(&a.limits, &old, &limits)?));
        }
        let owned = accounts.iter().filter(|(_, owner, ..)| *owner == caller.user);
        let promises = owned.map(|(user, _, _, new)| resellers::Promise::new(user, &name, new)).collect();
        resellers::within_limits(self, caller, promises)?;
        for (n, (user, _, _, new)) in accounts.iter().enumerate() {
            let Err(e) = self.change_limits(user, new.clone(), |_| ()) else { continue };
            for (user, _, old, _) in &accounts[..=n] {
                if self.change_limits(user, old.clone(), |_| ()).is_err() {
                    panelkeel_log::error!("could not give {user} its old limits back");
                }
            }
            return Err(e);
        }
        self.save(|s| {
            s.packages.insert(name.clone(), limits);
        })?;
        Ok(Reply::Package(name))
    }

    /// Signs the user out everywhere.
    fn set_password(&mut self, user: &str, password: &Secret) -> Outcome {
        let (uid, suspended) = {
            let a = self.account(user)?;
            (a.uid, a.suspension.is_some())
        };
        validate::password(&password.0).map_err(Failure::Rejected)?;
        security::strength::require(self, Use::Passwd, &password.0)?;
        self.system.set_password(user, &password.0).map_err(internal("change the password"))?;
        session::end_all(self, user);
        accounts::password_changed(self, user).map_err(internal("save the change"))?;
        if suspended {
            // Setting a password removes the lock.
            self.system.suspend_user(user, uid).map_err(internal("keep the account suspended"))?;
        }
        mail::password_changed(self, user).map_err(internal("change the password for mail"))?;
        self.password_changed(user);
        Ok(Reply::Done)
    }

    fn save(&mut self, change: impl FnOnce(&mut State)) -> Outcome {
        self.store.update(change).map_err(internal("save the change"))?;
        Ok(Reply::Done)
    }

    /// The gate for every change: only users the panel created can be named.
    fn account(&self, user: &str) -> Result<&Account, Failure> {
        match self.store.state.accounts.get(user) {
            Some(a) if a.uid >= system::MIN_UID => Ok(a),
            _ => reject("The account does not exist."),
        }
    }

    fn site(&self, user: &str, suspended: bool) -> Result<Site, Failure> {
        let a = self.account(user)?;
        Ok(Site {
            user: user.into(),
            home: a.home.clone(),
            suspended,
            over_limit: self.store.state.stats.over_limit.contains(user),
            owner: a.owner.clone(),
            php: web::php(self, user),
            websites: domains::websites(self, user),
        })
    }

    fn package(&self, name: &str) -> Result<&Limits, Failure> {
        self.store
            .state
            .packages
            .get(name)
            .ok_or_else(|| Failure::Rejected(format!("There is no package named “{}”.", name.escape_debug())))
    }

    fn check_username(&self, user: &str) -> Result<(), Failure> {
        self.check_new_name(user, None)
    }

    /// `own` is the present name of the account that shall get the new one.
    fn check_new_name(&self, user: &str, own: Option<&str>) -> Result<(), Failure> {
        validate::username(user).map_err(Failure::Rejected)?;
        if self.store.state.accounts.contains_key(user) {
            return reject(format!("The username “{user}” is already in use."));
        }
        let short = |u: &str| u[..u.len().min(8)].to_owned();
        // Its old paths lead to the account that has another name now. Whoever got the name could put programs there.
        let former = self.store.state.account_part.former.get(user).map(String::as_str);
        let changing = self.store.state.renaming.as_ref().is_some_and(|j| j.is_about(user));
        if former.is_some() && former != own || changing {
            return reject(format!("Another account was called “{user}” before, and its old paths have this name."));
        }
        let others = self.store.state.accounts.keys().filter(|u| Some(u.as_str()) != own);
        if others.into_iter().any(|u| short(u) == short(user)) {
            return reject("Another account's username begins with the same 8 characters.");
        }
        if self.system.user_exists(user).map_err(internal("look up the user"))? {
            return reject("This username is already in use on the server.");
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        caller: &Caller,
        owner: String,
        user: String,
        domain: &str,
        password: Option<Secret>,
        contact_email: String,
        package: String,
        feature_list: Option<String>,
        more: panelkeel_proto::resellers::More,
    ) -> Outcome {
        self.check_username(&user)?;
        let domain = validate::domain(domain).map_err(Failure::Rejected)?;
        validate::email(&contact_email).map_err(Failure::Rejected)?;
        domains::may_add(self, &user, &domain, false)?;
        if !caller.is_administrator() {
            domains::reseller_may_choose(self, &user, &domain)?;
        }
        if !more.replace_zone {
            dns::may_have(self, &user, &domain, domains::By::Administrator)?;
        }
        let package = resellers::find_package(&self.store.state, caller, &package)?;
        let mut limits = self.package(&package)?.clone();
        if let Some(list) = feature_list {
            features::may_assign(&self.store.state, caller, &list)?;
            limits.feature_list = list;
        }
        resellers::may_choose(&self.store.state, caller, &limits, None, resellers::For::AccountByPackage)?;
        let chosen = accounts::choose(self, caller, &user, &owner, &mut limits, &more)?;
        resellers::within_limits(self, caller, vec![resellers::Promise::new(&user, &package, &limits)])?;
        let generated = match &password {
            Some(p) => {
                validate::password(&p.0).map_err(Failure::Rejected)?;
                security::strength::require(self, Use::Createacct, &p.0)?;
                None
            }
            None => {
                let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
                Some(Secret(random_text(20, alphabet).map_err(internal("generate a password"))?))
            }
        };
        let password = password.or_else(|| generated.clone()).map(|s| s.0).unwrap_or_default();

        let accounts::Chosen { home, uid, ip, package_name, enhancements } = chosen;
        let uid = match uid {
            Some(uid) => uid,
            None => {
                let last = self.store.state.accounts.values().map(|a| a.uid).chain([self.store.state.last_uid]).max();
                self.system.unused_uid(last.unwrap_or(0)).map_err(internal("choose a user number"))?
            }
        };
        self.store
            .update(|s| {
                s.last_uid = s.last_uid.max(uid);
                s.creating = Some((user.clone(), uid));
                s.account_part.free_uids.remove(&uid);
            })
            .map_err(internal("save the user number"))?;
        let old_zone = if more.replace_zone { dns::take(self, caller, &domain)? } else { None };
        let shell = security::jail::shell(self, &user, limits.shell);
        let made = self
            .system
            .create_user(&user, uid, &home, shell)
            .and_then(|()| if more.home.is_some() { self.system.link_home(&user, Some(&home)) } else { Ok(()) })
            .map_err(internal("create the user"));
        if let Err(e) = made {
            if let Some(old) = old_zone {
                dns::put_back(self, &domain, old);
            }
            return Err(e);
        }
        let account = Account {
            domain: domain.clone(),
            ip,
            owner: owner.clone(),
            contact_email,
            package: package_name.clone().unwrap_or(package),
            limits,
            uid,
            home,
            created_at: now(),
            suspension: None,
        };
        let finished = self.system.set_password(&user, &password).and_then(|()| {
            self.store.update(|s| {
                if let Some(name) = &package_name {
                    s.packages.insert(name.clone(), account.limits.clone());
                }
                if !enhancements.is_empty() {
                    s.account_part.assigned.insert(user.clone(), enhancements);
                }
                s.accounts.insert(user.clone(), account.clone());
            })?;
            quota::enforce(self, uid, account.limits.quota_mb)?;
            self.parts_created(&user)?;
            // After the parts, because the site needs its certificate.
            let site = self.site(&user, false).map_err(|_| io::ErrorKind::NotFound)?;
            let published = self.system.publish_site(&site)?;
            self.store.update(|s| s.creating = None)?;
            Ok(published)
        });
        let site_published = match finished {
            Ok(published) => published,
            Err(e) => {
                let parts = self.parts_removed(&user);
                let site = self.system.withdraw_site(&user);
                let account = self.system.remove_user(&user, uid);
                let record = self.store.update(|s| {
                    s.accounts.remove(&user);
                    if let Some(name) = &package_name {
                        s.packages.remove(name);
                    }
                    // A user that is still there is tried again at the next start.
                    if account.is_ok() {
                        s.creating = None;
                    }
                });
                let undone = parts.and(site).and(account).and(record);
                if let Err(undo) = undone {
                    panelkeel_log::error!("could not undo the creation of {user}: {undo}");
                }
                if let Some(old) = old_zone {
                    dns::put_back(self, &domain, old);
                }
                return Err(internal("finish the account")(e));
            }
        };
        let account = Box::new(self.info(&user, &account));
        let (dns, quota_problem) = (dns::created(self, &user), self.system.quota_problem());
        Ok(Reply::Created { account, generated_password: generated, site_published, dns, quota_problem })
    }

    /// Takes away an account whose creation was cut off, for example by a power failure.
    pub(crate) fn finish_creation(&mut self) -> io::Result<()> {
        let Some((user, uid)) = self.store.state.creating.clone() else { return Ok(()) };
        panelkeel_log::warn!("the creation of {user} was cut off, so it is undone");
        if self.store.state.accounts.get(&user).is_some_and(|a| a.uid == uid) {
            let op = Op::RemoveAccount { user: user.clone(), keep_dns: false };
            self.run(Caller::root(session::How::Local), op).map_err(|e| io::Error::other(format!("{e:?}")))?;
        } else if self.system.user_number(&user)? == Some(uid) {
            self.system.remove_user(&user, uid)?;
        }
        self.store.update(|s| s.creating = None)
    }

    /// Those that the caller reaches.
    fn accounts(&mut self, caller: &Caller, search: Option<Search>) -> Outcome {
        let pattern = match &search {
            Some(s) if !s.exact => Some(
                regex::RegexBuilder::new(&s.text)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|_| Failure::Rejected("The search is not a valid regular expression.".into()))?,
            ),
            _ => None,
        };
        let found: Vec<(String, Account)> = self
            .store
            .state
            .accounts
            .iter()
            .filter(|(user, _)| caller.manages(user))
            .filter(|(user, a)| {
                let Some(s) = &search else { return true };
                let value = match s.by {
                    SearchBy::User => user.as_str(),
                    SearchBy::Domain => &a.domain,
                    SearchBy::Owner => &a.owner,
                    SearchBy::Ip => &a.ip,
                    SearchBy::Package => &a.package,
                };
                pattern.as_ref().map_or(value == s.text, |p| p.is_match(value))
            })
            .map(|(u, a)| (u.clone(), a.clone()))
            .collect();
        Ok(Reply::Accounts(found.iter().map(|(u, a)| self.info(u, a)).collect()))
    }

    fn info(&mut self, user: &str, a: &Account) -> AccountInfo {
        let usage = match self.usage.get(user) {
            Some((at, u)) if at.elapsed() < USAGE_LIFETIME => *u,
            _ => {
                let u = self.system.usage(&a.home, a.uid);
                self.usage.insert(user.into(), (Instant::now(), u));
                u
            }
        };
        let created = chrono::DateTime::from_timestamp(a.created_at, 0).unwrap_or_default();
        AccountInfo {
            user: user.into(),
            domain: a.domain.clone(),
            owner: a.owner.clone(),
            contact_email: a.contact_email.clone(),
            package: a.package.clone(),
            limits: a.limits.clone(),
            ip: a.ip.clone(),
            ipv6: ipv6::of(&self.store.state, user),
            uid: a.uid,
            home: a.home.clone(),
            shell: if a.suspension.is_some() {
                "/bin/false"
            } else {
                security::jail::shell(self, user, a.limits.shell)
            }
            .into(),
            created_at: a.created_at,
            created_text: created.with_timezone(&chrono::Local).format("%y %b %d %H:%M").to_string(),
            suspension: a.suspension.clone(),
            defer_fail_least: delivery::defer_fail_least(&self.store.state.settings),
            outgoing_mail: self.store.state.mail.accounts.get(user).map(|m| m.outgoing).unwrap_or_default(),
            backup: self.takes_part(user),
            has_backup: self.has_backup(user),
            disk_used_mb: usage.0,
            inodes_used: usage.1,
            shares_ip: accounts::shares_address(&self.store.state, user, &a.ip),
            mail_node: self.store.state.nodes.alias_of(user).map(Into::into),
        }
    }

    fn create_token(
        &mut self,
        caller: &Caller,
        name: String,
        acls: BTreeSet<String>,
        expires_at: Option<i64>,
        allowed_ips: Vec<String>,
    ) -> Outcome {
        validate::token_name(&name).map_err(Failure::Rejected)?;
        if self.store.state.tokens.get(&caller.user).is_some_and(|t| t.contains_key(&name)) {
            return reject("A token with this name already exists.");
        }
        accounts::check_token(caller, &acls, expires_at)?;
        let allowed_ips = accounts::addresses(&allowed_ips)?;
        let token = random_text(32, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789").map_err(internal("generate a token"))?;
        let entry = Token {
            hash: hash(&token),
            acls: if acls.is_empty() { caller.acls.clone() } else { acls },
            created_at: now(),
            expires_at,
            allowed_ips,
        };
        let info = token_info(&name, &entry);
        self.save(|s| {
            s.tokens.entry(caller.user.clone()).or_default().insert(name, entry);
        })?;
        Ok(Reply::Token { info, token: Secret(token) })
    }
}

fn token_info(name: &str, t: &Token) -> TokenInfo {
    TokenInfo {
        name: name.into(),
        acls: t.acls.clone(),
        created_at: t.created_at,
        expires_at: t.expires_at,
        allowed_ips: t.allowed_ips.iter().map(ToString::to_string).collect(),
    }
}

/// A system that only remembers what it was told, for tests.
#[derive(Default)]
pub struct FakeSystem {
    /// User name, then password, shell and whether the login is locked.
    pub users: BTreeMap<String, (String, String, bool)>,
    pub fail_passwords: bool,
    pub fail_sites: bool,
    pub sites: BTreeMap<String, Site>,
    pub dns: dns::Fake,
    pub ssl: ssl::Fake,
    pub db: db::Fake,
    pub pg: pg::Fake,
    pub session: session::Fake,
    pub webmail: webmail::Fake,
    pub mail: mail::Fake,
    pub delivery: delivery::Fake,
    pub mailserver: mailserver::Fake,
    pub files: files::Fake,
    pub cron: cron::Fake,
    pub ftp: ftp::FakeFtp,
    pub domains: domains::Fake,
    pub quota: quota::Fake,
    pub server: server::Fake,
    pub software: software::Fake,
    pub setup: setup::Fake,
    pub security: security::Fake,
    pub apps: apps::Fake,
    pub terminal: terminal::Fake,
    pub personal: personal::Fake,
    /// The administrator's list of well-known domains.
    pub common_domains: String,
    pub plugins: plugins::Fake,
    pub protection: protection::Fake,
    pub resellers: resellers::Fake,
    pub web: web::Fake,
    pub webserver: webserver::Fake,
    pub stats: stats::Fake,
    pub backup: backup::Fake,
    pub accounts: accounts::Fake,
    pub lists: lists::Fake,
}

impl System for FakeSystem {
    fn user_exists(&self, user: &str) -> io::Result<bool> {
        Ok(user == "root" || user == "daemon" || self.users.contains_key(user))
    }
    fn user_number(&self, user: &str) -> io::Result<Option<u32>> {
        // This system does not keep numbers, and every user in it was made by the panel.
        Ok(self.users.contains_key(user).then_some(1001))
    }
    fn unused_uid(&self, last: u32) -> io::Result<u32> {
        Ok(last.max(1000) + 1)
    }
    fn create_user(&mut self, user: &str, _: u32, _: &str, shell: &str) -> io::Result<()> {
        self.users.insert(user.into(), (String::new(), shell.into(), false));
        Ok(())
    }
    fn set_password(&mut self, user: &str, password: &str) -> io::Result<()> {
        if self.fail_passwords {
            return Err(io::Error::other("told to fail"));
        }
        if user == "root" {
            self.session.root_password = Some(password.into());
            return Ok(());
        }
        let u = self.users.get_mut(user).ok_or(io::ErrorKind::NotFound)?;
        (u.0, u.2) = (password.into(), false);
        Ok(())
    }
    fn suspend_user(&mut self, user: &str, _: u32) -> io::Result<()> {
        self.accounts.renaming.step()?;
        self.users.get_mut(user).ok_or(io::ErrorKind::NotFound)?.2 = true;
        Ok(())
    }
    fn unsuspend_user(&mut self, user: &str) -> io::Result<()> {
        self.accounts.renaming.step()?;
        self.users.get_mut(user).ok_or(io::ErrorKind::NotFound)?.2 = false;
        Ok(())
    }
    fn set_shell(&mut self, user: &str, shell: &str) -> io::Result<()> {
        self.users.get_mut(user).ok_or(io::ErrorKind::NotFound)?.1 = shell.into();
        Ok(())
    }
    fn remove_user(&mut self, user: &str, _: u32) -> io::Result<()> {
        self.users.remove(user);
        cron::forget(self, user)
    }
    fn publish_site(&mut self, site: &Site) -> io::Result<bool> {
        self.accounts.renaming.step()?;
        if self.fail_sites {
            return Err(io::Error::other("told to fail"));
        }
        self.sites.insert(site.user.clone(), site.clone());
        Ok(true)
    }
    fn withdraw_site(&mut self, user: &str) -> io::Result<()> {
        self.sites.remove(user);
        Ok(())
    }
    fn remove_logs(&mut self, _: &[String]) -> io::Result<()> {
        Ok(())
    }
    fn usage(&self, _: &str, _: u32) -> (u64, u64) {
        (14, 3)
    }
    fn hostname(&self) -> String {
        self.server.hostname()
    }
    fn load(&self) -> [f64; 3] {
        [0.5, 0.25, 0.1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(system: FakeSystem) -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        (Panel::new(store, system), dir)
    }

    fn root(p: &Panel<FakeSystem>, op: Op) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn create(user: &str, domain: &str) -> Op {
        Op::CreateAccount {
            user: user.into(),
            domain: domain.into(),
            password: Some(Secret("first-pass".into())),
            contact_email: String::new(),
            package: "default".into(),
        }
    }

    fn token(p: &Panel<FakeSystem>, acls: &[&str], expires_at: Option<i64>, ips: &[&str]) -> String {
        let name = format!("t{}", now() as usize + acls.len() + ips.len());
        let op = Op::CreateToken {
            name,
            acls: acls.iter().map(|s| s.to_string()).collect(),
            expires_at,
            allowed_ips: ips.iter().map(|s| s.to_string()).collect(),
        };
        match root(p, op).unwrap() {
            Reply::Token { token, .. } => token.0,
            other => panic!("{other:?}"),
        }
    }

    fn with(p: &Panel<FakeSystem>, token: &str, ip: &str, op: Op) -> Outcome {
        let auth = Auth::Token { user: "root".into(), token: token.into(), ip: ip.parse().unwrap() };
        p.handle(Request { auth, op }, false)
    }

    #[test]
    fn claiming_root_needs_a_root_process() {
        let (p, _d) = panel(FakeSystem::default());
        let r = p.handle(Request { auth: Auth::LocalRoot, op: Op::ServerInfo }, false);
        assert_eq!(r.unwrap_err(), Failure::AccessDenied);
    }

    #[test]
    fn tokens_respect_privileges_addresses_and_revocation() {
        let (p, _d) = panel(FakeSystem::default());
        let t = token(&p, &["list-accts"], None, &["10.0.0.0/8"]);
        let list = || Op::ListAccounts { search: None };
        assert!(with(&p, &t, "10.1.2.3", list()).is_ok());
        assert!(with(&p, &t, "::ffff:10.1.2.3", list()).is_ok());
        assert_eq!(with(&p, &t, "11.0.0.1", list()).unwrap_err(), Failure::AccessDenied);
        assert_eq!(with(&p, "WRONG", "10.1.2.3", list()).unwrap_err(), Failure::AccessDenied);
        let r = with(&p, &t, "10.1.2.3", create("bob", "bob.example"));
        assert_eq!(r.unwrap_err(), Failure::MissingPrivilege("create-acct".into()));
        let Reply::Tokens(all) = root(&p, Op::ListTokens).unwrap() else { panic!() };
        root(&p, Op::RevokeTokens { names: vec![all[0].name.clone()] }).unwrap();
        assert_eq!(with(&p, &t, "10.1.2.3", list()).unwrap_err(), Failure::AccessDenied);
    }

    #[test]
    fn a_token_cannot_make_a_stronger_token() {
        let (p, _d) = panel(FakeSystem::default());
        let t = token(&p, &["manage-api-tokens"], None, &[]);
        let op = |acls: &[&str]| Op::CreateToken {
            name: "child".into(),
            acls: acls.iter().map(|s| s.to_string()).collect(),
            expires_at: None,
            allowed_ips: vec![],
        };
        assert!(with(&p, &t, "10.0.0.1", op(&["all"])).is_err());
        let Reply::Token { info, .. } = with(&p, &t, "10.0.0.1", op(&[])).unwrap() else { panic!() };
        assert_eq!(info.acls, ["manage-api-tokens".to_owned()].into());
    }

    #[test]
    fn system_users_cannot_be_touched() {
        let (p, _d) = panel(FakeSystem::default());
        for user in ["root", "daemon"] {
            assert!(root(&p, Op::RemoveAccount { user: user.into(), keep_dns: false }).is_err());
            // The system's root password never changes, see `session::set_root_password`.
            let password = Secret("whatever1".into());
            assert!(root(&p, Op::SetPassword { user: user.into(), password }).is_err());
            assert!(root(&p, create(user, "x.example")).is_err());
        }
    }

    #[test]
    fn duplicates_are_refused() {
        let (p, _d) = panel(FakeSystem::default());
        root(&p, create("abcdefgh1", "one.example")).unwrap();
        assert!(root(&p, create("abcdefgh2", "two.example")).is_err());
        assert!(root(&p, create("other", "ONE.example")).is_err());
        assert!(root(&p, create("other", "www.one.example")).is_err());
    }

    #[test]
    fn a_new_password_does_not_end_a_suspension() {
        let (p, _d) = panel(FakeSystem::default());
        root(&p, create("bob", "bob.example")).unwrap();
        root(&p, Op::SuspendAccount { user: "bob".into(), reason: "unpaid".into(), lock: false, leave_ftp: false })
            .unwrap();
        root(&p, Op::SetPassword { user: "bob".into(), password: Secret("second-pass".into()) }).unwrap();
        assert_eq!(
            p.inner.lock().unwrap().system.users["bob"],
            ("second-pass".into(), "/usr/sbin/nologin".into(), true)
        );
    }

    #[test]
    fn a_failed_creation_leaves_nothing_behind() {
        for (fail_passwords, fail_sites) in [(true, false), (false, true)] {
            let (p, _d) = panel(FakeSystem { fail_passwords, fail_sites, ..Default::default() });
            assert!(root(&p, create("bob", "bob.example")).is_err());
            let inner = p.inner.lock().unwrap();
            let system = &inner.system;
            assert_eq!(inner.store.state.last_uid, 1001, "but nobody else gets its number");
            assert!(system.users.is_empty() && system.sites.is_empty() && inner.store.state.accounts.is_empty());
        }
    }

    #[test]
    fn a_creation_that_was_cut_off_is_undone() {
        // Before and after the account was noted, and then not at all.
        for (noted, uid, stays) in [(true, 1001, false), (false, 1001, false), (false, 1002, true)] {
            let (p, _d) = panel(FakeSystem::default());
            root(&p, create("bob", "bob.example")).unwrap();
            let mut inner = p.inner.lock().unwrap();
            assert!(inner.store.state.creating.is_none());
            let cut = |s: &mut State| {
                s.creating = Some(("bob".into(), uid));
                noted.then_some(()).or_else(|| s.accounts.remove("bob").map(drop))
            };
            inner.store.update(cut).unwrap();
            inner.finish_creation().unwrap();
            assert_eq!(inner.system.users.contains_key("bob"), stays, "somebody else's user is left alone");
            assert!(inner.store.state.accounts.is_empty() && inner.store.state.creating.is_none());
        }
    }

    #[test]
    fn the_website_follows_the_account() {
        let (p, _d) = panel(FakeSystem::default());
        let state = |p: &Panel<FakeSystem>| p.inner.lock().unwrap().system.sites.get("bob").map(|s| s.suspended);
        root(&p, create("bob", "bob.example")).unwrap();
        assert_eq!(state(&p), Some(false));
        root(&p, Op::SuspendAccount { user: "bob".into(), reason: "unpaid".into(), lock: false, leave_ftp: false })
            .unwrap();
        assert_eq!(state(&p), Some(true));
        root(&p, Op::UnsuspendAccount { user: "bob".into() }).unwrap();
        assert_eq!(state(&p), Some(false));
        root(&p, Op::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
        assert_eq!(state(&p), None);
    }

    #[test]
    fn state_survives_a_restart_and_hides_tokens() {
        let (p, d) = panel(FakeSystem::default());
        root(&p, create("bob", "bob.example")).unwrap();
        let t = token(&p, &[], None, &[]);
        let path = d.path().join("state.json");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&t) && !text.contains("first-pass"));
        let again = Store::open(&path, "").unwrap();
        assert_eq!(again.state.accounts["bob"].domain, "bob.example");
    }
}
