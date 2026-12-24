//! What this server does. A role that is switched off takes its services, the
//! features of accounts and its operations with it. What accounts have stays,
//! so a role that comes back finds everything as it was.
//!
//! The list of roles in the state is what counts. It changes first, and the
//! services follow. If the panel is stopped in between, or an update starts a
//! service again, [`Panel::settle_profile`] puts them in line.

use crate::server::machine::Machine;
use crate::server::{self, locked};
use crate::{Caller, Inner, Panel, access, internal, mail, now, reject, security, session, store, system};
use panelkeel_proto::profile::*;
use panelkeel_proto::{Failure, Op as AnyOp, db, dns, pg, security::Op as Security};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

/// Answers on port 80 when the web server does not.
const PLAIN: &str = "panelkeel-plain.service";
/// The same for lists, which are no service of the table.
const LISTS: &str = "panelkeel-lists.service";
const LINES: usize = 500;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    profile: Profile,
    off: BTreeSet<Role>,
    /// Services that were in use until their role went. They come back with it, and no others:
    /// somebody may have switched one off for good.
    stopped: BTreeSet<String>,
}

impl State {
    pub(crate) fn on(&self, role: Role) -> bool {
        !self.off.contains(&role)
    }

    pub(crate) fn current(&self) -> Profile {
        self.profile
    }

    /// Whether the service belongs to a role that is off.
    pub(crate) fn stops(&self, service: &str) -> bool {
        self.off.iter().any(|r| services(*r).contains(&service))
    }
}

/// The last activation. After a restart of the panel nobody needs it.
#[derive(Default)]
pub(crate) struct Live {
    id: String,
    lines: Vec<String>,
    running: bool,
    problem: String,
    /// Accepted, and not begun.
    waiting: Option<(Profile, BTreeSet<Role>)>,
}

pub(crate) fn title(role: Role) -> &'static str {
    match role {
        Role::Calendars => "Calendars and contacts",
        Role::Dns => "DNS",
        Role::Files => "File storage",
        Role::Ftp => "FTP",
        Role::LocalMail => "Local mail",
        Role::MySql => "MySQL",
        Role::PostgreSql => "PostgreSQL",
        Role::ReceiveMail => "Receive mail",
        Role::RelayMail => "Relay mail",
        Role::SendMail => "Send mail",
        Role::SpamFilter => "Spam filter",
        Role::WebDisk => "Web disk",
        Role::Webmail => "Webmail",
        Role::WebServer => "Web server",
    }
}

/// By the names of the part `server`. Calendars and the web disk are in the panel's own service.
fn services(role: Role) -> &'static [&'static str] {
    match role {
        Role::Dns => &["named"],
        Role::Ftp => &["ftpd"],
        Role::MySql => &["mysql"],
        Role::PostgreSql => &["postgresql"],
        // Dovecot itself stays, because it also brings mail into mailboxes. Its files say what it opens.
        Role::ReceiveMail => &["cPGreyList", "imap", "pop"],
        Role::SpamFilter => &["spamd"],
        Role::Webmail => &["panelkeel-webmail"],
        Role::WebServer => &["httpd"],
        Role::Calendars | Role::Files | Role::LocalMail | Role::RelayMail | Role::SendMail | Role::WebDisk => &[],
    }
}

/// The roles that a feature of accounts cannot do without.
fn needs(feature: &str) -> &'static [Role] {
    match feature {
        "caldavcarddav" => &[Role::Calendars],
        "webdisk" => &[Role::WebDisk],
        "dynamicdns" | "zoneedit" => &[Role::Dns],
        "ftpaccts" => &[Role::Ftp],
        "cpanelpro_images" | "diskusageviewer" | "filemanager" | "ssh" | "version_control" => &[Role::Files],
        "mysql" | "remotemysql" => &[Role::MySql],
        "phpmyadmin" => &[Role::MySql],
        "postgres" => &[Role::PostgreSql],
        "spamassassin" | "spambox" => &[Role::SpamFilter],
        "autoresponders" | "boxtrapper" | "blockers" | "defaultaddress" | "email_disk_usage" | "emailarchive"
        | "forwarders" | "greylist" | "lists" | "popaccts" => &[Role::ReceiveMail],
        "awstats"
        | "errlog"
        | "handlers"
        | "hotlink"
        | "indexmanager"
        | "ipdeny"
        | "lastvisits"
        | "mime"
        | "modsecurity"
        | "multiphp"
        | "multiphp_ini_editor"
        | "optimizewebsite"
        | "passengerapps"
        | "rawlog"
        | "redirects"
        | "webapp"
        | "webprotect" => &[Role::WebServer],
        "wordpress" => &[Role::WebServer, Role::MySql],
        _ => &[],
    }
}

/// The role that is missing for this feature.
pub(crate) fn missing(state: &store::State, feature: &str) -> Option<Role> {
    needs(feature).iter().copied().find(|r| !state.profile.on(*r))
}

fn refuse(role: Role) -> Failure {
    Failure::Rejected(format!(
        "This server's profile leaves out “{}”. An administrator can change it under Server Profile.",
        title(role)
    ))
}

/// Also for administrators: the service that would do it does not run.
pub(crate) fn check(state: &store::State, op: &AnyOp, features: &[&str]) -> Result<(), Failure> {
    if state.profile.off.is_empty() {
        return Ok(());
    }
    // One of them is enough for the operation.
    let mut lacking = features.iter().map(|f| missing(state, f));
    let role =
        if features.is_empty() { of(op) } else { lacking.next().flatten().filter(|_| lacking.all(|r| r.is_some())) };
    match role.filter(|r| !state.profile.on(*r)) {
        Some(role) => Err(refuse(role)),
        None => Ok(()),
    }
}

/// For operations on the whole server, which belong to no feature.
fn of(op: &AnyOp) -> Option<Role> {
    match op {
        AnyOp::Db(
            db::Op::Everything
            | db::Op::ChangeSettings { .. }
            | db::Op::SetRootPassword { .. }
            | db::Op::Advice
            | db::Op::Settings
            | db::Op::RenameDatabase { .. }
            | db::Op::RenameUser { .. }
            | db::Op::SetPassword { .. },
        ) => Some(Role::MySql),
        AnyOp::Pg(
            pg::Op::Everything | pg::Op::RenameDatabase { .. } | pg::Op::RenameUser { .. } | pg::Op::SetPassword { .. },
        ) => Some(Role::PostgreSql),
        // Zones that accounts have stay in the list, but new ones would answer nobody.
        AnyOp::Dns(
            dns::Op::AddZone { .. }
            | dns::Op::EditZone { .. }
            | dns::Op::ResetZone { .. }
            | dns::Op::ChangeSigning { .. },
        ) => Some(Role::Dns),
        AnyOp::Security(Security::Waf(_)) => Some(Role::WebServer),
        _ => None,
    }
}

/// The roles that a choice switches off.
fn choose(profile: Profile, optional: &BTreeMap<Role, bool>) -> Result<BTreeSet<Role>, Failure> {
    if let Some(role) = optional.keys().find(|r| profile.part(**r) != Part::Optional) {
        return reject(format!("“{}” is not optional in this profile.", title(*role)));
    }
    let off = |role: &Role| match profile.part(*role) {
        Part::On => false,
        Part::Off => true,
        Part::Optional => !optional.get(role).copied().unwrap_or(false),
    };
    Ok(Role::ALL.into_iter().filter(off).collect())
}

/// How many accounts have something that stops with a role.
fn losses<S>(p: &Inner<S>, off: &BTreeSet<Role>) -> Vec<Loss> {
    let state = &p.store.state;
    let count = |role: &Role| {
        let has = |user: &String| {
            let mail = state.mail.accounts.get(user);
            match role {
                // Each account has a website, a home directory and its zones.
                Role::WebServer | Role::Files => true,
                Role::Dns => state.dns.zones.values().any(|z| z.owner == *user),
                Role::Ftp => state.ftp.has(user),
                Role::MySql => state.db.has(user),
                Role::PostgreSql => state.pg.has(user),
                Role::ReceiveMail | Role::Webmail => mail.is_some_and(|m| !m.boxes.is_empty() || !m.lists.is_empty()),
                Role::Calendars
                | Role::LocalMail
                | Role::RelayMail
                | Role::SendMail
                | Role::SpamFilter
                | Role::WebDisk => false,
            }
        };
        Loss { role: *role, accounts: state.accounts.keys().filter(|u| has(u)).count() }
    };
    off.iter().filter(|r| state.profile.on(**r)).map(count).filter(|l| l.accounts > 0).collect()
}

/// Suspending or removing an account also works on its databases, and must not fail for months.
fn check_databases(losses: &[Loss]) -> Result<(), Failure> {
    let found = losses.iter().find(|l| matches!(l.role, Role::MySql | Role::PostgreSql));
    match found {
        Some(l) => reject(format!(
            "{} accounts have databases of {}. Remove or move them before this server stops having it.",
            l.accounts,
            title(l.role)
        )),
        None => Ok(()),
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn run_profile(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let op = AnyOp::Profile(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        caller.need("all")?;
        let AnyOp::Profile(op) = op else { return Err(Failure::AccessDenied) };
        match op {
            Op::Read => {
                let services = self.installed_services().map_err(internal("read the services"))?;
                let state = &self.lock().store.state.profile;
                let missing = |r: &Role| {
                    let names = self::services(*r);
                    !names.is_empty() && !names.iter().any(|n| services.contains(*n))
                };
                Ok(Reply::Current {
                    profile: state.profile,
                    off: state.off.clone(),
                    missing: Role::ALL.into_iter().filter(missing).collect(),
                })
            }
            Op::Losses { profile, optional } => Ok(Reply::Losses(losses(&self.lock(), &choose(profile, &optional)?))),
            Op::Activate { profile, optional } => {
                let off = choose(profile, &optional)?;
                let mut p = self.lock();
                if p.profile.running {
                    return reject("Another profile is being activated. Wait until it is done.");
                }
                check_databases(&losses(&p, &off))?;
                let keeps = p.store.state.nodes.keeps_any();
                if keeps && [Role::ReceiveMail, Role::LocalMail].iter().any(|r| off.contains(r)) {
                    return reject("This server keeps mail for another one, so it cannot stop receiving mail.");
                }
                if profile != Profile::Standard && !p.store.state.nodes.is_free() {
                    return reject(
                        "Other servers work for this one, which only a standard server can have. Unlink them first.",
                    );
                }
                let id = format!(
                    "{}.{}",
                    now(),
                    crate::random_text(8, b"0123456789abcdef").map_err(internal("name the task"))?
                );
                p.profile = Live { id: id.clone(), running: true, waiting: Some((profile, off)), ..Live::default() };
                self.bell.notify_all();
                Ok(Reply::Started(id))
            }
            Op::Progress { id } => {
                let live = &self.lock().profile;
                if live.id.is_empty() || id.is_some_and(|id| id != live.id) {
                    return reject("There is no such activation. The panel forgets them when it restarts.");
                }
                Ok(Reply::Progress {
                    id: live.id.clone(),
                    lines: live.lines.clone(),
                    running: live.running,
                    problem: live.problem.clone(),
                })
            }
        }
    }

    /// Waits for an activation and does it. Nobody waits for the end, because the web server may stop.
    pub fn activate_next(&self, patience: Duration) {
        let mut p = self.lock();
        if p.profile.waiting.is_none() {
            p = self.bell.wait_timeout(p, patience).unwrap_or_else(|e| e.into_inner()).0;
        }
        let Some((profile, off)) = p.profile.waiting.take() else { return };
        drop(p);
        let result = self.change_profile(profile, off);
        let mut p = self.lock();
        p.profile.running = false;
        if let Err(Failure::Rejected(why)) = result {
            p.profile.problem = why;
        }
    }

    fn report(&self, line: impl Into<String>) {
        let line = line.into();
        panelkeel_log::info!("profile: {line}");
        let lines = &mut self.lock().profile.lines;
        if lines.len() < LINES {
            lines.push(line);
        }
    }

    fn change_profile(&self, profile: Profile, off: BTreeSet<Role>) -> Result<(), Failure> {
        let machine = self.machine();
        let _busy = locked(&self.server.busy);
        let before = self.lock().store.state.profile.clone();
        self.lock().save(|s| (s.profile.profile, s.profile.off) = (profile, off))?;
        let Err(e) = self.apply(&*machine, &before) else {
            self.report("Done.");
            self.tell_hooks(&before);
            return Ok(());
        };
        self.report(format!("This did not work: {e}"));
        self.report("The server gets its last profile back.");
        let failed = self.lock().store.state.profile.clone();
        self.lock().save(|s| (s.profile.profile, s.profile.off) = (before.profile, before.off))?;
        if let Err(undo) = self.apply(&*machine, &failed) {
            panelkeel_log::error!("profile: could not undo the change: {undo}");
            self.report(format!("That did not work either: {undo}"));
        }
        reject(format!("The profile was not changed: {e}"))
    }

    fn tell_hooks(&self, before: &State) {
        let now = self.lock().store.state.profile.clone();
        let changed = |on: &State, off: &State| Role::ALL.into_iter().filter(|r| on.on(*r) && !off.on(*r)).collect();
        for (event, roles) in [
            ("Server::Type::Change::disable", changed(before, &now)),
            ("Server::Type::Change::enable", changed(&now, before)),
        ] {
            let roles: Vec<Role> = roles;
            if roles.is_empty() {
                continue;
            }
            // Documented as the names of classes, like this one.
            let class = |m: &&str| format!("Cpanel::Server::Type::Role::{m}::Change");
            let data = json!({
                "services": roles.iter().flat_map(|r| services(*r)).collect::<Vec<_>>(),
                "changed_roles": roles.iter().flat_map(|r| r.modules()).map(class).collect::<Vec<_>>(),
            });
            let hooked = self.event("Whostmgr", event, None, |_| data);
            self.end_stage(hooked, "post", None);
        }
    }

    /// Brings the services in line with the state. `before` is what they were in line with.
    fn apply(&self, machine: &dyn Machine, before: &State) -> io::Result<()> {
        let now = self.lock().store.state.profile.clone();
        let gone: Vec<Role> = now.off.iter().filter(|r| before.on(**r)).copied().collect();
        let back: Vec<Role> = before.off.iter().filter(|r| now.on(**r)).copied().collect();
        for role in &gone {
            self.report(format!("Switching off: {}", title(*role)));
        }
        // The web server and the panel want the same port.
        if back.contains(&Role::WebServer) {
            machine.switch_units(&[PLAIN.into()], false)?;
        }
        for name in gone.iter().flat_map(|r| services(*r)) {
            self.stop_service(machine, name)?;
        }
        if gone.contains(&Role::WebServer) {
            machine.switch_units(&[PLAIN.into()], true)?;
        }
        if gone.contains(&Role::ReceiveMail) && self.has_lists() {
            machine.switch_units(&[LISTS.into()], false)?;
        }
        for role in &back {
            self.report(format!("Switching on: {}", title(*role)));
            for name in services(*role) {
                self.start_service(machine, name)?;
            }
        }
        if back.contains(&Role::ReceiveMail) && self.has_lists() {
            machine.switch_units(&[LISTS.into()], true)?;
        }
        let mut p = self.lock();
        if gone.iter().chain(&back).any(|r| matches!(r, Role::ReceiveMail | Role::RelayMail)) {
            drop(p);
            self.report("Writing the files of the mail server");
            self.refresh_mail_server();
            p = self.lock();
            mail::refresh(&mut p)?;
        }
        if gone.contains(&Role::Files) || back.contains(&Role::Files) {
            drop(p);
            self.report("Setting the shell of each account");
            p = self.lock();
            set_shells(&mut p)?;
        }
        Ok(())
    }

    fn has_lists(&self) -> bool {
        self.lock().store.state.mail.accounts.values().any(|m| !m.lists.is_empty())
    }

    fn stop_service(&self, machine: &dyn Machine, name: &str) -> io::Result<()> {
        let units: Vec<String> = server::used_units(machine, name)?;
        if units.is_empty() {
            return Ok(());
        }
        self.lock().store.update(|s| s.profile.stopped.insert(name.into()))?;
        if !server::is_shared(name) {
            machine.switch_units(&units, false)?;
            self.report(format!("{name} is off"));
        }
        locked_forget(self, name);
        Ok(())
    }

    fn start_service(&self, machine: &dyn Machine, name: &str) -> io::Result<()> {
        if !self.lock().store.state.profile.stopped.contains(name) {
            return Ok(());
        }
        if !server::is_shared(name) {
            server::start_units(machine, name)?;
            self.report(format!("{name} is on"));
        }
        self.lock().store.update(|s| {
            s.profile.stopped.remove(name);
            // Documented: it is also watched.
            s.server.watch(name);
        })?;
        locked_forget(self, name);
        Ok(())
    }

    /// At the start of the broker. An update starts every service that it knows.
    pub fn settle_profile(&self) {
        let machine = self.machine();
        let _busy = locked(&self.server.busy);
        let state = self.lock().store.state.profile.clone();
        let settle = || -> io::Result<()> {
            for name in state.off.iter().flat_map(|r| services(*r)) {
                self.stop_service(&*machine, name)?;
            }
            for name in state.stopped.iter().filter(|n| !state.stops(n)) {
                self.start_service(&*machine, name)?;
            }
            if !state.on(Role::WebServer) {
                machine.switch_units(&[PLAIN.into()], true)?;
            }
            Ok(())
        };
        if let Err(e) = settle() {
            panelkeel_log::error!("the services do not fit the server's profile: {e}");
        }
    }
}

fn locked_forget<S>(panel: &Panel<S>, name: &str) {
    locked(&panel.server.seen).forget(name);
}

/// Without file storage nobody works on files here, also not over SSH.
fn set_shells<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    let users: Vec<(String, bool)> = p
        .store
        .state
        .accounts
        .iter()
        .filter(|(_, a)| a.suspension.is_none())
        .map(|(u, a)| (u.clone(), a.limits.shell))
        .collect();
    for (user, allowed) in users {
        let shell = security::jail::shell(p, &user, allowed);
        p.system.set_shell(&user, shell)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
