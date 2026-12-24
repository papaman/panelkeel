//! Moves accounts here from another server with this panel.
//!
//! This server signs in to the other one and reads: what there is, then one
//! archive for each account, which is restored by the same code as a backup.
//! The other server may be hostile, so nothing it sends is believed. Its login
//! is only in memory, and not for long.

mod account;
mod check;
pub(crate) mod remote;
mod source;
pub(super) use source::{Measured, hex};

use super::{reason, remote as places};
use crate::session::{How, gate};
use crate::{Caller, Inner, Panel, access, dns, internal, now, random_text, reject, system, validate};
use panelkeel_proto::transfer::*;
use panelkeel_proto::{Failure, Op as AnyOp, Reply as AnyReply};
use remote::Remote;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Accounts that come here at once, over all sessions.
const LANES: usize = 3;
/// Items of one session.
const MOST_ITEMS: usize = 5000;
/// How long the login of a session is kept without use.
const LOGIN_LIFETIME: Duration = Duration::from_secs(3600);
/// Documented: a session that waits this long has failed.
const IDLE: i64 = 2 * 3600;
/// Documented: ended sessions and their logs are kept for 30 days.
const KEPT: i64 = 30 * 86400;
const LONGEST_LOG: u64 = 4 << 20;
/// The event for hooks.
const SESSION: &str = "Transfers::Session";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct State {
    sessions: BTreeMap<String, Session>,
}

/// What only this process knows.
#[derive(Default)]
pub(super) struct Live {
    logins: BTreeMap<String, (Login, Instant)>,
    overviews: BTreeMap<String, Overview>,
    /// For each session that is not aborted, whether its work must end.
    stops: BTreeMap<String, Arc<AtomicBool>>,
    /// Bytes that came for each running item.
    bytes: BTreeMap<(String, usize), Arc<AtomicU64>>,
    source: source::Live,
    /// Sessions that ended, for the hooks, which cannot run while the state is locked.
    ended: Vec<String>,
}

impl<S: system::System> Inner<S> {
    fn moves(&self) -> &BTreeMap<String, Session> {
        &self.store.state.backup.moves.sessions
    }

    fn session_of(&self, id: &str) -> Result<&Session, Failure> {
        self.moves().get(id).ok_or_else(|| Failure::Rejected("There is no transfer session with this number.".into()))
    }

    fn change_session<T>(&mut self, id: &str, change: impl FnOnce(&mut Session) -> T) -> Result<T, Failure> {
        self.session_of(id)?;
        let changed = self.save_backup(|s| s.moves.sessions.get_mut(id).map(change))?;
        changed.ok_or_else(|| Failure::Rejected("There is no transfer session with this number.".into()))
    }

    fn change_item(&mut self, id: &str, n: usize, change: impl FnOnce(&mut Item)) -> Result<(), Failure> {
        self.change_session(id, |s| s.items.get_mut(n).map(change)).map(|_| ())
    }

    fn move_log(&self, id: &str, item: Option<usize>) -> PathBuf {
        let name = item.map_or("master.log".into(), |n| format!("item-{n}.log"));
        self.backup_folder().join("transfers").join(id).join(name)
    }

    /// The other server of a session, with the login if it is still known.
    fn remote_of(&mut self, id: &str) -> Result<Remote, Failure> {
        let s = self.session_of(id)?.clone();
        let Some((login, used)) = self.backup.moves.logins.get_mut(id) else {
            return reject("The login of the other server is not kept. Give it again.");
        };
        *used = Instant::now();
        Ok(Remote { host: s.host, port: s.port, user: s.user, kind: s.kind, login: login.clone(), key: s.fingerprint })
    }

    /// With what only memory has.
    fn shown_session(&self, s: &Session) -> Session {
        let live = &self.backup.moves;
        let mut s = Session { signed_in: live.logins.contains_key(&s.id), ..s.clone() };
        for (n, item) in s.items.iter_mut().enumerate() {
            if let Some(b) = live.bytes.get(&(s.id.clone(), n)) {
                item.bytes = b.load(Ordering::Relaxed);
            }
        }
        s
    }
}

/// One line at the end of a session's own log.
fn write_log<S: system::System>(p: &Inner<S>, id: &str, text: &str) {
    let path = p.move_log(id, None);
    let written = super::tools::make_folder(path.parent().unwrap_or(&path)).and_then(|()| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
        let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(2000).collect();
        std::io::Write::write_all(
            &mut f,
            format!("[{}] {text}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")).as_bytes(),
        )
    });
    written.unwrap_or_else(|e| panelkeel_log::warn!("transfer: a line of the log is lost: {e}"));
}

pub(crate) fn check_login(login: &Login) -> Result<(), Failure> {
    let (label, text) = match login {
        Login::Password(p) => ("password", &p.0),
        Login::Token(t) => ("API token", &t.0),
    };
    places::check_text(label, text, true)
}

pub(crate) fn check_target(host: &str, port: u16) -> Result<(), Failure> {
    places::check_host(host)?;
    if port == 0 { reject("The port must be from 1 to 65535.") } else { Ok(()) }
}

/// Accepts the usual ways to write it, and returns the one that is stored.
pub(crate) fn read_fingerprint(text: &str) -> Result<String, Failure> {
    let text = text.trim();
    let bare = text.strip_prefix("SHA256:").or_else(|| text.strip_prefix("sha256//")).unwrap_or(text);
    let bare = bare.trim_end_matches('=');
    let good = bare.len() == 43 && bare.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if good { Ok(format!("{bare}=")) } else { reject("The fingerprint is not valid. It begins with “SHA256:”.") }
}

pub(super) fn show_fingerprint(stored: &str) -> String {
    format!("SHA256:{}", stored.trim_end_matches('='))
}

/// In this order things are moved, because accounts need what is before them.
fn rank(what: &What) -> u8 {
    match what {
        What::FeatureList { .. } => 0,
        What::Package { .. } => 1,
        What::Account(a) if a.reseller => 2,
        What::Account(_) => 3,
    }
}

impl<S: system::System> Panel<S> {
    /// Most of these wait for another server, so they take the lock only for short steps.
    pub(crate) fn run_transfer(&self, caller: Caller, op: AnyOp) -> Result<(AnyReply, Option<File>), Failure> {
        gate(&caller, &op)?;
        access::check(&self.lock(), &caller, &op)?;
        let AnyOp::Transfer(op) = op else { return Err(Failure::AccessDenied) };
        let mut file = None;
        let reply = match op {
            Op::Send { account, id, skip } => {
                caller.may_use(&account)?;
                file = Some(self.send(&account, &id, skip)?);
                Reply::Sending
            }
            Op::Sent { account, id } => {
                caller.may_use(&account)?;
                Reply::Receipt(Box::new(self.lock().receipt(&account, &id)?))
            }
            other => {
                // Undocumented privilege: a transfer brings whole accounts with their passwords.
                caller.need("all")?;
                self.administer(other)?
            }
        };
        self.tell_ended_sessions();
        self.bell.notify_all();
        Ok((AnyReply::Transfer(reply), file))
    }

    fn administer(&self, op: Op) -> Result<Reply, Failure> {
        Ok(match op {
            Op::Identify { host, port } => {
                check_target(&host, port)?;
                let found = remote::identify(self, &host, port)?;
                Reply::Identity { trusted: found.is_none(), fingerprint: found.unwrap_or_default() }
            }
            Op::Create(new) => Reply::Id(self.create_session(*new, true)?),
            Op::Try(new) => {
                self.create_session(*new, false)?;
                Reply::Done
            }
            Op::Name { user } => {
                let p = self.lock();
                let account = p.store.state.accounts.contains_key(&user);
                let form = validate::username(&user).is_ok();
                let exists = form && p.system.user_exists(&user).map_err(internal("look up the user"))?;
                Reply::Name { exists: account || exists, reserved: exists && !account, valid: form }
            }
            Op::Analyze { id } => {
                self.analyze(&id)?;
                Reply::Done
            }
            Op::SignIn { id, login } => {
                check_login(&login)?;
                let mut remote = {
                    let p = self.lock();
                    let s = p.session_of(&id)?;
                    let (host, user, key) = (s.host.clone(), s.user.clone(), s.fingerprint.clone());
                    Remote { host, port: s.port, user, kind: s.kind, login: login.clone(), key }
                };
                let found = self.look(&mut remote)?;
                let mut p = self.lock();
                p.session_of(&id)?;
                p.backup.moves.overviews.extend(found.map(|o| (id.clone(), o)));
                p.backup.moves.logins.insert(id, (login, Instant::now()));
                Reply::Done
            }
            Op::Enqueue { id, item } => {
                self.lock().enqueue(&id, item)?;
                Reply::Done
            }
            Op::Start { id } => {
                let check = |p: &mut Inner<S>| {
                    p.remote_of(&id)?;
                    let s = p.session_of(&id)?;
                    if matches!(s.stage, Stage::Running | Stage::Aborted) {
                        return reject("The session runs already, or was aborted.");
                    }
                    if !s.items.iter().any(|i| i.step == Step::Pending) {
                        return reject("Nothing in the session waits to be moved.");
                    }
                    Ok(s.stage == Stage::Pending)
                };
                let begins = check(&mut self.lock())?;
                if begins {
                    let hooked = self.event("Whostmgr", SESSION, None, |p| described(p, &id, 0));
                    self.begin_stage(&hooked, "pre")?;
                }
                // Again, because hooks take their time.
                let mut p = self.lock();
                check(&mut p)?;
                p.change_session(&id, |s| {
                    (s.stage, s.finished) = (Stage::Running, 0);
                    s.started = if s.started == 0 { now() } else { s.started };
                })?;
                p.backup.moves.stops.entry(id.clone()).or_default();
                write_log(&p, &id, "Started.");
                Reply::Done
            }
            Op::Pause { id } => {
                let mut p = self.lock();
                if p.session_of(&id)?.stage != Stage::Running {
                    return reject("The session does not run.");
                }
                p.change_session(&id, |s| s.stage = Stage::Paused)?;
                write_log(&p, &id, "Paused. What is being moved is finished first.");
                Reply::Done
            }
            Op::Abort { id } => {
                let mut p = self.lock();
                if !matches!(p.session_of(&id)?.stage, Stage::Pending | Stage::Running | Stage::Paused) {
                    return reject("The session has ended already.");
                }
                p.change_session(&id, |s| {
                    (s.stage, s.finished) = (Stage::Aborted, now());
                    s.items.iter_mut().filter(|i| i.step == Step::Pending).for_each(|i| i.step = Step::Aborted);
                })?;
                if let Some(stop) = p.backup.moves.stops.remove(&id) {
                    stop.store(true, Ordering::Relaxed);
                }
                p.session_ended(&id);
                write_log(&p, &id, "Aborted. Accounts that were not complete are removed here.");
                Reply::Done
            }
            Op::Sessions { id } => {
                let p = self.lock();
                Reply::Sessions(match id {
                    Some(id) => vec![p.shown_session(p.session_of(&id)?)],
                    None => p.moves().values().map(|s| p.shown_session(s)).collect(),
                })
            }
            Op::Remote { id } => {
                let p = self.lock();
                p.session_of(&id)?;
                match p.backup.moves.overviews.get(&id) {
                    Some(o) => Reply::Overview(Box::new(o.clone())),
                    None => return reject("The other server has not been read yet. Sign in and read it again."),
                }
            }
            Op::Log { id, item } => Reply::Log(self.lock().read_move_log(&id, item)?),
            Op::Switch { id, user, back } => {
                self.switch(&id, &user, back)?;
                Reply::Done
            }
            Op::Undo { id, user } => {
                self.lock().undo_move(&id, &user)?;
                Reply::Done
            }
            Op::Fingerprint => {
                let text = self.lock().system.panel_certificate().map_err(internal("read the panel's certificate"))?;
                Reply::Fingerprint(show_fingerprint(
                    &crate::certificates::fingerprint(&text).map_err(Failure::Rejected)?,
                ))
            }
            Op::Overview => Reply::Overview(Box::new(self.lock().offer()?)),
            Op::Readdress { account, from, to } => {
                Reply::Readdressed(dns::copy::readdress(&mut self.lock(), &account, from, to)?)
            }
            Op::Send { .. } | Op::Sent { .. } => return Err(Failure::AccessDenied),
        })
    }

    /// What the other server has. Accounts that sign in themselves cannot say.
    fn look(&self, remote: &mut Remote) -> Result<Option<Overview>, Failure> {
        match remote.kind {
            Kind::Server => remote.overview(self).map(Some),
            Kind::Accounts => Ok(None),
        }
    }

    fn create_session(&self, new: New, keep: bool) -> Result<String, Failure> {
        check_target(&new.host, new.port)?;
        check_login(&new.login)?;
        if new.kind == Kind::Server {
            places::check_text("user name", &new.user, true)?;
            if !new.user.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
                return reject("The user name is not valid.");
            }
        }
        if !(1..=100).contains(&new.threads) {
            return reject("The number of accounts at once must be from 1 to 100.");
        }
        if new.resellers && !new.trusted {
            return reject("Reseller privileges are only copied from a server that is trusted.");
        }
        let key = match new.fingerprint.as_deref().filter(|f| !f.trim().is_empty()) {
            Some(f) => read_fingerprint(f)?,
            None => match remote::identify(self, &new.host, new.port)? {
                None => String::new(),
                Some(found) => {
                    return reject(format!(
                        "No known authority vouches for the other server, so the login was not sent. The fingerprint \
                         of its key is {found}. Compare it with the one that the other server shows, and give it if \
                         they are the same."
                    ));
                }
            },
        };
        let mut remote = Remote {
            host: new.host.clone(),
            port: new.port,
            user: new.user.clone(),
            kind: new.kind,
            login: new.login.clone(),
            key: key.clone(),
        };
        let found = self.look(&mut remote)?;
        if !keep {
            return Ok(String::new());
        }
        let digits = random_text(8, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("name the session"))?;
        // A letter first: the numbers of restores begin with a digit, and two functions answer for both.
        let id = format!("t{}{digits}", chrono::Utc::now().format("%Y%m%d%H%M%S"));
        let session = Session {
            id: id.clone(),
            kind: new.kind,
            host: new.host,
            port: new.port,
            user: new.user,
            fingerprint: key,
            stage: Stage::Pending,
            created: now(),
            started: 0,
            finished: 0,
            threads: new.threads,
            trusted: new.trusted,
            resellers: new.resellers,
            keep_incomplete: new.keep_incomplete,
            signed_in: true,
            items: vec![],
        };
        let mut p = self.lock();
        let text = format!("Signed in to {} on port {}.", session.host, session.port);
        p.save_backup(|s| s.moves.sessions.insert(id.clone(), session))?;
        let live = &mut p.backup.moves;
        live.overviews.extend(found.map(|o| (id.clone(), o)));
        live.logins.insert(id.clone(), (new.login, Instant::now()));
        if new.kind == Kind::Server {
            write_log(&p, &id, &text);
        }
        Ok(id)
    }

    fn analyze(&self, id: &str) -> Result<(), Failure> {
        let mut remote = self.lock().remote_of(id)?;
        let found = self.look(&mut remote)?;
        self.lock().backup.moves.overviews.extend(found.map(|o| (id.to_owned(), o)));
        Ok(())
    }

    /// Changes the addresses in the zones at the other server, so that visitors come here, or go back.
    fn switch(&self, id: &str, user: &str, back: bool) -> Result<(), Failure> {
        let (mut remote, n, from, to) = {
            let mut p = self.lock();
            let (n, item, a) = p.moved(id, user)?;
            if item.step != Step::Done {
                return reject("The account has not been moved completely.");
            }
            let (from, to) = match (back, item.switched) {
                (true, Some((old, new))) => (new, old),
                (true, None) => return reject("The addresses at the other server were not changed."),
                (false, Some(_)) => return reject("The addresses at the other server are changed already."),
                (false, None) => (p.old_address(id, user)?, p.address_here(&a.local)?),
            };
            (p.remote_of(id)?, n, from, to)
        };
        if from == to {
            return reject("Both servers have the same address for the account.");
        }
        let zones = remote.readdress(self, user, from, to)?;
        let mut p = self.lock();
        p.change_item(id, n, |i| i.switched = (!back).then_some((from, to)))?;
        let count: u64 = zones.values().sum();
        let names: Vec<&str> = zones.keys().map(String::as_str).take(20).collect();
        write_log(&p, id, &format!("{user}: {count} records changed from {from} to {to} in {}.", names.join(", ")));
        if count == 0 {
            p.change_item(id, n, |i| i.switched = None)?;
            return reject(
                "The other server has no records with the account's old address. Change them where they are.",
            );
        }
        Ok(())
    }

    // ---- working ----

    /// At the start of the service. The logins are gone, so nothing goes on by itself.
    pub(super) fn recover_transfers(&self) {
        let mut p = self.lock();
        let ids: Vec<String> = p.moves().keys().cloned().collect();
        for id in ids {
            let half: Vec<usize> = match p.moves().get(&id) {
                Some(s) => s.items.iter().enumerate().filter(|(_, i)| i.step.is_running()).map(|(n, _)| n).collect(),
                None => continue,
            };
            for n in half {
                // An account whose creation was cut off is gone already, see `finish_creation`.
                let mut text = "The panel was stopped in the middle.".to_owned();
                if let Err(e) = p.give_up(&id, n, false) {
                    text += &format!(" {}", reason(&e));
                }
                let _ = p.change_item(&id, n, |i| (i.step, i.finished, i.problem) = (Step::Failed, now(), text));
            }
            if p.moves().get(&id).is_some_and(|s| s.stage == Stage::Running) {
                let _ = p.change_session(&id, |s| s.stage = Stage::Paused);
                write_log(&p, &id, "The panel was stopped, so the session waits. Sign in again to go on.");
                p.settle(&id);
            }
        }
    }

    pub(super) fn start_transfers(self: &Arc<Self>)
    where
        S: 'static,
    {
        for _ in 0..LANES {
            let panel = self.clone();
            std::thread::spawn(move || {
                loop {
                    while panel.move_next() {}
                    let guard = panel.lock();
                    let _ = panel.bell.wait_timeout(guard, Duration::from_secs(60));
                }
            });
            let panel = self.clone();
            std::thread::spawn(move || {
                loop {
                    while panel.send_next() {}
                    let guard = panel.lock();
                    let _ = panel.bell.wait_timeout(guard, Duration::from_secs(60));
                }
            });
        }
    }

    /// Moves the next item that may begin. False if there is none.
    pub fn move_next(&self) -> bool {
        let (id, n) = {
            let mut p = self.lock();
            let Some((id, n)) = p.next_item() else { return false };
            let first = |i: &mut Item| (i.step, i.started, i.finished) = (Step::Fetching, now(), 0);
            if p.change_item(&id, n, first).is_err() {
                return false;
            }
            (id, n)
        };
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("transfer"));
        panelkeel_log::info!("item {n} of session {id} begins");
        let work = || self.move_item(&id, n);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let result = result.unwrap_or_else(|_| {
            let _ = self.lock().give_up(&id, n, false);
            reject("The server made a mistake. The panel's log has the details.")
        });
        let mut p = self.lock();
        let bytes = p.backup.moves.bytes.remove(&(id.clone(), n)).map(|b| b.load(Ordering::Relaxed));
        let aborted = p.moves().get(&id).is_some_and(|s| s.stage == Stage::Aborted);
        let problem = result.as_ref().err().map(reason).unwrap_or_default();
        let saved = p.change_item(&id, n, |i| {
            i.finished = now();
            i.bytes = bytes.unwrap_or(i.bytes);
            i.step = match &result {
                Ok(()) => Step::Done,
                Err(_) if aborted => Step::Aborted,
                Err(_) => Step::Failed,
            };
            if result.is_err() {
                i.problem = problem.clone();
            }
        });
        if saved.is_err() {
            panelkeel_log::error!("transfer: the end of item {n} of session {id} could not be saved");
        }
        let name = p.moves().get(&id).and_then(|s| s.items.get(n)).map(|i| title(&i.what)).unwrap_or_default();
        let text = if result.is_ok() { format!("{name}: done.") } else { format!("{name}: failed. {problem}") };
        write_log(&p, &id, &text);
        p.settle(&id);
        drop(p);
        self.tell_ended_sessions();
        self.bell.notify_all();
        true
    }

    /// Every minute: forgets logins and old sessions.
    pub fn forget_transfers(&self) {
        let mut p = self.lock();
        p.backup.moves.source.forget();
        let open = |s: &Session| matches!(s.stage, Stage::Pending | Stage::Paused);
        let running: Vec<String> =
            p.moves().values().filter(|s| s.stage == Stage::Running).map(|s| s.id.clone()).collect();
        p.backup.moves.logins.retain(|id, (_, used)| running.contains(id) || used.elapsed() < LOGIN_LIFETIME);
        let known: Vec<String> = p.backup.moves.logins.keys().cloned().collect();
        p.backup.moves.overviews.retain(|id, _| known.contains(id));
        let idle = |s: &Session| {
            let last = s.items.iter().map(|i| i.finished).max().unwrap_or(0).max(s.created).max(s.started);
            open(s) && !s.items.iter().any(|i| i.step.is_running()) && now() - last > IDLE && !known.contains(&s.id)
        };
        let idle: Vec<String> = p.moves().values().filter(|s| idle(s)).map(|s| s.id.clone()).collect();
        for id in idle {
            let _ = p.change_session(&id, |s| (s.stage, s.finished) = (Stage::Failed, now()));
            p.session_ended(&id);
            write_log(&p, &id, "Nothing happened for two hours, so the session has ended.");
        }
        let old = |s: &Session| s.finished > 0 && !open(s) && s.stage != Stage::Running && now() - s.finished > KEPT;
        let old: Vec<String> = p.moves().values().filter(|s| old(s)).map(|s| s.id.clone()).collect();
        for id in old {
            if p.save_backup(|s| s.moves.sessions.remove(&id)).is_ok() {
                let _ = fs::remove_dir_all(p.move_log(&id, None).with_file_name(""));
            }
        }
        drop(p);
        self.tell_ended_sessions();
    }

    fn tell_ended_sessions(&self) {
        let ended = std::mem::take(&mut self.lock().backup.moves.ended);
        for id in ended {
            // Documented: 100 is the state at the end.
            let hooked = self.event("Whostmgr", SESSION, None, |p| described(p, &id, 100));
            self.end_stage(hooked, "post", None);
        }
    }
}

/// What is documented for the hooks of a session. No process belongs to a session, so there is no `pid`.
fn described<S: system::System>(p: &Inner<S>, id: &str, state: u8) -> Value {
    let Some(s) = p.moves().get(id) else { return json!({ "sessionid": id, "state": state }) };
    let text = |t: i64| chrono::DateTime::from_timestamp(t, 0).map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
    let started = if s.started == 0 { now() } else { s.started };
    let finished = (state > 0).then_some(s.finished);
    json!({
        // Only an administrator starts one. Undocumented what the initiator is.
        "sessionid": id, "creator": "root", "initiator": "transfer", "pid": null, "version": env!("CARGO_PKG_VERSION"),
        "state": state, "source_host": s.host, "targethost": p.system.hostname(),
        "starttime": text(started), "starttime_unix": started, "endtime": finished.and_then(text), "endtime_unix": finished,
    })
}

/// For logs.
fn title(what: &What) -> String {
    match what {
        What::FeatureList { name } => format!("Feature list {}", name.escape_debug()),
        What::Package { name } => format!("Package {}", name.escape_debug()),
        What::Account(a) if a.user == a.local => format!("Account {}", a.user),
        What::Account(a) => format!("Account {} as {}", a.user, a.local),
    }
}

impl<S: system::System> Inner<S> {
    fn next_item(&self) -> Option<(String, usize)> {
        let ready = |s: &Session| {
            let running = s.items.iter().filter(|i| i.step.is_running());
            if running.clone().count() >= s.threads as usize {
                return None;
            }
            let waiting = s.items.iter().enumerate().filter(|(_, i)| i.step == Step::Pending);
            let (n, next) = waiting.min_by_key(|(_, i)| rank(&i.what))?;
            // Later kinds need what the earlier ones make.
            running.map(|i| rank(&i.what)).all(|r| r >= rank(&next.what)).then_some(n)
        };
        let going = self.moves().values().filter(|s| s.stage == Stage::Running);
        going.filter_map(|s| ready(s).map(|n| (s.id.clone(), n))).next()
    }

    /// Ends a session that has nothing left to do.
    fn settle(&mut self, id: &str) {
        let Some(s) = self.moves().get(id) else { return };
        let busy = s.items.iter().any(|i| i.step == Step::Pending || i.step.is_running());
        if busy || !matches!(s.stage, Stage::Running | Stage::Paused) {
            return;
        }
        let failed = s.items.iter().filter(|i| i.step == Step::Failed).count();
        let text =
            format!("Ended. {} moved, {failed} failed.", s.items.iter().filter(|i| i.step == Step::Done).count());
        // Undocumented: how a session ends if only a part failed. “Completed” would hide it.
        let stage = if failed == 0 { Stage::Completed } else { Stage::Failed };
        let _ = self.change_session(id, |s| (s.stage, s.finished) = (stage, now()));
        self.session_ended(id);
        write_log(self, id, &text);
    }

    fn session_ended(&mut self, id: &str) {
        // One that never began has no event for its beginning either.
        if self.moves().get(id).is_some_and(|s| s.started > 0) {
            self.backup.moves.ended.push(id.into());
        }
    }

    fn enqueue(&mut self, id: &str, what: What) -> Result<(), Failure> {
        let s = self.session_of(id)?;
        if s.stage == Stage::Aborted {
            return reject("The session was aborted.");
        }
        if s.items.len() >= MOST_ITEMS {
            return reject("The session has too many items. Start another one.");
        }
        let there = self.backup.moves.overviews.get(id);
        if s.kind == Kind::Server && there.is_none() {
            return reject("The other server has not been read yet. Sign in and read it again.");
        }
        let missing = |what: &str| reject(format!("The other server has no such {what}."));
        let live = |i: &&Item| i.step == Step::Pending || i.step == Step::Done || i.step.is_running();
        let mut expected = 0;
        match &what {
            What::FeatureList { .. } | What::Package { .. } if s.kind == Kind::Accounts => {
                return reject("An account cannot hand over packages and feature lists.");
            }
            What::FeatureList { name } if !there.is_some_and(|o| o.feature_lists.contains_key(name)) => {
                return missing("feature list");
            }
            What::Package { name } if !there.is_some_and(|o| o.packages.contains_key(name)) => {
                return missing("package");
            }
            What::Account(a) => {
                validate::username(&a.user).map_err(Failure::Rejected)?;
                self.check_username(&a.local)?;
                let accounts = s.items.iter().filter(live).filter_map(|i| match &i.what {
                    What::Account(a) => Some(a),
                    _ => None,
                });
                if accounts.into_iter().any(|b| b.user == a.user || b.local == a.local) {
                    return reject("This account is in the session already.");
                }
                if s.kind == Kind::Server {
                    let Some(found) = there.and_then(|o| o.accounts.iter().find(|x| x.user == a.user)) else {
                        return missing("account");
                    };
                    expected = found.disk_used_mb.saturating_mul(1 << 20);
                } else if a.switch || a.reseller {
                    return reject("Only an administrator of the other server can do this.");
                }
                if a.reseller && !s.resellers {
                    return reject("The session does not copy reseller privileges.");
                }
                if a.reseller && !there.is_some_and(|o| o.resellers.iter().any(|r| r.user == a.user)) {
                    return reject("This account is not a reseller.");
                }
            }
            _ => {}
        }
        if s.items.iter().filter(live).any(|i| i.what == what) {
            return reject("This is in the session already.");
        }
        let item = Item {
            what,
            step: Step::Pending,
            started: 0,
            finished: 0,
            bytes: 0,
            expected,
            findings: vec![],
            checked: vec![],
            problem: String::new(),
            uid: None,
            switched: None,
        };
        self.change_session(id, |s| {
            s.items.push(item);
            // A session that ended goes on with what is new, once it is started again.
            if matches!(s.stage, Stage::Completed | Stage::Failed) {
                s.stage = Stage::Pending;
            }
        })
    }

    fn read_move_log(&self, id: &str, item: Option<usize>) -> Result<String, Failure> {
        let s = self.session_of(id)?;
        if item.is_some_and(|n| n >= s.items.len()) {
            return reject("The session has no such item.");
        }
        let mut text = Vec::new();
        match File::open(self.move_log(id, item)) {
            // It has not begun.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(internal("read the log")(e)),
            Ok(f) => f.take(LONGEST_LOG).read_to_end(&mut text).map_err(internal("read the log"))?,
        };
        Ok(String::from_utf8_lossy(&text).into_owned())
    }

    /// The last item of this account in a session, by its name at the other server.
    fn moved(&self, id: &str, user: &str) -> Result<(usize, Item, Account), Failure> {
        let items = self.session_of(id)?.items.iter().enumerate().rev();
        let mut mine = items.filter_map(|(n, i)| match &i.what {
            What::Account(a) if a.user == user => Some((n, i.clone(), a.clone())),
            _ => None,
        });
        mine.next().ok_or_else(|| Failure::Rejected("The session has no such account.".into()))
    }

    fn old_address(&self, id: &str, user: &str) -> Result<Ipv4Addr, Failure> {
        let there = self.backup.moves.overviews.get(id);
        let found = there.and_then(|o| o.accounts.iter().find(|a| a.user == user));
        let ip = found.and_then(|a| a.ip.parse().ok());
        ip.ok_or_else(|| Failure::Rejected("The account's address at the other server is not known.".into()))
    }

    fn address_here(&self, local: &str) -> Result<Ipv4Addr, Failure> {
        self.account(local)?.ip.parse().map_err(|_| Failure::Rejected("The account has no IPv4 address here.".into()))
    }

    /// Removes what an item made here. Only the very account that it made: a user number never comes back.
    fn give_up(&mut self, id: &str, n: usize, keep: bool) -> Result<(), Failure> {
        let Some(Item { uid: Some(uid), what: What::Account(a), .. }) = self.session_of(id)?.items.get(n).cloned()
        else {
            return Ok(());
        };
        if self.account(&a.local).is_ok_and(|x| x.uid == uid) {
            if keep {
                return Ok(());
            }
            let op = AnyOp::RemoveAccount { user: a.local.clone(), keep_dns: false };
            self.run(Caller::root(How::Local), op).map_err(|e| {
                Failure::Rejected(format!("The incomplete account {} could not be removed: {}", a.local, reason(&e)))
            })?;
        }
        self.change_item(id, n, |i| i.uid = None)
    }

    fn undo_move(&mut self, id: &str, user: &str) -> Result<(), Failure> {
        let (n, item, a) = self.moved(id, user)?;
        if item.step.is_running() || item.uid.is_none() {
            return reject("This session has made no such account here.");
        }
        if item.switched.is_some() {
            return reject("The DNS zones at the other server name this server. Change them back first.");
        }
        self.give_up(id, n, false)?;
        self.change_item(id, n, |i| i.step = Step::Undone)?;
        write_log(self, id, &format!("The account {} was removed here again, as asked.", a.local));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
