//! Places that backups are sent to. The broker has no way to the network, so a
//! program with a user of its own carries them. It gets open files and never a
//! path on this server, so it can read nothing but what it carries.

use super::jobs::Work as Job;
use super::{plan, problem, reason, tools};
use crate::{Inner, Panel, internal, now, random_text, reject, system, validate};
use panelkeel_proto::backup::*;
use panelkeel_proto::{Failure, Outcome as Answer, Secret};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Transfers that are remembered.
const REMEMBERED: usize = 1000;
const TRIES: u32 = 3;
/// How long the program that carries backups may be silent.
const SILENCE: Duration = Duration::from_secs(90);
/// How long it waits for work with one question. Shorter than the socket's patience.
const QUESTION: Duration = Duration::from_secs(20);

#[derive(Default)]
pub(super) struct Live {
    /// When the program asked for work the last time.
    seen: Option<Instant>,
    last: u64,
    waiting: VecDeque<(Work, Option<File>)>,
    /// Given to the program, and the place that it belongs to.
    given: HashMap<u64, String>,
    /// Counts the starts of the program. A question of an earlier one must get no work.
    starts: u64,
    finished: HashMap<u64, Result<Option<String>, String>>,
}

// ---- the record of destinations ----

pub(super) fn without_secrets(d: &Destination) -> Destination {
    let mut d = d.clone();
    secrets(&mut d.place).into_iter().for_each(|s| s.0.clear());
    if let Place::Sftp { login: Login::Key { key, .. }, .. } = &mut d.place {
        *key = None;
    }
    d
}

fn secrets(p: &mut Place) -> Vec<&mut Secret> {
    match p {
        // Never kept.
        Place::Local { .. } | Place::Panel { .. } => vec![],
        Place::Ftp { password, .. } | Place::WebDav { password, .. } | Place::Program { password, .. } => {
            vec![password]
        }
        Place::Sftp { login: Login::Password(p), .. } => vec![p],
        Place::Sftp { login: Login::Key { passphrase, .. }, .. } => vec![passphrase],
        Place::S3 { secret, .. } => vec![secret],
    }
}

/// Where a connection goes: the kind, the host and the port.
fn target(p: &Place) -> (&'static str, String, u16) {
    match p {
        Place::Local { .. } => ("local", String::new(), 0),
        Place::Ftp { host, port, .. } => ("ftp", host.clone(), *port),
        Place::Sftp { host, port, .. } => ("sftp", host.clone(), *port),
        Place::WebDav { host, port, .. } => ("webdav", host.clone(), *port),
        Place::S3 { host, .. } => ("s3", host.clone().unwrap_or_default(), 443),
        Place::Program { host, .. } => ("program", host.clone(), 0),
        Place::Panel { host, port, .. } => ("panel", host.clone(), *port),
    }
}

/// A name or an address, and nothing that could be read as an option or a second part of an address.
pub(super) fn check_host(host: &str) -> Result<(), Failure> {
    let good = (1..=253).contains(&host.len())
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        && !host.starts_with(['-', '.']);
    if good || host.parse::<std::net::Ipv6Addr>().is_ok() { Ok(()) } else { reject("The host is not valid.") }
}

fn check_path(path: &str) -> Result<(), Failure> {
    let odd = path.split('/').any(|p| p == "..") || path.chars().any(|c| c.is_control() || c == '\\');
    if odd || path.len() > 500 { reject("The folder is not valid.") } else { Ok(()) }
}

pub(super) fn check_text(label: &str, text: &str, needed: bool) -> Result<(), Failure> {
    if needed && text.is_empty() {
        return reject(format!("The {label} is missing."));
    }
    if text.len() > 1000 || text.chars().any(char::is_control) {
        return reject(format!("The {label} is not valid."));
    }
    Ok(())
}

fn check_place(p: &Place) -> Result<(), Failure> {
    let port = |n: u16| if n == 0 { reject("The port must be from 1 to 65535.") } else { Ok(()) };
    match p {
        Place::Local { path } => plan::check_folder(path),
        Place::Panel { .. } => reject("Another panel is no place for backups."),
        Place::Ftp { host, port: n, user, password, path, .. }
        | Place::WebDav { host, port: n, user, password, path, .. } => {
            check_host(host)?;
            port(*n)?;
            check_text("user name", user, true)?;
            // It ends the user name where both are sent together.
            if user.contains(':') {
                return reject("The user name is not valid.");
            }
            check_text("password", &password.0, true)?;
            check_path(path)
        }
        Place::Sftp { host, port: n, user, path, login } => {
            check_host(host)?;
            port(*n)?;
            check_text("user name", user, true)?;
            match login {
                Login::Password(password) => check_text("password", &password.0, true)?,
                Login::Key { passphrase, .. } => check_text("passphrase", &passphrase.0, false)?,
            }
            check_path(path)
        }
        Place::S3 { host, bucket, key_id, secret, path } => {
            if let Some(host) = host {
                // Such a store has no field for its port, so it may follow the name. Undocumented.
                let port = |n: &str| n.parse::<u16>().is_ok_and(|n| n != 0);
                check_host(host.split_once(':').filter(|(_, n)| port(n)).map_or(host, |(name, _)| name))?;
            }
            let good =
                |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b) || b.is_ascii_uppercase();
            if !(3..=63).contains(&bucket.len())
                || !bucket.bytes().all(good)
                || !bucket.as_bytes()[0].is_ascii_alphanumeric()
            {
                return reject("The name of the bucket is not valid.");
            }
            check_text("access key", key_id, true)?;
            if key_id.contains(':') {
                return reject("The access key is not valid.");
            }
            check_text("secret key", &secret.0, true)?;
            check_path(path)
        }
        Place::Program { script, host, user, password, path } => {
            check_text("host", host, false)?;
            check_text("user name", user, false)?;
            check_text("password", &password.0, false)?;
            check_path(path)?;
            tools::open_safely(Path::new(script)).map(drop).map_err(Failure::Rejected)
        }
    }
}

/// A private key is taken over once, from a file that only root can change.
fn read_key(place: &mut Place) -> Result<(), Failure> {
    let Place::Sftp { login: Login::Key { file, key, .. }, .. } = place else { return Ok(()) };
    *key = Some(private_key(file)?);
    Ok(())
}

/// A private key from a file that only root can change.
pub(crate) fn private_key(file: &str) -> Result<Secret, Failure> {
    let from = tools::open_safely(Path::new(file)).map_err(Failure::Rejected)?;
    let mut text = String::new();
    io::Read::read_to_string(&mut io::Read::take(from, 1 << 16), &mut text).map_err(problem("read the private key"))?;
    check_key(&text)?;
    Ok(Secret(text))
}

fn check_key(text: &str) -> Result<(), Failure> {
    if text.trim_start().starts_with("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Ok(());
    }
    reject("The file does not hold a private key.")
}

fn check(d: &Destination) -> Result<(), Failure> {
    validate::line("name", &d.name, 255).map_err(Failure::Rejected)?;
    if d.name.trim().is_empty() {
        return reject("The destination needs a name.");
    }
    if !(30..=300).contains(&d.timeout) {
        return reject("The timeout must be from 30 to 300 seconds.");
    }
    check_place(&d.place)
}

pub(super) fn add<S: system::System>(p: &mut Inner<S>, mut d: Destination) -> Result<Reply, Failure> {
    check(&d)?;
    read_key(&mut d.place)?;
    let id = random_text(24, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    d.id = id.map_err(internal("name the destination"))?;
    (d.reason, d.host_key) = Default::default();
    let id = d.id.clone();
    p.save_backup(|s| s.destinations.insert(id.clone(), d))?;
    Ok(Reply::Id(id))
}

fn find<S>(p: &Inner<S>, id: &str) -> Result<Destination, Failure> {
    let found = p.store.state.backup.destinations.get(id).cloned();
    found.ok_or_else(|| Failure::Rejected("There is no destination with this number.".into()))
}

pub(super) fn change<S: system::System>(p: &mut Inner<S>, mut d: Destination) -> Result<Reply, Failure> {
    let mut old = find(p, &d.id)?;
    if std::mem::discriminant(&old.place) != std::mem::discriminant(&d.place) {
        return reject("The type of a destination cannot change. Add a new one.");
    }
    let same_target = target(&old.place) == target(&d.place);
    let same_login = match (&old.place, &d.place) {
        (Place::Sftp { login: a, .. }, Place::Sftp { login: b, .. }) => {
            std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        _ => true,
    };
    if same_login {
        for (new, old) in secrets(&mut d.place).into_iter().zip(secrets(&mut old.place)) {
            if new.0.is_empty() {
                *new = old.clone();
            }
        }
    }
    check(&d)?;
    match (&mut d.place, &old.place) {
        // The file may be gone by now.
        (
            Place::Sftp { login: Login::Key { file, key, .. }, .. },
            Place::Sftp { login: Login::Key { file: before, key: kept, .. }, .. },
        ) if file == before => *key = kept.clone(),
        (place, _) => read_key(place)?,
    }
    d.host_key = if same_target { old.host_key } else { String::new() };
    d.reason = if d.disabled { old.reason } else { String::new() };
    p.save_backup(|s| s.destinations.insert(d.id.clone(), d))?;
    Ok(Reply::Done)
}

pub(super) fn remove<S: system::System>(p: &mut Inner<S>, id: &str) -> Result<Reply, Failure> {
    find(p, id)?;
    if !p.settings().keep_local
        && p.store.state.backup.destinations.values().filter(|d| !d.disabled && d.id != id).count() == 0
    {
        return reject("This is the only place where backups are kept.");
    }
    // What was sent there stays there.
    p.save_backup(|s| {
        s.destinations.remove(id);
        s.sent.remove(id);
        s.good.remove(id);
    })?;
    Ok(Reply::Done)
}

/// Customers may use servers elsewhere, with a login of their own.
pub(super) fn check_customer_place<S: system::System>(p: &Inner<S>, place: &Place) -> Result<(), Failure> {
    if !matches!(place, Place::Ftp { .. } | Place::Sftp { .. }) {
        return reject("A backup can go to an FTP or SFTP server.");
    }
    check_place(place)?;
    p.carrier()
}

// ---- carrying ----

impl<S: system::System> Inner<S> {
    /// Whether the program that carries backups runs.
    pub(super) fn carrier(&self) -> Result<(), Failure> {
        match self.backup.remote.seen {
            Some(t) if t.elapsed() < SILENCE => Ok(()),
            _ => reject("The program that carries backups to other servers does not run."),
        }
    }
}

/// Does something at a destination, and waits for it. Never call it with the broker's lock.
/// Returns the key that an SFTP server showed.
pub(super) fn carry<S: system::System>(
    panel: &Panel<S>,
    destination: &Destination,
    action: Action,
    file: Option<File>,
    seconds: u64,
    untrusted: bool,
) -> Result<Option<String>, Failure> {
    if let Place::Local { path } = &destination.place {
        return local(Path::new(path), &action, file).map(|()| None).map_err(problem("use the other folder"));
    }
    let until = Instant::now() + Duration::from_secs(seconds + 60);
    let id = {
        let mut p = panel.lock();
        p.carrier()?;
        let live = &mut p.backup.remote;
        live.last = (live.last + 1).max(now() as u64 * 1000);
        let id = live.last;
        let work = Work { id, destination: destination.clone(), action, untrusted, limit: seconds };
        live.waiting.push_back((work, file));
        id
    };
    panel.bell.notify_all();
    let mut p = panel.lock();
    let result = loop {
        if let Some(r) = p.backup.remote.finished.remove(&id) {
            break r;
        }
        let taken = p.backup.remote.given.contains_key(&id);
        if Instant::now() > until || !taken && p.carrier().is_err() {
            break Err("The program that carries backups gave no answer.".into());
        }
        p = panel.bell.wait_timeout(p, Duration::from_secs(5)).unwrap_or_else(|e| e.into_inner()).0;
    };
    let live = &mut p.backup.remote;
    live.waiting.retain(|(w, _)| w.id != id);
    live.given.remove(&id);
    let key = result.map_err(Failure::Rejected)?;
    if let Some(k) = key.as_ref().filter(|_| destination.host_key.is_empty() && !destination.id.is_empty()) {
        p.save_backup(|s| {
            if let Some(d) = s.destinations.get_mut(&destination.id).filter(|d| d.host_key.is_empty()) {
                d.host_key = k.clone();
            }
        })?;
    }
    Ok(key)
}

impl<S: system::System> Panel<S> {
    /// Handles a request from the program that carries backups. The caller must have checked
    /// with the kernel that the peer runs as that program's user. Nothing else is accepted from it.
    pub fn handle_transport(&self, request: panelkeel_proto::Request) -> (Answer, Option<File>) {
        let panelkeel_proto::Request {
            auth: panelkeel_proto::Auth::Transport,
            op: panelkeel_proto::Op::Backup(Op::Agent(op)),
        } = request
        else {
            return (Err(Failure::AccessDenied), None);
        };
        let answer = |r| Ok(panelkeel_proto::Reply::Backup(r));
        let mut p = self.lock();
        p.backup.remote.seen = Some(Instant::now());
        match op {
            AgentOp::Hello => {
                let live = &mut p.backup.remote;
                live.starts += 1;
                let lost: Vec<u64> = live.given.drain().map(|(id, _)| id).collect();
                let why = "The program that carries backups was stopped in the middle.";
                live.finished.extend(lost.into_iter().map(|id| (id, Err(why.into()))));
                drop(p);
                self.bell.notify_all();
                (answer(Reply::Done), None)
            }
            AgentOp::Next => {
                let until = Instant::now() + QUESTION;
                let start = p.backup.remote.starts;
                loop {
                    if p.backup.remote.starts != start {
                        return (answer(Reply::Work(None)), None);
                    }
                    if let Some((work, file)) = p.backup.remote.waiting.pop_front() {
                        p.backup.remote.given.insert(work.id, work.destination.id.clone());
                        return (answer(Reply::Work(Some(Box::new(work)))), file);
                    }
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        p.backup.remote.seen = Some(Instant::now());
                        return (answer(Reply::Work(None)), None);
                    }
                    p = self.bell.wait_timeout(p, left).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
            AgentOp::Finished { id, problem, host_key } => {
                // Late, or made up.
                if p.backup.remote.given.remove(&id).is_none() {
                    return (reject("Nobody waits for this any more."), None);
                }
                let line = |t: String, most| t.chars().filter(|c| !c.is_control() || *c == '\n').take(most).collect();
                let result = match problem {
                    Some(text) => Err(line(text.replace('\n', " "), 500)),
                    None => Ok(host_key.map(|k| line(k, 20_000))),
                };
                p.backup.remote.finished.insert(id, result);
                drop(p);
                self.bell.notify_all();
                (answer(Reply::Done), None)
            }
        }
    }
}

/// Another folder on this server, such as a second disk.
fn local(base: &Path, action: &Action, file: Option<File>) -> io::Result<()> {
    let at = |path: &str| base.join(path);
    let need = || io::Error::other("there is no file");
    match action {
        Action::Put { path, .. } => {
            let to = at(path);
            tools::make_folder(to.parent().unwrap_or(base))?;
            let partial = to.with_extension("partial");
            let _ = fs::remove_file(&partial);
            let done = (|| {
                let mut out = tools::Guarded::new(super::new_file(&partial)?, base, None);
                io::copy(&mut file.ok_or_else(need)?, &mut out)?;
                out.into_inner().sync_all()?;
                fs::rename(&partial, &to)
            })();
            if done.is_err() {
                let _ = fs::remove_file(partial);
            }
            done
        }
        Action::Get { path } => {
            let mut from = tools::open_safely(&at(path)).map_err(io::Error::other)?;
            let mut out = tools::Guarded::new(file.ok_or_else(need)?, base, None);
            io::copy(&mut from, &mut out).map(drop)
        }
        Action::Delete { path, folder } => {
            tools::safe_folder(base).map_err(io::Error::other)?;
            match if *folder { fs::remove_dir(at(path)) } else { fs::remove_file(at(path)) } {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }
        Action::Validate => {
            tools::make_folder(base)?;
            let test = base.join(".panelkeel-test");
            let _ = fs::remove_file(&test);
            super::new_file(&test)?;
            fs::remove_file(test)
        }
        Action::Identify | Action::Ask { .. } => Err(io::Error::other("a folder answers no questions")),
    }
}

/// Sends, reads and deletes a small file.
pub(super) fn validate<S: system::System>(panel: &Panel<S>, id: &str, disable: bool) -> Result<Reply, Failure> {
    let d = find(&panel.lock(), id)?;
    let done = carry(panel, &d, Action::Validate, None, d.timeout.min(90), false);
    if let Err(e) = done {
        let text = reason(&e);
        if disable {
            panel.lock().save_backup(|s| {
                if let Some(d) = s.destinations.get_mut(id) {
                    (d.disabled, d.reason) = (true, text.clone());
                }
            })?;
        }
        return reject(format!("The destination does not work: {text}"));
    }
    Ok(Reply::Id(id.into()))
}

// ---- scheduled backups ----

/// Where an account's archive lies at a destination.
fn remote_path(set: &str, user: &str, compressed: bool) -> String {
    format!("{set}/{}", plan::file_name(user, compressed))
}

fn note_transfer<S: system::System>(p: &mut Inner<S>, t: Transfer) -> Result<(), Failure> {
    p.save_backup(|s| {
        match s.transfers.iter_mut().find(|x| x.id == t.id) {
            Some(x) => *x = t,
            None => s.transfers.push(t),
        }
        let more = s.transfers.len().saturating_sub(REMEMBERED);
        s.transfers.drain(..more);
    })
}

/// Sends every archive of a set to every destination. Returns what went wrong.
pub(super) fn send_set<S: system::System>(work: &mut Job<S>, s: &Settings, set: &Set) -> Result<Vec<String>, Failure> {
    let panel = work.panel;
    let all: Vec<Destination> =
        panel.lock().store.state.backup.destinations.values().filter(|d| !d.disabled).cloned().collect();
    let (id, mut problems) = (set.id(), Vec::new());
    for mut d in all.clone() {
        let mut lost = Vec::new();
        for user in &set.users {
            if let Err(e) = send(work, s, &mut d, set, user) {
                work.log(&format!("{user} could not be sent to {}: {}", d.name, reason(&e)));
                lost.push(user.clone());
                // It would fail for hours otherwise.
                if lost.len() >= 3 {
                    work.log(&format!("{} is left out from here on.", d.name));
                    break;
                }
            }
        }
        if lost.is_empty() {
            work.log(&format!("The backup {id} is at {}.", d.name));
            if set.complete {
                panel.lock().save_backup(|s| s.good.entry(d.id.clone()).or_default().insert(id.clone()))?;
            }
        } else {
            problems.push(format!("Not everything of {id} is at {}.", d.name));
        }
    }
    if !s.keep_local {
        if all.is_empty() || !problems.is_empty() {
            problems.push(format!("The copy of {id} on this server was kept, because it is not everywhere else."));
        } else {
            plan::delete(s, &id).map_err(problem("delete the local copy"))?;
            work.log("The copy on this server was deleted, as the settings say.");
        }
    }
    Ok(problems)
}

fn send<S: system::System>(
    work: &mut Job<S>,
    s: &Settings,
    d: &mut Destination,
    set: &Set,
    user: &str,
) -> Result<(), Failure> {
    let id = set.id();
    let file = plan::file_of(s, &id, user)?;
    let path = remote_path(&id, user, set.compressed);
    let mut t = Transfer {
        id: 0,
        destination: d.id.clone(),
        name: d.name.clone(),
        user: user.into(),
        date: id.clone(),
        stage: Stage::Running,
        started: now(),
        finished: 0,
        problem: String::new(),
    };
    {
        let mut p = work.panel.lock();
        t.id = p.store.state.backup.transfers.last().map_or(0, |t| t.id) + 1;
        note_transfer(&mut p, t.clone())?;
    }
    let mut result = Ok(None);
    for n in 0..TRIES {
        if n > 0 {
            std::thread::sleep(Duration::from_secs(if cfg!(debug_assertions) { 1 } else { 30 }));
        }
        result = tools::open_safely(&file).map_err(Failure::Rejected).and_then(|f| {
            let size = f.metadata().map_err(problem("read the archive"))?.len();
            carry(work.panel, d, Action::Put { path: path.clone(), size }, Some(f), s.backup_timeout, false)
        });
        match &result {
            Ok(key) => {
                // Seen for the first time.
                if let (true, Some(k)) = (d.host_key.is_empty(), key) {
                    d.host_key = k.clone();
                }
                break;
            }
            Err(e) => work.log(&format!("Try {} for {user} at {}: {}", n + 1, d.name, reason(e))),
        }
    }
    (t.finished, t.stage) = (now(), if result.is_ok() { Stage::Done } else { Stage::Failed });
    t.problem = result.as_ref().err().map(reason).unwrap_or_default();
    let mut p = work.panel.lock();
    note_transfer(&mut p, t)?;
    if result.is_ok() {
        p.save_backup(|s| {
            let users = s.sent.entry(d.id.clone()).or_default();
            users.entry(user.into()).or_default().insert(id, set.compressed);
        })?;
    }
    result.map(drop)
}

/// Deletes old sets at the destinations, by the same rules as here.
pub(super) fn prune<S: system::System>(work: &mut Job<S>, made: &Set, rule: &Schedule) -> Result<(), Failure> {
    let (sent, good, all) = {
        let p = work.panel.lock();
        let s = &p.store.state.backup;
        (s.sent.clone(), s.good.clone(), s.destinations.clone())
    };
    for (id, users) in &sent {
        let Some(d) = all.get(id).filter(|d| !d.disabled) else { continue };
        let mut sets: Vec<&String> = users.values().flat_map(|s| s.keys()).collect();
        sets.retain(|s| plan::read_id(s).is_ok_and(|(p, _)| p == made.period));
        sets.sort();
        sets.dedup();
        // Nothing new is there, so nothing old goes.
        if sets.last().is_none_or(|l| **l != made.id()) {
            continue;
        }
        let whole: Vec<bool> = sets.iter().map(|s| good.get(id).is_some_and(|g| g.contains(*s))).collect();
        for n in plan::doomed(&whole, rule.keep as usize, rule.strict) {
            let set = sets[n];
            for (user, have) in users {
                let Some(compressed) = have.get(set) else { continue };
                let action = Action::Delete { path: remote_path(set, user, *compressed), folder: false };
                match carry(work.panel, d, action, None, 600, false) {
                    Ok(_) => work.panel.lock().save_backup(|s| {
                        if let Some(users) = s.sent.get_mut(id) {
                            if let Some(h) = users.get_mut(user) {
                                h.remove(set);
                            }
                            users.retain(|_, h| !h.is_empty());
                        }
                    })?,
                    // Tried again after the next backup.
                    Err(e) => work.log(&format!(
                        "The old backup {set} of {user} could not be deleted at {}: {}",
                        d.name,
                        reason(&e)
                    )),
                }
            }
            // Only works, and only matters, if it is empty now.
            let _ = carry(work.panel, d, Action::Delete { path: set.clone(), folder: true }, None, 600, false);
            work.panel.lock().save_backup(|s| s.good.get_mut(id).map(|g| g.remove(set)))?;
            work.log(&format!("The old backup {set} was deleted at {}.", d.name));
        }
    }
    Ok(())
}

// ---- restoring ----

pub(super) fn has<S: system::System>(p: &Inner<S>, id: &str, user: &str, set: &str) -> Result<(), Failure> {
    find(p, id)?;
    let sets = p.store.state.backup.sent.get(id).and_then(|u| u.get(user));
    if sets.is_some_and(|s| s.contains_key(set)) {
        return Ok(());
    }
    reject(format!("There is no backup of “{user}” from {} at this destination.", set.escape_debug()))
}

/// Brings an archive back into the work folder.
pub(super) fn fetch<S: system::System>(work: &mut Job<S>, id: &str, user: &str, set: &str) -> Result<File, Failure> {
    let (d, compressed) = {
        let p = work.panel.lock();
        has(&p, id, user, set)?;
        (find(&p, id)?, p.store.state.backup.sent[id][user][set])
    };
    work.log(&format!("Fetching the backup {set} from {}.", d.name));
    let path: PathBuf = work.folder.join("fetched");
    let file = super::new_file(&path).map_err(problem("write the archive"))?;
    let to = file.try_clone().map_err(problem("write the archive"))?;
    carry(
        work.panel,
        &d,
        Action::Get { path: remote_path(set, user, compressed) },
        Some(to),
        work.seconds_left()?,
        false,
    )?;
    Ok(file)
}

/// Sends a customer's backup to a server of their own.
pub(super) fn deliver<S: system::System>(
    work: &mut Job<S>,
    place: Place,
    file: File,
    name: &str,
) -> Result<(), Failure> {
    let size = file.metadata().map_err(problem("read the archive"))?.len();
    let (_, host, _) = target(&place);
    let d = Destination {
        id: String::new(),
        name: host,
        disabled: false,
        reason: String::new(),
        place,
        timeout: 120,
        host_key: String::new(),
    };
    carry(work.panel, &d, Action::Put { path: name.into(), size }, Some(file), work.seconds_left()?, true).map(drop)
}

/// The key of a customer, for their own server.
pub(super) fn with_key(place: &mut Place, text: String) -> Result<(), Failure> {
    check_key(&text)?;
    if let Place::Sftp { login: Login::Key { key, .. }, .. } = place {
        *key = Some(Secret(text));
    }
    Ok(())
}

/// Transfers that a stop of the panel ended.
pub(super) fn recover<S: system::System>(p: &mut Inner<S>) {
    if p.store.state.backup.transfers.iter().any(|t| t.stage == Stage::Running) {
        let _ = p.save_backup(|s| {
            for t in s.transfers.iter_mut().filter(|t| t.stage == Stage::Running) {
                (t.stage, t.finished) = (Stage::Failed, now());
                t.problem = "The panel was stopped in the middle.".into();
            }
        });
    }
}
