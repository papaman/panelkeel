//! Sign-in to the web disk and to calendars, and work on their files.
//!
//! Such a login opens one folder and nothing else of the panel. The folder
//! comes from here, never from the client, and a program that has become the
//! account's user keeps every path inside it.

use crate::files as work;
use crate::security::{guard, twofactor};
use crate::session::{self, How, NOBODY, REFUSAL_TIME, Verified, password_fits};
use crate::{Caller, Inner, Panel, access, calendars, features, internal, now, system, validate, webdisk, webmail};
use panelkeel_proto::calendars::{CALENDAR, CONTACTS, DIR, Op as CalendarOp};
use panelkeel_proto::files::dav::{Act, Reply, Why, Work as DavWork};
use panelkeel_proto::files::{Reply as FilesReply, Work};
use panelkeel_proto::security::Service as Guarded;
use panelkeel_proto::session::Service;
use panelkeel_proto::webdisk::md5;
use panelkeel_proto::{DavService, Failure, Op as AnyOp, Outcome, Proof, Reply as AnyReply, Request, Secret};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::MutexGuard;
use std::time::Instant;

/// How long a password that was right needs no new calculation. A client of this
/// kind sends it with every request, and the calculation is slow on purpose.
const REMEMBERED: i64 = 600;
const MOST_REMEMBERED: usize = 4096;

/// What a login opens.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Access {
    pub login: String,
    service: DavService,
    /// From the home directory.
    base: String,
    read_only: bool,
}

/// Passwords that were right, as hashes with a random key.
pub struct Live {
    key: [u8; 32],
    good: HashMap<[u8; 32], i64>,
}

impl Default for Live {
    fn default() -> Self {
        let mut key = [0; 32];
        // Without it there would be no secret in the hashes, so nothing is remembered: see `mark`.
        let _ = getrandom::fill(&mut key);
        Self { key, good: HashMap::new() }
    }
}

impl Live {
    /// Includes the stored hash, so that a new password ends it.
    fn mark(&self, user: &str, password: &str, field: &str) -> Option<[u8; 32]> {
        if self.key == [0; 32] {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(self.key);
        for part in [user, password, field] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        Some(hash.finalize().into())
    }

    fn knows(&self, mark: &Option<[u8; 32]>) -> bool {
        mark.as_ref().and_then(|m| self.good.get(m)).is_some_and(|until| *until > now())
    }

    fn remember(&mut self, mark: Option<[u8; 32]>) {
        let Some(mark) = mark else { return };
        if self.good.len() >= MOST_REMEMBERED {
            self.good.retain(|_, until| *until > now());
        }
        if self.good.len() < MOST_REMEMBERED {
            self.good.insert(mark, now() + REMEMBERED);
        }
    }
}

struct Found {
    account: String,
    hash: String,
    digest: Option<Secret>,
    access: Access,
}

fn find<S: system::System>(p: &Inner<S>, login: &str, service: DavService) -> Option<Found> {
    let state = &p.store.state;
    let access = |base: String, read_only| Access { login: login.into(), service, base, read_only };
    let (feature, found) = match service {
        DavService::Disk if login.contains('@') => {
            let (account, stored) = webdisk::may_open(state, login)?;
            let access = access(stored.dir.clone(), stored.read_only);
            let hash = stored.hash.0.clone();
            ("webdisk", Found { account: account.into(), hash, digest: stored.digest.clone(), access })
        }
        DavService::Disk => {
            let hash = p.sign_in_field(login, Service::Customer)?;
            let digest = webdisk::own_digest(state, login, &hash);
            ("webdisk", Found { account: login.into(), hash, digest, access: access(String::new(), false) })
        }
        DavService::Calendars => {
            let system = |user: &str| p.system.password_field(user).ok().flatten();
            let (account, hash) = webmail::may_open(state, login, system)?;
            // The name becomes one folder below ours.
            validate::collection(login).ok()?;
            ("caldavcarddav", Found { account, hash, digest: None, access: access(format!("{DIR}/{login}"), false) })
        }
    };
    // Everybody may know the password of a demo account.
    let demo = state.account_part.demos.contains(&found.account);
    let open = !demo && p.account(&found.account).is_ok_and(|a| a.suspension.is_none());
    (open && features::has(state, &found.account, feature)).then_some(found)
}

/// The access of a caller who signed in here.
pub(crate) fn access_of(caller: &Caller) -> Option<&Access> {
    match &caller.how {
        How::Dav(access) => Some(access),
        _ => None,
    }
}

/// Looked up again after the check of the password, because it may have changed meanwhile.
pub(crate) fn access<S: system::System>(
    p: &Inner<S>,
    login: &str,
    service: DavService,
    verified: &str,
) -> Option<(String, Access)> {
    let found = find(p, &login.to_ascii_lowercase(), service)?;
    let same = found.hash == verified || found.digest.as_ref().is_some_and(|d| d.0 == verified);
    same.then_some((found.account, found.access))
}

fn first(path: &str) -> &str {
    path.split('/').find(|p| !p.is_empty()).unwrap_or("")
}

fn depth(path: &str) -> usize {
    path.split('/').filter(|p| !p.is_empty()).count()
}

/// Whether this work fits calendars: collections, and entries in them. Nothing of
/// ours, whose names begin with a dot, and nothing that would lose a first collection.
fn check_calendar_act(act: &Act) -> Result<(), Why> {
    let own = |path: &str| depth(path) == 1 && [CALENDAR, CONTACTS].contains(&first(path));
    let shape = |path: &str, from: usize, to: usize| {
        let good = path.split('/').filter(|p| !p.is_empty()).all(|p| !p.starts_with('.'));
        if good && (from..=to).contains(&depth(path)) { Ok(()) } else { Err(Why::Forbidden) }
    };
    match act {
        Act::Look { path, .. } => shape(path, 0, 2),
        Act::ReadAll { path, .. } => shape(path, 1, 1),
        Act::Collection { path, .. } => shape(path, 1, 1),
        Act::Receive { path, .. } | Act::Send { path, .. } => shape(path, 2, 2),
        Act::Delete { path, .. } => shape(path, if own(path) { 2 } else { 1 }, 2),
        // An entry can move, a collection cannot.
        Act::Copy { from, to, .. } | Act::Move { from, to, .. } => shape(from, 2, 2).and(shape(to, 2, 2)),
        Act::Collections => Ok(()),
        // Without its kind it would be no collection.
        Act::MakeDir { .. } | Act::Remember { .. } => Err(Why::Forbidden),
    }
}

/// The paths of the work, and whether each is changed.
fn paths(act: &Act) -> Vec<(&str, bool)> {
    match act {
        Act::Look { path, .. } | Act::Send { path, .. } | Act::ReadAll { path, .. } => vec![(path, false)],
        Act::MakeDir { path }
        | Act::Remember { path, .. }
        | Act::Delete { path, .. }
        | Act::Receive { path, .. }
        | Act::Collection { path, .. } => {
            vec![(path, true)]
        }
        Act::Copy { from, to, .. } => vec![(from, false), (to, true)],
        Act::Move { from, to, .. } => vec![(from, true), (to, true)],
        Act::Collections => vec![],
    }
}

struct Ready {
    program: work::Ready,
    work: DavWork,
    /// Only these collections may be shown.
    shown: Option<BTreeSet<String>>,
    /// A collection that will be gone: its user and its name.
    gone: Option<(String, String)>,
}

/// Everything that is decided under the lock. `Err(Why)` is an answer that the client understands.
fn prepare<S: system::System>(p: &Inner<S>, caller: &Caller, op: AnyOp) -> Result<Result<Ready, Why>, Failure> {
    let state = &p.store.state;
    let ready = |base: String, read_only, act| DavWork { base, read_only, private: None, act };
    let (of, mut act) = match op {
        AnyOp::Dav { of, act } => (of, act),
        AnyOp::Calendars(CalendarOp::Work { account, user, act }) => {
            caller.may_use(&account)?;
            let user = p.own_mailbox(&account, &user.to_ascii_lowercase())?;
            validate::collection(&user).map_err(Failure::Rejected)?;
            let managing = match &act {
                Act::Collections | Act::Collection { .. } => true,
                Act::Delete { path, .. } => depth(path) == 1,
                _ => false,
            };
            if !managing {
                return Err(Failure::AccessDenied);
            }
            if let Err(why) = check_calendar_act(&act) {
                return Ok(Err(why));
            }
            let gone = matches!(act, Act::Delete { .. }).then(|| (user.clone(), first(paths(&act)[0].0).to_owned()));
            let work = ready(format!("{DIR}/{user}"), false, act);
            return Ok(Ok(Ready { program: work::who(p, &account)?, work, shown: None, gone }));
        }
        _ => return Err(Failure::AccessDenied),
    };
    let Some(access) = access_of(caller) else { return Err(Failure::AccessDenied) };
    let account = &caller.user;
    let program = work::who(p, account)?;
    if access.service == DavService::Disk {
        if of.is_some() {
            return Err(Failure::AccessDenied);
        }
        let work = ready(access.base.clone(), access.read_only, act);
        return Ok(Ok(Ready { program, work, shown: None, gone: None }));
    }
    if let Err(why) = check_calendar_act(&act) {
        return Ok(Err(why));
    }
    let me = access.login.clone();
    let of = of.map_or_else(|| me.clone(), |of| of.to_ascii_lowercase());
    if of != me && validate::collection(&of).is_err() {
        return Ok(Err(Why::Missing));
    }
    for (path, changes) in paths(&act) {
        let right = calendars::right(state, account, &me, &of, first(path));
        // The same answer for what is not there and what is not shared.
        if right == calendars::Right::None {
            return Ok(Err(Why::Missing));
        }
        // Sharing is about the entries. The collection itself stays its owner's.
        if of != me && changes && depth(path) < 2 {
            return Ok(Err(Why::Forbidden));
        }
        if changes && right != calendars::Right::Write {
            return Ok(Err(Why::ReadOnly));
        }
    }
    if let Act::Receive { most, .. } = &mut act {
        *most = Some(calendars::upload_limit(state));
    }
    let gone = matches!(act, Act::Delete { .. }).then(|| paths(&act)[0].0);
    let gone = gone.filter(|p| depth(p) == 1).map(|p| (of.clone(), first(p).to_owned()));
    let shown = if matches!(act, Act::Collections) { calendars::visible(state, account, &me, &of) } else { None };
    Ok(Ok(Ready { program, work: ready(format!("{DIR}/{of}"), false, act), shown, gone }))
}

fn refused(why: Why) -> Outcome {
    Ok(AnyReply::Files(FilesReply::Dav(Reply::Refused(why))))
}

impl<S: system::System> Panel<S> {
    pub(crate) fn knows_dav(&self, user: &str, service: DavService) -> bool {
        find(&self.lock(), &user.to_ascii_lowercase(), service).is_some()
    }

    /// Like `check_password`, for the logins of these services.
    pub(crate) fn check_dav(
        &self,
        user: &str,
        proof: &Proof,
        service: DavService,
        ip: IpAddr,
    ) -> Result<Verified, Failure> {
        let started = Instant::now();
        let login = user.to_ascii_lowercase();
        let typed = match proof {
            Proof::Password(password) => &password.0,
            Proof::Digest { answer, .. } => answer,
        };
        let (blocked, found, mark, known) = {
            let mut inner = self.lock();
            let may_try = guard::begin(&mut inner, Guarded::WebDisk, &login, ip, typed);
            let found = find(&inner, &login, service);
            let mark = found.as_ref().and_then(|f| inner.live.dav.mark(&login, typed, &f.hash));
            let known = inner.live.dav.knows(&mark);
            (!may_try, found, mark, known)
        };
        let verified = match (proof, &found) {
            _ if blocked => None,
            (Proof::Password(_), Some(f)) if known => Some(f.hash.clone()),
            (Proof::Password(password), _) => {
                // The same work for names that do not exist.
                let field = found.as_ref().map_or(NOBODY, |f| &f.hash);
                let fits = password_fits(&password.0, field);
                found.filter(|_| fits).map(|f| f.hash)
            }
            (Proof::Digest { question, answer }, Some(Found { digest: Some(digest), .. })) => {
                let right = md5(&format!("{}:{question}", digest.0));
                same(&right, answer).then(|| digest.0.clone())
            }
            (Proof::Digest { .. }, _) => None,
        };
        let Some(verified) = verified else {
            if blocked {
                panelkeel_log::warn!(
                    "too many wrong passwords from {ip} or for this name, so this one was not checked"
                );
            }
            std::thread::sleep(REFUSAL_TIME.saturating_sub(started.elapsed()));
            return Err(Failure::AccessDenied);
        };
        let mut inner = self.lock();
        guard::succeeded(&mut inner, Guarded::WebDisk, &login, ip);
        if matches!(proof, Proof::Password(_)) {
            inner.live.dav.remember(mark);
        }
        Ok(Verified::new(verified))
    }

    /// Checks the caller under the lock, and gives it back before the work.
    pub(crate) fn work_for_dav(&self, inner: MutexGuard<'_, Inner<S>>, caller: &Caller, op: AnyOp) -> Outcome {
        session::gate(caller, &op)?;
        access::check(&inner, caller, &op)?;
        let ready = match prepare(&inner, caller, op)? {
            Ok(ready) => ready,
            Err(why) => return refused(why),
        };
        drop(inner);
        let (worker, who) = &ready.program;
        let _place = self.busy.enter(&who.user, false)?;
        let answer = worker.run(who, Work::Dav(ready.work)).map_err(internal("work on the files"))?;
        let mut reply = answer.map_err(Failure::Rejected)?;
        if let (Some(shown), FilesReply::Dav(Reply::Collections(all))) = (&ready.shown, &mut reply) {
            all.retain(|c| shown.contains(first(&c.path)));
        }
        if let (Some((user, collection)), FilesReply::Dav(Reply::Done(_))) = (&ready.gone, &reply) {
            calendars::collection_gone(&mut self.lock(), &who.user, user, collection);
        }
        Ok(AnyReply::Files(reply))
    }

    /// The part of `Panel::transfer` for these services.
    pub(crate) fn transfer_for_dav(&self, request: Request, with: &UnixStream) -> std::io::Result<Outcome> {
        let ready = || {
            let verified = self.check_password(&request.auth)?;
            let mut inner = self.lock();
            let caller = inner.authenticate(&request.auth, false, verified)?;
            crate::session::was_used(&mut inner, &caller);
            twofactor::gate(&inner, &caller, &request.op)?;
            session::gate(&caller, &request.op)?;
            access::check(&inner, &caller, &request.op)?;
            prepare(&inner, &caller, request.op)
        };
        let ready = match ready() {
            Ok(Ok(ready)) => ready,
            Ok(Err(why)) => return Ok(refused(why)),
            Err(e) => return Ok(Err(e)),
        };
        let (worker, who) = &ready.program;
        let _place = match self.busy.enter(&who.user, true) {
            Ok(place) => place,
            Err(e) => return Ok(Err(e)),
        };
        let answer = worker.transfer(who, Work::Dav(ready.work), with)?;
        Ok(answer.map(AnyReply::Files).map_err(Failure::Rejected))
    }
}

/// Without telling by the time where the difference is.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0
}

#[cfg(test)]
mod tests;
