//! Accounts here with their mail on a linked server.
//!
//! Everything about the account stays here: its settings, its passwords, and
//! the only sign-in. The other server gets a copy of the settings, whole and
//! after every change, and has the messages. What it did not get is sent
//! again every minute.

use super::kept::{self, Key as WebmailKey, Record};
use super::{Link, no_link, strange};
use crate::backup::{self, Remote};
use crate::mail::{self, AccountMail, copy};
use crate::session::How;
use crate::store;
use crate::{Caller, Inner, Panel, access, dns, domains, internal, now, random_text, reject, session, system};
use panelkeel_proto::mail::{Action, Op as MailOp, Reply as MailReply, Stream as Kind};
use panelkeel_proto::nodes::*;
use panelkeel_proto::profile::Role;
use panelkeel_proto::{Failure, Op as AnyOp, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::time::{Duration, Instant};

/// How long a request waits for a move before it goes on without it.
const PATIENCE: Duration = Duration::from_secs(20);
/// Until the mail servers have seen a change of their files, and what they had begun is done.
const NOTICED: Duration = Duration::from_millis(2000);
/// Of the settings of one account. The other server takes a request of 512 KB.
const LONGEST_RECORD: usize = 400_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Away {
    pub alias: String,
    pub stage: Stage,
    /// Whether the other server has made its account.
    made: bool,
    /// The hash of the settings that the other server has.
    sent: String,
    problem: String,
    /// The mail exchangers that led here before, by domain.
    exchangers: BTreeMap<String, String>,
    /// Mailboxes that the other server still has to delete with their messages.
    deleted: BTreeSet<String>,
}

/// What the panel remembers while it runs.
#[derive(Default)]
pub(crate) struct Live {
    /// Set by every change of the mail settings.
    changed: bool,
    waiting: VecDeque<String>,
    /// How moves ended that somebody may still ask about: why not, and when.
    ended: BTreeMap<String, (Option<String>, Instant)>,
}

/// Refuses to end a link that accounts still need.
pub(super) fn without_mail<S>(p: &Inner<S>, alias: &str) -> Result<(), Failure> {
    match p.store.state.nodes.away.iter().find(|(_, a)| a.alias == alias) {
        Some((user, _)) => {
            reject(format!("The mail of accounts is on this server, such as {user}. Bring it back first."))
        }
        None => Ok(()),
    }
}

/// Refuses that a link leads to another server.
pub(super) fn unused<S>(p: &Inner<S>, alias: &str) -> Result<(), Failure> {
    without_mail(p, alias)?;
    let nodes = &p.store.state.nodes;
    if let Some((user, _)) = nodes.gone.iter().find(|(_, a)| *a == alias) {
        return reject(format!("This server still has an old copy of the mail of {user}. It is being deleted."));
    }
    Ok(())
}

pub(super) fn reason(e: Failure) -> String {
    match e {
        Failure::Rejected(why) => why,
        Failure::AccessDenied => "This is not allowed.".into(),
        Failure::MissingPrivilege(p) => format!("The privilege “{p}” is missing."),
    }
}

/// What cannot work while the messages are elsewhere.
fn obstacle(m: &AccountMail) -> Result<(), Failure> {
    let programs = |to: &String| to.starts_with('|');
    let filters = m.filters.iter().chain(m.box_filters.values().flatten());
    if !m.lists.is_empty() {
        return reject("The account has mailing lists. They work only with the mail on this server.");
    }
    if m.forwarders.values().flatten().chain(m.defaults.values()).any(programs)
        || filters.flat_map(|f| &f.actions).any(|a| matches!(a, Action::Pipe(_)))
    {
        return reject("The account's mail goes to a program. That works only with the mail on this server.");
    }
    if !m.waiting.is_empty() {
        return reject(
            "Mail from unknown senders waits in this account. That works only with the mail on this server.",
        );
    }
    let archives = m.archives.values().chain([&m.archive_default]);
    if archives.flat_map(|a| a.keys()).any(|k| *k != Kind::Incoming) {
        return reject(
            "The account keeps an archive of its outgoing mail. That works only with the mail on this server.",
        );
    }
    Ok(())
}

/// For what else would need the messages here.
pub(crate) fn mail_is_here<S>(p: &Inner<S>, user: &str, what: &str) -> Result<(), Failure> {
    if p.store.state.nodes.away.contains_key(user) {
        return reject(format!("The account's mail is on another server. Bring it back before {what}."));
    }
    Ok(())
}

/// For every change of the mail settings.
pub(crate) fn may_have(state: &store::State, user: &str, m: &AccountMail) -> Result<(), Failure> {
    if state.nodes.away.contains_key(user) { obstacle(m) } else { Ok(()) }
}

/// Whether another server has to answer this.
pub(crate) fn is_remote<S>(p: &Inner<S>, op: &MailOp) -> bool {
    kept::account_of(op).is_some_and(|user| p.store.state.nodes.keeper_of(user).is_some())
}

/// Which answer belongs to which question. The other server could send anything.
fn fits(op: &MailOp, reply: &MailReply) -> bool {
    use MailOp as O;
    use MailReply as R;
    matches!(
        (op, reply),
        (O::Usage { .. }, R::Usage(_))
            | (O::Folders { .. }, R::Folders(_))
            | (O::Expunge { .. } | O::EndSessions { .. } | O::ClearSpam { .. }, R::Done)
            | (O::Held { .. }, R::Count(_))
            | (O::Archives { .. }, R::Archives { .. })
            | (O::RepairFiles { .. }, R::Repaired { .. })
    )
}

impl<S: system::System> Inner<S> {
    fn parent(&self) -> Parent {
        Parent {
            id: crate::hash(&format!("server {}", self.store.state.verify_secret)),
            host: self.system.mail_host().unwrap_or_default(),
        }
    }

    /// The mail settings have changed, and other servers may have to know.
    pub(crate) fn mail_changed(&mut self) {
        self.nodes.away.changed |= !self.store.state.nodes.away.is_empty();
    }

    /// The whole of what the other server has to know.
    fn record(&self, user: &str) -> Result<Record, Failure> {
        let state = &self.store.state;
        let a = self.account(user)?;
        let Some(away) = state.nodes.away.get(user) else { return reject("The mail of the account is here.") };
        let password = self.system.stored_password(user).map_err(internal("read the password"))?.unwrap_or_default();
        let open = !state.account_part.demos.contains(user);
        let password = password.trim_start_matches('!');
        let mut more: BTreeSet<String> = domains::names(state, user).into_iter().collect();
        more.remove(&a.domain);
        let signed = |d: &&String| state.mail.dkim.get(*d).is_some_and(|k| k.sign);
        Ok(Record {
            version: store::VERSION.into(),
            called: state.nodes.host_of(user).unwrap_or_default().into(),
            account: user.into(),
            home: a.home.clone(),
            password: Secret(if open && password.starts_with('$') { password.into() } else { String::new() }),
            signed: more.iter().chain([&a.domain]).filter(signed).cloned().collect(),
            domain: a.domain.clone(),
            more,
            quota_mb: a.limits.quota_mb,
            email_per_hour: a.limits.email_per_hour,
            suspended: a.suspension.is_some(),
            closed: away.stage != Stage::There,
            addresses: domains::our_addresses(state).into_iter().filter(kept::check_address).collect(),
            mail: copy::for_keeper(self, user),
            keys: self.webmail_hashes(user),
            deleted: away.deleted.clone(),
        })
    }

    fn webmail_hashes(&self, user: &str) -> Vec<WebmailKey> {
        let state = &self.store.state;
        let system = |user: &str| self.system.password_field(user).ok().flatten();
        let mine = mail::logins(state, user);
        let keys = crate::webmail::hashes(&self.live.webmail, state, system).into_iter();
        keys.filter(|(l, ..)| mine.contains(l)).map(|(login, hash, until)| WebmailKey { login, hash, until }).collect()
    }

    /// Where its mail is, for as long as the state does not say anything else.
    fn keeper(&self, user: &str) -> Result<(Away, Link), Failure> {
        let nodes = &self.store.state.nodes;
        let Some(away) = nodes.away.get(user) else { return reject("The mail of the account is on this server.") };
        let Some(link) = nodes.links.get(&away.alias) else { return no_link() };
        Ok((away.clone(), link.clone()))
    }

    fn set_away(&mut self, user: &str, change: impl FnOnce(&mut Away)) -> Result<(), Failure> {
        self.save(|s| {
            if let Some(a) = s.nodes.away.get_mut(user) {
                change(a);
            }
        })
        .map(drop)
    }

    /// Mail exchangers that lead here would bring the mail to the wrong server.
    fn point_mail(&mut self, user: &str) -> io::Result<()> {
        let Some(host) = self.store.state.nodes.host_of(user).map(str::to_owned) else { return Ok(()) };
        let own = self.system.mail_host().unwrap_or_default();
        let state = &self.store.state;
        let ours = |zone: &crate::zone::Zone, name: &str| {
            let of_account = state.accounts.get(user).is_some_and(|a| zone.address(name).as_ref() == Some(&a.ip));
            name == own || zone.address(name).as_ref() == Some(&state.shared_ip) || of_account
        };
        let moved = dns::exchange(state, &domains::names(state, user), |zone, _, name| {
            (name != host && ours(zone, name)).then(|| host.clone())
        })?;
        if moved.zones.is_empty() {
            return Ok(());
        }
        // First, because without this nobody could go back.
        self.store.update(|s| {
            if let Some(a) = s.nodes.away.get_mut(user) {
                for (domain, before) in moved.before {
                    a.exchangers.entry(domain).or_insert(before);
                }
            }
        })?;
        dns::replace(self, moved.zones)?;
        self.publish_mail()
    }

    /// Back to where they led before, unless somebody changed them meanwhile.
    fn point_back(&mut self, user: &str, away: &Away, host: &str) -> io::Result<()> {
        let state = &self.store.state;
        let names = domains::names(state, user);
        let moved = dns::exchange(state, &names, |_, domain, name| {
            // A domain that came later has the usual one: its own name.
            (name == host).then(|| away.exchangers.get(domain).cloned().unwrap_or_else(|| domain.into()))
        })?;
        if moved.zones.is_empty() { Ok(()) } else { dns::replace(self, moved.zones) }
    }

    /// Whether the mail of this account can move, in either direction.
    fn may_move(&self, user: &str) -> Result<(), Failure> {
        self.account(user)?;
        if self.moving.contains(user) {
            return reject("The account is moving already.");
        }
        if self.store.state.renaming.as_ref().is_some_and(|j| j.is_about(user)) {
            return reject("The account is getting another name. Try again when that is finished.");
        }
        Ok(())
    }

    fn may_go(&self, user: &str, alias: &str) -> Result<(), Failure> {
        let state = &self.store.state;
        let Some(link) = state.nodes.links.get(alias) else { return no_link() };
        if !link.about.mail {
            return reject(format!("The server “{alias}” does not keep mail."));
        }
        if self.system.mail_host().is_none() || !state.profile.on(Role::LocalMail) {
            return reject("This server has no mail that could go elsewhere.");
        }
        if state.nodes.gone.contains_key(user) {
            return reject("A server still has an old copy of this account's mail. Try again in some minutes.");
        }
        obstacle(&self.mail_of(user))
    }

    /// Nobody signs in and nothing arrives until this ends.
    fn close(&mut self, user: &str) -> Result<(), Failure> {
        self.publish_mail().map_err(internal("close the mailboxes"))?;
        let logins = mail::logins(&self.store.state, user);
        self.end_sessions(&logins)
    }
}

impl<S: system::System> Panel<S> {
    pub(super) fn distributed(&self) -> Vec<Distributed> {
        let p = self.lock();
        let all = p.store.state.nodes.away.iter().map(|(user, a)| Distributed {
            account: user.clone(),
            alias: a.alias.clone(),
            stage: a.stage,
            problem: match (a.problem.is_empty(), p.nodes.away.ended.get(user)) {
                (true, Some((Some(why), _))) => format!("The mail could not be brought back: {why}"),
                _ => a.problem.clone(),
            },
        });
        let failed = p.nodes.away.ended.iter().filter(|(u, _)| !p.store.state.nodes.away.contains_key(*u));
        let failed = failed.filter_map(|(user, (problem, _))| {
            let problem = problem.clone()?;
            Some(Distributed { account: user.clone(), alias: String::new(), stage: Stage::Failed, problem })
        });
        all.chain(failed).collect()
    }

    pub(super) fn distribute(&self, caller: &Caller, user: &str, alias: Option<String>) -> Result<Reply, Failure> {
        // A copy from an earlier time would be in the way.
        if self.lock().store.state.nodes.gone.contains_key(user) {
            self.drop_old_copies();
        }
        {
            let mut p = self.lock();
            let owner = p.account(user)?.owner.clone();
            let alias = match alias {
                Some(a) => a,
                None => {
                    // Everybody can send this operation, but only for accounts that they made.
                    caller.need("create-acct")?;
                    if !caller.manages(user) {
                        return reject("The account does not exist.");
                    }
                    // Documented: new accounts follow their reseller.
                    match p.store.state.nodes.away.get(&owner) {
                        Some(a) if owner != user => a.alias.clone(),
                        _ => return Ok(Reply::Done),
                    }
                }
            };
            match p.store.state.nodes.away.get(user) {
                Some(a) if a.alias == alias && a.stage == Stage::There => return Ok(Reply::Done),
                Some(a) if a.stage == Stage::There => {
                    return reject("The account's mail is on another linked server. Bring it back first.");
                }
                _ => {}
            }
            p.may_move(user)?;
            p.may_go(user, &alias)?;
            p.save(|s| {
                s.nodes.away.insert(user.into(), Away { alias, stage: Stage::Going, ..Away::default() });
            })?;
            p.moving.insert(user.into());
            p.nodes.away.ended.remove(user);
            p.nodes.away.waiting.push_back(user.into());
        }
        self.bell.notify_all();
        self.wait_for_move(user)
    }

    pub(super) fn bring_mail_back(&self, user: &str) -> Result<Reply, Failure> {
        {
            let mut p = self.lock();
            p.may_move(user)?;
            p.keeper(user)?;
            p.set_away(user, |a| (a.stage, a.sent) = (Stage::Coming, String::new()))?;
            p.moving.insert(user.into());
            p.nodes.away.ended.remove(user);
            p.nodes.away.waiting.push_back(user.into());
        }
        self.bell.notify_all();
        self.wait_for_move(user)
    }

    fn wait_for_move(&self, user: &str) -> Result<Reply, Failure> {
        let until = Instant::now() + PATIENCE;
        let mut p = self.lock();
        loop {
            if let Some((problem, _)) = p.nodes.away.ended.remove(user) {
                return problem.map_or(Ok(Reply::Done), reject);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Reply::Working);
            }
            p = self.bell.wait_timeout(p, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Moves the mail of the next account that waits. Runs in threads of its own.
    pub fn next_mail_move(&self, patience: Duration) {
        let (user, stage) = {
            let mut p = self.lock();
            if p.nodes.away.waiting.is_empty() {
                p = self.bell.wait_timeout(p, patience).unwrap_or_else(|e| e.into_inner()).0;
            }
            let Some(user) = p.nodes.away.waiting.pop_front() else { return };
            let Some(stage) = p.store.state.nodes.away.get(&user).map(|a| a.stage) else { return };
            (user, stage)
        };
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("mail between servers"));
        let work = || match stage {
            Stage::Coming => self.fetch_mail(&user),
            _ => self.send_mail_away(&user),
        };
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let done = done.unwrap_or_else(|_| reject("The server made a mistake."));
        let problem = done.err().map(reason);
        if let Some(why) = &problem {
            panelkeel_log::warn!("the mail of {user} was not moved: {why}");
        }
        {
            let mut p = self.lock();
            if problem.is_some() {
                match stage {
                    Stage::Coming => {
                        let kept = p.set_away(&user, |a| (a.stage, a.sent) = (Stage::There, String::new()));
                        kept.unwrap_or_else(|e| panelkeel_log::error!("{user}: {}", reason(e)));
                    }
                    _ => {
                        let forgotten = p.save(|s| {
                            if let Some(a) = s.nodes.away.remove(&user).filter(|a| a.made) {
                                s.nodes.gone.insert(user.clone(), a.alias);
                            }
                        });
                        forgotten.map(drop).unwrap_or_else(|e| panelkeel_log::error!("{user}: {}", reason(e)));
                    }
                }
            }
            p.moving.remove(&user);
            if let Err(e) = p.publish_mail() {
                panelkeel_log::error!("mail: the settings could not be written: {e}");
            }
            let ended = &mut p.nodes.away.ended;
            ended.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(86400));
            ended.insert(user.clone(), (problem, Instant::now()));
        }
        // Opens the mailboxes at the other server, or closes them for good.
        self.tell_keepers(true);
        self.drop_old_copies();
        self.bell.notify_all();
    }

    /// Compares what the other server read or wrote with what went through here.
    /// Both sides must have seen the same stream. Returns how many files are not in it.
    pub(crate) fn compare_mail(
        &self,
        remote: &Remote,
        from: &Parent,
        id: &str,
        own: &Receipt,
        seconds: u64,
    ) -> Result<u64, Failure> {
        let until = Instant::now() + Duration::from_secs(seconds);
        let from = serde_json::to_string(from).map_err(|e| internal("write the request")(e.into()))?;
        loop {
            let answer = remote.call(self, "panelkeel_node_receipt", &[("from", &from), ("id", id)])?;
            let theirs: Receipt = serde_json::from_value(answer["receipt"].clone()).map_err(|_| strange())?;
            if theirs.ended && !theirs.problem.is_empty() {
                return reject(format!("The other server says: {}", backup::line(&theirs.problem)));
            }
            if theirs.ended {
                let same = theirs.bytes == own.bytes && theirs.sha256 == own.sha256;
                return if same { Ok(theirs.left_out) } else { reject("The mail was changed on its way.") };
            }
            if Instant::now() > until {
                return reject("The other server did not finish in time.");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn stream_path(from: &Parent, user: &str) -> Result<(String, String), Failure> {
        let letters = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let id = random_text(32, letters).map_err(internal("choose a number"))?;
        // Names and numbers only: nothing in it needs another spelling in an address.
        Ok((format!("nodes/mail?server={}&host={}&account={user}&id={id}", from.id, from.host), id))
    }

    fn send_mail_away(&self, user: &str) -> Result<(), Failure> {
        let (remote, from, owner, seconds, alias) = {
            let mut p = self.lock();
            p.close(user)?;
            let (away, link) = p.keeper(user)?;
            let seconds = p.longest_copy();
            (link.key.at(&link.host), p.parent(), p.mail_owner(user)?, seconds, away.alias)
        };
        std::thread::sleep(NOTICED);
        self.send_settings_of(user, true)?;
        self.lock().set_away(user, |a| a.made = true)?;
        // Its mail server can have a new certificate now.
        self.look_again(&alias)?;
        self.lock().system.make_mail_folder(&owner).map_err(internal("prepare the mail folder"))?;
        let (path, id) = Self::stream_path(&from, user)?;
        let own = remote.put_folder(self, &owner, seconds, path)?;
        self.compare_mail(&remote, &from, &id, &own, seconds)?;
        {
            let mut p = self.lock();
            p.set_away(user, |a| (a.stage, a.sent) = (Stage::There, String::new()))?;
            // From here on the messages count there. What fails now is tried again.
            if let Err(e) = p.publish_mail().and_then(|()| p.point_mail(user)) {
                panelkeel_log::error!("mail: the settings after the move could not be written: {e}");
            }
            if let Err(e) = p.system.remove_mail(&owner, "mail") {
                panelkeel_log::error!("{user}: the old mail folder could not be deleted: {e}");
            }
        }
        Ok(())
    }

    fn fetch_mail(&self, user: &str) -> Result<(), Failure> {
        let (remote, from, owner, seconds) = {
            let mut p = self.lock();
            p.close(user)?;
            let (_, link) = p.keeper(user)?;
            let seconds = p.longest_copy();
            (link.key.at(&link.host), p.parent(), p.mail_owner(user)?, seconds)
        };
        self.send_settings_of(user, false)?;
        std::thread::sleep(NOTICED);
        {
            let mut p = self.lock();
            // Only what an earlier try left can be there. Together with it, messages would come twice.
            p.system.remove_mail(&owner, "mail").map_err(internal("empty the mail folder"))?;
            let made = p.system.make_mail_folder(&owner);
            made.map_err(internal("prepare the mail folder"))?;
        }
        let (path, id) = Self::stream_path(&from, user)?;
        let own = remote.get_folder(self, &owner, seconds, path)?;
        if self.compare_mail(&remote, &from, &id, &own, seconds)? > 0 {
            return reject("The other server could not read everything.");
        }
        let mut p = self.lock();
        p.mail_came_home(user, true)
    }

    /// Sends the settings of one account, if they are not what the other server has.
    fn send_settings_of(&self, user: &str, new: bool) -> Result<(), Failure> {
        let (remote, from, text, stamp, deleted) = {
            let p = self.lock();
            let (away, link) = p.keeper(user)?;
            let record = p.record(user)?;
            let text = serde_json::to_string(&record).map_err(|e| internal("write the settings")(e.into()))?;
            if text.len() > LONGEST_RECORD {
                return reject("The account has too many mailboxes and settings to have its mail on another server.");
            }
            let stamp = crate::hash(&text);
            if !new && stamp == away.sent && away.problem.is_empty() {
                return Ok(());
            }
            let from = serde_json::to_string(&p.parent()).map_err(|e| internal("write the settings")(e.into()))?;
            (link.key.at(&link.host), from, text, stamp, record.deleted)
        };
        let form = [("from", from.as_str()), ("record", text.as_str()), ("new", if new { "1" } else { "0" })];
        let done = remote.call(self, "panelkeel_node_keep", &form).map(drop);
        let mut p = self.lock();
        let note = done.as_ref().err().map(|e| reason(e.clone())).unwrap_or_default();
        p.set_away(user, |a| {
            if note.is_empty() {
                a.sent = stamp;
                a.deleted.retain(|d| !deleted.contains(d));
            }
            a.problem = note;
        })?;
        done
    }

    /// Everything that changed. A server that was away before is asked again only with `all`,
    /// so that nobody waits for it with each request.
    pub(crate) fn tell_keepers(&self, all: bool) {
        if !all && !self.lock().nodes.away.changed {
            return;
        }
        // One after the other, so that an older record never comes after a newer one.
        let _one = self.telling.lock().unwrap_or_else(|e| e.into_inner());
        let users: Vec<String> = {
            let mut p = self.lock();
            if !std::mem::take(&mut p.nodes.away.changed) && !all {
                return;
            }
            let away = p.store.state.nodes.away.iter();
            let users = away.filter(|(_, a)| a.stage == Stage::There && (all || a.problem.is_empty()));
            let users: Vec<String> = users.map(|(u, _)| u.clone()).collect();
            for user in &users {
                if let Err(e) = p.point_mail(user) {
                    panelkeel_log::error!("{user}: the MX records could not be changed: {e}");
                }
            }
            // Its own changes are in what is sent now.
            p.nodes.away.changed = false;
            users
        };
        let mut lost: BTreeSet<String> = BTreeSet::new();
        for user in users {
            let alias = self.lock().store.state.nodes.away.get(&user).map(|a| a.alias.clone()).unwrap_or_default();
            if lost.contains(&alias) {
                continue;
            }
            if let Err(e) = self.send_settings_of(&user, false) {
                let why = reason(e);
                panelkeel_log::warn!("the mail settings of {user} did not reach the other server: {why}");
                if !why.starts_with("The other server refused:") {
                    lost.insert(alias);
                }
            }
        }
    }

    /// Runs an operation, and then says whether the other server has got the change too.
    pub(crate) fn told<T>(&self, user: Option<String>, outcome: Result<T, Failure>) -> Result<T, Failure> {
        self.tell_keepers(false);
        let done = outcome?;
        let p = self.lock();
        let problem = user.and_then(|u| p.store.state.nodes.away.get(&u).map(|a| a.problem.clone()));
        match problem.filter(|why| !why.is_empty()) {
            None => Ok(done),
            Some(why) => reject(format!(
                "The change is saved, but the server that has the mail did not get it yet. It is sent again every \
                 minute. The reason: {why}"
            )),
        }
    }

    /// The account whose mail settings an operation changes, if its mail is elsewhere.
    pub(crate) fn away_account(&self, op: &AnyOp) -> Option<String> {
        if !matches!(op, AnyOp::Mail(_)) || session::only_reads(op) {
            return None;
        }
        let p = self.lock();
        if p.store.state.nodes.away.is_empty() {
            return None;
        }
        access::account_of(&p, op).filter(|u| p.store.state.nodes.away.contains_key(u))
    }

    pub(super) fn drop_old_copies(&self) {
        let gone = self.lock().store.state.nodes.gone.clone();
        for (user, alias) in gone {
            let (remote, from) = {
                let p = self.lock();
                let Some(link) = p.store.state.nodes.links.get(&alias) else { continue };
                (link.key.at(&link.host), serde_json::to_string(&p.parent()).unwrap_or_default())
            };
            match remote.call(self, "panelkeel_node_drop", &[("from", &from), ("account", &user)]) {
                Ok(_) => {
                    let done = self.lock().save(|s| s.nodes.gone.retain(|u, a| *u != user || *a != alias));
                    if let Err(e) = done {
                        panelkeel_log::error!("{}", reason(e));
                    }
                }
                Err(e) => panelkeel_log::warn!("the old mail of {user} is still on “{alias}”: {}", reason(e)),
            }
        }
    }

    /// Every minute: what did not reach another server, and what it still has to forget.
    pub fn follow_keepers(&self) {
        let _round = panelkeel_log::enter(panelkeel_log::Context::new("mail on other servers"));
        let (idle, old) = {
            let p = self.lock();
            let nodes = &p.store.state.nodes;
            let used: BTreeSet<&String> = nodes.away.values().map(|a| &a.alias).collect();
            let old =
                used.into_iter().filter(|a| nodes.links.get(*a).is_some_and(|l| l.last_check + super::FRESH < now()));
            (nodes.away.is_empty() && nodes.gone.is_empty(), old.cloned().collect::<Vec<_>>())
        };
        if idle {
            return;
        }
        for alias in old {
            // Its mail server may have another certificate now.
            if self.look_again(&alias).is_ok()
                && let Err(e) = self.lock().publish_mail()
            {
                panelkeel_log::error!("mail: the settings could not be written: {e}");
            }
        }
        self.tell_keepers(true);
        self.drop_old_copies();
    }

    /// At the start of the broker: moves that it did not finish.
    pub fn settle_mail_moves(&self) {
        let mut p = self.lock();
        let open = p.store.state.nodes.away.values().any(|a| a.stage != Stage::There);
        if !open {
            return;
        }
        let done = p.save(|s| {
            for (user, a) in std::mem::take(&mut s.nodes.away) {
                match a.stage {
                    // Here is everything still.
                    Stage::Going if a.made => drop(s.nodes.gone.insert(user, a.alias)),
                    Stage::Going | Stage::Failed => {}
                    Stage::There => drop(s.nodes.away.insert(user, a)),
                    // There is everything still.
                    Stage::Coming => {
                        let a = Away { stage: Stage::There, sent: String::new(), ..a };
                        s.nodes.away.insert(user, a);
                    }
                }
            }
        });
        if let Err(e) = done {
            panelkeel_log::error!("mail: moves between servers could not be settled: {}", reason(e));
        }
    }

    /// Without asking the other server. Its copy stays there, and is lost for this one.
    pub(super) fn abandon(&self, alias: &str, users: &[String]) -> Result<Reply, Failure> {
        let mut p = self.lock();
        for user in users {
            match p.store.state.nodes.away.get(user) {
                _ if p.moving.contains(user) => return reject(format!("The mail of {user} is moving.")),
                Some(a) if a.alias == alias => {}
                _ => return reject(format!("The mail of “{}” is not on this server.", user.escape_debug())),
            }
        }
        for user in users {
            let owner = p.mail_owner(user)?;
            let made = p.system.make_mail_folder(&owner);
            made.map_err(internal("prepare the mail folder"))?;
            p.mail_came_home(user, false)?;
        }
        Ok(Reply::Done)
    }

    // ---- what needs the messages ----

    /// Asks the server that has the messages, see `is_remote`. The access rules were asked already.
    pub(crate) fn ask_keeper(&self, caller: &Caller, op: &MailOp) -> Result<MailReply, Failure> {
        let user = kept::account_of(op).unwrap_or_default();
        let (link, from) = {
            let p = self.lock();
            match op {
                MailOp::RepairFiles { .. } => caller.need("all")?,
                _ => caller.may_use(user)?,
            }
            (p.keeper(user)?.1, p.parent())
        };
        let text = |v: serde_json::Result<String>| v.map_err(|e| internal("write the request")(e.into()));
        let (from, question) = (text(serde_json::to_string(&from))?, text(serde_json::to_string(op))?);
        let form = [("from", from.as_str()), ("account", user), ("op", question.as_str())];
        let answer: Value = link.key.at(&link.host).call(self, "panelkeel_node_ask", &form)?;
        let theirs = answer["reply"].as_str().and_then(|text| serde_json::from_str::<MailReply>(text).ok());
        let theirs = theirs.ok_or_else(strange)?;
        if !fits(op, &theirs) {
            return Err(strange());
        }
        // Both servers have a part of these.
        let own = match op {
            MailOp::EndSessions { account } => Some(MailOp::EndSessions { account: account.clone() }),
            MailOp::Held { account, address, delete } => {
                Some(MailOp::Held { account: account.clone(), address: address.clone(), delete: *delete })
            }
            _ => None,
        };
        let own = own.map(|op| mail::run(&mut self.lock(), &Caller::root(How::Local), op)).transpose()?;
        Ok(match (theirs, own) {
            (MailReply::Count(a), Some(MailReply::Count(b))) => MailReply::Count(a.saturating_add(b)),
            (theirs, _) => theirs,
        })
    }

    /// The mail folder at the other server, for a backup that is made here.
    pub(crate) fn away_folder(&self, user: &str) -> Option<Result<(Remote, Parent, String, String), Failure>> {
        let p = self.lock();
        p.store.state.nodes.keeper_of(user)?;
        let found = p.keeper(user).and_then(|(_, link)| {
            let from = p.parent();
            let (path, id) = Self::stream_path(&from, user)?;
            Ok((link.key.at(&link.host), from, path, id))
        });
        Some(found)
    }
}

impl<S: system::System> Inner<S> {
    /// Everything about the mail counts here again.
    fn mail_came_home(&mut self, user: &str, ask_to_forget: bool) -> Result<(), Failure> {
        let (away, link) = self.keeper(user)?;
        self.save(|s| {
            s.nodes.away.remove(user);
            if ask_to_forget {
                s.nodes.gone.insert(user.into(), away.alias.clone());
            }
        })?;
        let done = self.point_back(user, &away, &link.host).and_then(|()| self.publish_mail());
        done.map_err(internal("use the mail settings here"))
    }

    /// The messages of a mailbox that was deleted here.
    pub(crate) fn delete_there(&mut self, user: &str, address: &str) -> Result<(), Failure> {
        if !self.store.state.nodes.away.contains_key(user) {
            return Ok(());
        }
        self.set_away(user, |a| {
            a.deleted.insert(address.into());
        })?;
        self.mail_changed();
        Ok(())
    }
}

/// Runs while the account is still known. Its copy elsewhere goes with the next round.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let nodes = &p.store.state.nodes;
    if !nodes.away.contains_key(user) && !nodes.kept.contains_key(user) {
        return Ok(());
    }
    p.store.update(|s| {
        s.nodes.kept.remove(user);
        if let Some(a) = s.nodes.away.remove(user) {
            s.nodes.gone.insert(user.into(), a.alias);
        }
    })
}
