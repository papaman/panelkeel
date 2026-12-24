//! Accounts of other servers whose mail is here.
//!
//! Such an account is one of this server too: with a system user, its domains
//! and its mail, so that everything about mail works as for the others. It has
//! nothing else: no website, no DNS zone, no shell, and nobody can sign in to
//! it except to its mailboxes. Its settings come from the other server, whose
//! administrator has the rights of root here, and still pass every check.

use super::{is_older, strange};
use crate::mail::copy;
use crate::session::How;
use crate::store::Account;
use crate::system::MIN_UID;
use crate::{Caller, Inner, Panel, backup, domains, internal, mail, now, quota, reject, security, system, validate};
use panelkeel_proto::mail::{Op as MailOp, Reply as MailReply};
use panelkeel_proto::nodes::*;
use panelkeel_proto::profile::Role;
use panelkeel_proto::{Failure, Limit, Limits, Op as AnyOp, Secret, Suspension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

/// How long the end of a stream is remembered.
const REMEMBERED: Duration = Duration::from_secs(3600);
const MOST_STREAMS: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    from: Parent,
    pub closed: bool,
    pub addresses: BTreeSet<IpAddr>,
    keys: Vec<Key>,
}

/// Opens a mailbox for the webmail of the other server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Key {
    pub login: String,
    /// SHA-256 of the secret, which is long and random.
    pub hash: String,
    pub until: i64,
}

/// Everything about an account that its mail needs. Both servers write and read it, never people.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Record {
    pub version: String,
    /// The name that the other server uses for this one.
    pub called: String,
    pub account: String,
    pub home: String,
    /// Of the main mailbox, in the form of /etc/shadow. Empty if it cannot sign in.
    pub password: Secret,
    pub domain: String,
    pub more: BTreeSet<String>,
    pub quota_mb: Limit,
    pub email_per_hour: Limit,
    pub suspended: bool,
    pub closed: bool,
    pub addresses: BTreeSet<IpAddr>,
    pub mail: copy::Copy,
    /// Domains whose mail is signed.
    pub signed: BTreeSet<String>,
    pub keys: Vec<Key>,
    /// Mailboxes that were deleted together with their messages.
    pub deleted: BTreeSet<String>,
}

struct Waiting {
    account: String,
    id: String,
    direction: Direction,
    pipe: File,
}

/// Streams of mail folders, for `Panel::next_mail_folder`.
#[derive(Default)]
pub(crate) struct Live {
    waiting: VecDeque<Waiting>,
    receipts: BTreeMap<String, (Receipt, Instant)>,
}

/// Lines for Dovecot, beside those of this server's own webmail.
pub(crate) fn webmail_keys(state: &crate::store::State) -> String {
    let good = |k: &&Key| k.until > now();
    let lines = state.nodes.kept.iter().filter(|(u, k)| !k.closed && state.accounts.contains_key(*u));
    let keys = lines.flat_map(|(_, k)| k.keys.iter().filter(good));
    keys.map(|k| format!("{}:{{SHA256.HEX}}{}::::::\n", k.login, k.hash)).collect()
}

/// Whether the mail of this kind of question is only where the messages are.
pub(super) fn needs_messages(op: &MailOp) -> bool {
    use MailOp::*;
    matches!(
        op,
        Usage { .. }
            | Folders { .. }
            | Expunge { .. }
            | EndSessions { .. }
            | Held { .. }
            | ClearSpam { .. }
            | Archives { .. }
            | RepairFiles { .. }
    )
}

pub(super) fn account_of(op: &MailOp) -> Option<&str> {
    use MailOp::*;
    match op {
        Usage { account, .. }
        | Folders { account, .. }
        | Expunge { account, .. }
        | EndSessions { account }
        | Held { account, .. }
        | ClearSpam { account }
        | Archives { account }
        | RepairFiles { account } => Some(account),
        _ => None,
    }
}

pub(super) fn check_address(a: &IpAddr) -> bool {
    !a.is_loopback() && !a.is_unspecified() && !a.is_multicast()
}

impl<S: system::System> Inner<S> {
    fn kept_by(&self, from: &Parent, account: &str) -> Result<Option<&Kept>, Failure> {
        match self.store.state.nodes.kept.get(account) {
            Some(k) if k.from.id != from.id => reject("This account belongs to another server."),
            found => Ok(found),
        }
    }

    /// The account without its mail settings. The system user exists.
    fn kept_account(&self, record: &Record, uid: u32, created_at: i64) -> Account {
        let ip = self.store.state.shared_ip.clone();
        Account {
            domain: record.domain.clone(),
            owner: "root".into(),
            contact_email: String::new(),
            // None here: whoever changes a package of this server does not mean this account.
            package: String::new(),
            limits: Limits {
                quota_mb: record.quota_mb,
                email_per_hour: record.email_per_hour,
                shell: false,
                dedicated_ip: false,
                // What the package there allows is for the other server to say.
                email_accounts: None,
                mailbox_quota_mb: None,
                ..Limits::default()
            },
            ip,
            uid,
            home: format!("/home/{}", record.account),
            created_at,
            suspension: record.suspended.then(|| Suspension {
                reason: "Suspended on the account's own server.".into(),
                at: now(),
                locked: true,
                ftp: false,
            }),
        }
    }

    fn check_record(&self, record: &Record) -> Result<(), Failure> {
        let user = &record.account;
        validate::username(user).map_err(Failure::Rejected)?;
        if !record.password.0.is_empty() {
            mail::check_password_hash(&record.password.0).map_err(Failure::Rejected)?;
        }
        let mine = domains::names(&self.store.state, user);
        if validate::domain(&record.called).as_ref() != Ok(&record.called) {
            return Err(strange());
        }
        for d in record.more.iter().chain([&record.domain]) {
            if validate::domain(d).as_ref() != Ok(d) {
                return reject(format!("The domain “{}” is not valid.", d.escape_debug()));
            }
            if !mine.contains(d) {
                domains::may_add(self, user, d, false)?;
            }
        }
        let good = |k: &Key| k.hash.len() == 64 && k.hash.bytes().all(|b| b.is_ascii_hexdigit());
        let logins = |k: &Key| k.login == *user || record.mail.mailboxes().any(|b| *b == k.login);
        if !record.keys.iter().all(|k| good(k) && logins(k)) || !record.addresses.iter().all(check_address) {
            return Err(strange());
        }
        Ok(())
    }

    /// Everything of the record except the messages. The caller goes back to the old state if this fails.
    fn put_record(&mut self, from: &Parent, record: Record, uid: u32) -> Result<(), Failure> {
        let user = record.account.clone();
        let created_at = self.store.state.accounts.get(&user).map_or_else(now, |a| a.created_at);
        let account = self.kept_account(&record, uid, created_at);
        let (home, limit) = (account.home.clone(), account.limits.quota_mb);
        let kept =
            Kept { from: from.clone(), closed: record.closed, addresses: record.addresses, keys: record.keys.clone() };
        self.save(|s| {
            s.accounts.insert(user.clone(), account);
            domains::set_mail_domains(s, &user, &record.more);
            s.nodes.kept.insert(user.clone(), kept);
        })?;
        quota::enforce(self, uid, limit).map_err(internal("set the disk limit"))?;
        let now = self.system.stored_password(&user).map_err(internal("read the password"))?.unwrap_or_default();
        let wanted = if record.password.0.is_empty() { "!" } else { &record.password.0 };
        if now != wanted {
            self.system.set_stored_password(&user, wanted).map_err(internal("change the password"))?;
        }
        let to = backup::Move { old_user: user.clone(), user, old_home: record.home, home, ..Default::default() };
        copy::replace(self, &to, record.mail, &record.signed)
    }

    /// The names that sign in, with what a new sign-in is compared with.
    fn sign_ins(&self, user: &str) -> BTreeMap<String, String> {
        let state = &self.store.state;
        let system = |user: &str| self.system.password_field(user).ok().flatten();
        let open = |login: &String| crate::webmail::may_open(state, login, system);
        let all = mail::logins(state, user).into_iter();
        all.map(|l| (l.clone(), open(&l).map(|(_, hash)| hash).unwrap_or_default())).collect()
    }

    fn update_kept(&mut self, from: &Parent, record: Record) -> Result<(), Failure> {
        let (user, deleted) = (record.account.clone(), record.deleted.clone());
        let uid = self.account(&user)?.uid;
        let (before, sign_ins, held) = (self.store.state.clone(), self.sign_ins(&user), self.mail_of(&user).outgoing);
        let password = self.system.stored_password(&user).map_err(internal("read the password"))?;
        if let Err(e) = self.put_record(from, record, uid) {
            let back = self.store.update(|s| *s = before);
            let back = back.and_then(|()| self.system.set_stored_password(&user, &password.unwrap_or("!".into())));
            if let Err(undo) = back.and_then(|()| self.publish_mail()) {
                panelkeel_log::error!("could not go back to the old mail settings of {user}: {undo}");
            }
            return Err(e);
        }
        let now = self.sign_ins(&user);
        let ended: Vec<String> =
            sign_ins.into_iter().filter(|(l, hash)| now.get(l) != Some(hash)).map(|(l, _)| l).collect();
        if !ended.is_empty() {
            self.end_sessions(&ended)?;
        }
        if held != self.mail_of(&user).outgoing {
            self.release_held(&user)?;
        }
        let owner = self.mail_owner(&user)?;
        for address in deleted.iter().filter(|a| !now.contains_key(*a)) {
            // Only with a domain of its own the name is one of its folders.
            let Ok(address) = self.own_address(&user, address) else { continue };
            if let Some((local, domain)) = address.split_once('@') {
                let dir = format!("mail/{domain}/{local}");
                self.system.remove_mail(&owner, &dir).map_err(internal("delete the mailbox's messages"))?;
                self.forget_webmail(&user, &[address]).map_err(internal("delete the mailbox's webmail settings"))?;
            }
        }
        Ok(())
    }

    fn create_kept(&mut self, from: &Parent, record: Record) -> Result<(), Failure> {
        let user = record.account.clone();
        self.check_username(&user)?;
        let home = format!("/home/{user}");
        if !self.system.home_is_free(&home).map_err(internal("look at the new place"))? {
            return reject(format!("Something is at {home} already."));
        }
        let last = self.store.state.accounts.values().map(|a| a.uid).chain([self.store.state.last_uid]).max();
        let uid = self.system.unused_uid(last.unwrap_or(0)).map_err(internal("choose a user number"))?;
        if uid < MIN_UID {
            return reject("This server has no user number left.");
        }
        self.save(|s| {
            s.last_uid = s.last_uid.max(uid);
            s.creating = Some((user.clone(), uid));
            s.account_part.free_uids.remove(&uid);
        })?;
        let shell = security::jail::shell(self, &user, false);
        let made = self.system.create_user(&user, uid, &home, shell).map_err(internal("create the user"));
        let made = made.and_then(|()| self.put_record(from, record, uid)).and_then(|()| {
            let owner = self.mail_owner(&user)?;
            self.system.remember_answers(&owner, true).map_err(internal("prepare the mail of the account"))
        });
        if let Err(e) = made {
            // The same as after a power failure.
            if let Err(undo) = self.finish_creation() {
                panelkeel_log::error!("could not undo the creation of {user}: {undo}");
            }
            return Err(e);
        }
        self.save(|s| s.creating = None).map(drop)
    }
}

impl<S: system::System> Panel<S> {
    pub(super) fn kept(&self) -> Vec<super::Kept> {
        let p = self.lock();
        let all = p.store.state.nodes.kept.iter();
        let domain = |user: &String| p.store.state.accounts.get(user).map(|a| a.domain.clone()).unwrap_or_default();
        all.map(|(user, k)| super::Kept { account: user.clone(), domain: domain(user), host: k.from.host.clone() })
            .collect()
    }

    pub(super) fn keep(&self, from: &Parent, text: &Secret, new: bool) -> Result<Reply, Failure> {
        let record: Record = serde_json::from_str(&text.0).map_err(|_| strange())?;
        if is_older(crate::store::VERSION, &record.version) {
            return reject("This server has an older version of the panel. Update it first.");
        }
        if from.id.len() != 64 || validate::domain(&from.host).as_ref() != Ok(&from.host) {
            return Err(strange());
        }
        let mut p = self.lock();
        let state = &p.store.state;
        if p.system.mail_host().is_none() || !state.profile.on(Role::ReceiveMail) || !state.profile.on(Role::LocalMail)
        {
            return reject("This server does not keep mail.");
        }
        if !state.nodes.links.is_empty() {
            return reject("Other servers work for this one, so it cannot work for another.");
        }
        // Documented: a server works for one other.
        if state.nodes.kept.values().any(|k| k.from.id != from.id) {
            return reject("This server keeps mail for another server already.");
        }
        let there = p.kept_by(from, &record.account)?.is_some();
        match (there, new) {
            (true, true) => {
                return reject(format!(
                    "The server still has mail of {} from an earlier time. Its administrator must remove that account \
                     there first.",
                    record.account
                ));
            }
            (false, false) => {
                return reject(format!("The server does not have the mail of {} any more.", record.account));
            }
            _ => {}
        }
        p.check_record(&record)?;
        if new {
            p.certify_mail_server(&record.called)?;
        }
        let partners = p.store.state.nodes.partners();
        if new { p.create_kept(from, record) } else { p.update_kept(from, record) }?;
        if partners != p.store.state.nodes.partners() {
            crate::mailserver::start(&mut p);
        }
        Ok(Reply::Done)
    }

    pub(super) fn drop_kept(&self, from: &Parent, account: &str) -> Result<Reply, Failure> {
        let mut p = self.lock();
        if p.kept_by(from, account)?.is_some() {
            let op = AnyOp::RemoveAccount { user: account.into(), keep_dns: false };
            p.run(Caller::root(How::Local), op)?;
            crate::mailserver::start(&mut p);
        }
        Ok(Reply::Done)
    }

    pub(super) fn answer_about_mail(&self, from: &Parent, account: &str, op: MailOp) -> Result<Reply, Failure> {
        if !needs_messages(&op) || account_of(&op) != Some(account) {
            return Err(Failure::AccessDenied);
        }
        let mut p = self.lock();
        if p.kept_by(from, account)?.is_none() {
            return reject("The server does not have the mail of this account.");
        }
        let reply: MailReply = mail::run(&mut p, &Caller::root(How::Local), op)?;
        Ok(Reply::Mail(Box::new(reply)))
    }

    // ---- the messages ----

    /// The end of a pipe. The work begins when its turn comes.
    pub(crate) fn open_mail_folder(&self, caller: &Caller, op: AnyOp) -> Result<File, Failure> {
        crate::session::gate(caller, &op)?;
        crate::access::check(&self.lock(), caller, &op)?;
        caller.need("all")?;
        let AnyOp::Nodes(Op::Stream { from, account, id, direction }) = op else { return Err(Failure::AccessDenied) };
        if !(16..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return reject("The number of the stream must have 16 to 64 letters and digits.");
        }
        let (reader, writer) = io::pipe().map_err(internal("open a pipe"))?;
        let (reader, writer) = (File::from(OwnedFd::from(reader)), File::from(OwnedFd::from(writer)));
        let (ours, theirs) = match direction {
            Direction::There => (reader, writer),
            Direction::Back => (writer, reader),
        };
        let mut p = self.lock();
        match p.kept_by(&from, &account)? {
            // Otherwise somebody could add mail that is then lost.
            Some(k) if !k.closed && direction == Direction::There => {
                return reject("The mail of this account is in use.");
            }
            Some(_) => {}
            None => return reject("The server does not have the mail of this account."),
        }
        let live = &mut p.nodes.kept;
        live.receipts.retain(|_, (r, at)| !r.ended || at.elapsed() < REMEMBERED);
        if live.receipts.contains_key(&id) {
            return reject("This number was used already.");
        }
        if live.waiting.len() >= MOST_STREAMS {
            return reject("Too many mail folders wait. Try again later.");
        }
        live.receipts.insert(id.clone(), (Receipt::default(), Instant::now()));
        live.waiting.push_back(Waiting { account, id, direction, pipe: ours });
        drop(p);
        self.bell.notify_all();
        Ok(theirs)
    }

    /// Moves the next mail folder that waits. Runs in threads of its own.
    pub fn next_mail_folder(&self, patience: Duration) {
        let (next, tools, owner, seconds, closed) = {
            let mut p = self.lock();
            if p.nodes.kept.waiting.is_empty() {
                p = self.bell.wait_timeout(p, patience).unwrap_or_else(|e| e.into_inner()).0;
            }
            let Some(next) = p.nodes.kept.waiting.pop_front() else { return };
            let owner = p.mail_owner(&next.account);
            let closed = p.store.state.nodes.kept.get(&next.account).is_some_and(|k| k.closed);
            (next, p.system.backup_tools(), owner, p.longest_copy(), closed)
        };
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("mail folder for another server"));
        let Waiting { account, id, direction, pipe } = next;
        let work = || {
            let owner = owner?;
            match direction {
                Direction::There => backup::take_folder(&*tools, &owner, seconds, pipe),
                Direction::Back => backup::send_folder(&*tools, &owner, seconds, pipe, closed),
            }
        };
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let receipt = done.unwrap_or_else(|_| reject("The server made a mistake.")).unwrap_or_else(|e| {
            let problem = super::away::reason(e);
            panelkeel_log::warn!("the mail folder of {account} was not moved: {problem}");
            Receipt { ended: true, problem, ..Receipt::default() }
        });
        self.lock().nodes.kept.receipts.insert(id, (receipt, Instant::now()));
    }

    pub(super) fn receipt(&self, _: &Parent, id: &str) -> Result<Reply, Failure> {
        match self.lock().nodes.kept.receipts.get(id) {
            Some((r, _)) => Ok(Reply::Receipt(r.clone())),
            None => reject("The server knows no stream with this number."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FakeSystem;
    use crate::store::Store;
    use panelkeel_proto::{Auth, Outcome, Request};
    use serde_json::{Value, json};

    const HASH: &str =
        "$6$abcdefgh$D7W7qyozKBT.t6FD3DVYHvADbIO0eSyI4.p20LaEUjro8PqTGYYo/EQcuNjhFbzo9Yg5ir1KIEqFY/yJpgFph0";

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        for user in ["alice", "eve"] {
            let op = AnyOp::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: None,
                contact_email: String::new(),
                package: "default".into(),
            };
            root(&p, op).unwrap();
        }
        (p, dir)
    }

    fn root(p: &Panel<FakeSystem>, op: AnyOp) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn parent(letter: &str) -> Parent {
        Parent { id: letter.repeat(64), host: "one.example.net".into() }
    }

    fn record() -> Value {
        json!({
            "version": crate::store::VERSION, "called": "two.example.net", "account": "bob", "home": "/home/bob",
            "domain": "bob.example",
            "mail": { "account": { "boxes": { "info@bob.example": { "hash": HASH } } }, "dkim": {} },
        })
    }

    fn keep(p: &Panel<FakeSystem>, from: Parent, record: &Value, new: bool) -> Outcome {
        root(p, AnyOp::Nodes(Op::Keep { from, record: Secret(record.to_string()), new }))
    }

    #[test]
    fn a_record_is_checked_like_a_strangers() {
        let (p, _dir) = panel();
        let before = serde_json::to_value(&p.lock().store.state).unwrap();
        let wrong = [
            ("/account", json!("alice")),
            ("/account", json!("root")),
            ("/account", json!("../bob")),
            ("/domain", json!("alice.example")),
            ("/domain", json!("a/../b")),
            ("/more", json!(["eve.example"])),
            ("/more", json!(["x.alice.example"])),
            ("/called", json!("two.example.net\nx")),
            ("/version", json!("99.0.0")),
            ("/password", json!("x:0:0")),
            ("/password", json!("$6$a\nroot:x")),
            ("/addresses", json!(["127.0.0.1"])),
            ("/keys", json!([{ "login": "info@alice.example", "hash": "a".repeat(64), "until": i64::MAX }])),
            ("/keys", json!([{ "login": "bob", "hash": "x\ny", "until": i64::MAX }])),
            ("/mail/account/boxes", json!({ "info@alice.example": { "hash": HASH } })),
            ("/mail/account/boxes", json!({ "info@bob.example": { "hash": "x:::/:" } })),
            ("/mail/dkim", json!({ "alice.example": "x" })),
            ("/mail/dkim", json!({ "bob.example": "x" })),
        ];
        for (at, value) in wrong {
            let mut bad = record();
            match bad.pointer_mut(at) {
                Some(place) => *place = value.clone(),
                None => bad[at.trim_start_matches('/')] = value.clone(),
            }
            assert!(keep(&p, parent("f"), &bad, true).is_err(), "{at}: {value}");
            let state = serde_json::to_value(&p.lock().store.state).unwrap();
            for part in ["accounts", "mail", "nodes", "creating"] {
                assert_eq!(state[part], before[part], "{at}: {value} left something in “{part}”");
            }
        }
        for from in [Parent { id: "f".into(), ..parent("f") }, Parent { host: "a b".into(), ..parent("f") }] {
            assert!(keep(&p, from, &record(), true).is_err());
        }
        keep(&p, parent("f"), &record(), true).unwrap();
    }

    #[test]
    fn a_change_that_is_refused_leaves_the_old_settings() {
        let (p, _dir) = panel();
        assert!(keep(&p, parent("f"), &record(), false).is_err(), "it is not here yet");
        keep(&p, parent("f"), &record(), true).unwrap();
        assert!(keep(&p, parent("f"), &record(), true).is_err(), "it is here already");
        let before = serde_json::to_value(&p.lock().store.state.mail.accounts["bob"]).unwrap();
        let mut bad = record();
        bad["mail"]["account"]["boxes"]["x@alice.example"] = json!({ "hash": HASH });
        assert!(keep(&p, parent("f"), &bad, false).is_err());
        assert_eq!(serde_json::to_value(&p.lock().store.state.mail.accounts["bob"]).unwrap(), before);

        // It works for one server only.
        assert!(keep(&p, parent("e"), &record(), false).is_err());
        let mut other = record();
        (other["account"], other["domain"]) = (json!("carl"), json!("carl.example"));
        other["mail"]["account"]["boxes"] = json!({});
        assert!(keep(&p, parent("e"), &other, true).is_err());
        let drop = |from, account: &str| root(&p, AnyOp::Nodes(Op::Drop { from, account: account.into() }));
        assert!(drop(parent("e"), "bob").is_err());
        assert!(drop(parent("f"), "alice").is_err() || p.lock().store.state.accounts.contains_key("alice"));
        drop(parent("f"), "bob").unwrap();
        let p = p.lock();
        assert!(!p.store.state.accounts.contains_key("bob") && p.store.state.nodes.kept.is_empty());
    }

    #[test]
    fn a_folder_is_only_written_while_it_is_closed() {
        let (p, _dir) = panel();
        keep(&p, parent("f"), &record(), true).unwrap();
        let caller = Caller::root(crate::session::How::Local);
        let open = |from, account: &str, id: &str, direction| {
            let op = Op::Stream { from, account: account.into(), id: id.into(), direction };
            p.open_mail_folder(&caller, AnyOp::Nodes(op))
        };
        let id = "a".repeat(32);
        assert!(open(parent("f"), "bob", &id, Direction::There).is_err());
        assert!(open(parent("e"), "bob", &id, Direction::Back).is_err());
        assert!(open(parent("f"), "alice", &id, Direction::Back).is_err());
        assert!(open(parent("f"), "bob", "../x", Direction::Back).is_err());
        open(parent("f"), "bob", &id, Direction::Back).unwrap();
        assert!(open(parent("f"), "bob", &id, Direction::Back).is_err(), "each number counts once");
        let mut closed = record();
        closed["closed"] = json!(true);
        keep(&p, parent("f"), &closed, false).unwrap();
        open(parent("f"), "bob", &"b".repeat(32), Direction::There).unwrap();
    }
}
