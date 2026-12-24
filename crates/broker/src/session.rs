//! Rules and system changes for sign-in, sessions and single sign-on.
//!
//! Sessions live in memory only: a restart of the broker signs everyone out,
//! and nothing about them reaches the disk.

use crate::access::{self, Reach};
use crate::security::{guard, strength, twofactor};
use crate::settings::{Key, KeyKind, Values};
use crate::{
    Caller, FakeSystem, Inner, Panel, dav, external, hash, hooks, internal, now, people, random_text, reject,
    resellers, store, system, validate, webmail,
};
use panelkeel_proto::external::Op as External;
use panelkeel_proto::files::dav::Act;
use panelkeel_proto::integration::Op as Integration;
use panelkeel_proto::keyring::Work as KeyWork;
use panelkeel_proto::security::{self, Service as Guarded, StrengthOp, TwoFactorOp, Use, WafOp};
use panelkeel_proto::settings::ForWeb;
use panelkeel_proto::{
    Auth, Failure, Op as AnyOp, Outcome, Request, Secret, accounts, backup, calendars, cron, db, dns, domains,
    features, ftp, leech, lookup, mail, mailbox, people as people_ops, personal, pg, plugins, protection, quota,
    resellers as reseller, session::*, ssl, stats, transfer, web, webapps, webdisk,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// Documented for sessions that `create_user_session` makes. Used for all.
const IDLE: i64 = 15 * 60;
const LONGEST: i64 = 12 * 60 * 60;
const SESSIONS_PER_USER: usize = 50;

/// What a session does when its cookie comes from another address than the one it began at.
const COOKIE_ADDRESS: Key =
    Key::main("cookieipvalidation", KeyKind::Choice(&["strict", "loose", "disabled"]), "strict", "sign-in");
/// Who may open an account without its password.
const MAY_OPEN: Key =
    Key::main("account_login_access", KeyKind::Choice(&["owner_root", "owner", "user"]), "owner_root", "sign-in");
const LOG_SIGN_INS: Key = Key::main("log_successful_logins", KeyKind::Flag, "0", "sign-in");
const AUTOCOMPLETE: Key = Key::main("allow_login_autocomplete", KeyKind::Flag, "1", "sign-in");
const AFTER_SIGN_OUT: Key = Key::main("logout_redirect_url", KeyKind::Text(sign_out_address), "", "sign-in");
const UPLOAD: Key = Key::main("file_upload_max_bytes", KeyKind::NumberOr(1, 10_240, "undef"), "undef", "uploads");
pub const SETTINGS: &[Key] = &[COOKIE_ADDRESS, MAY_OPEN, LOG_SIGN_INS, AUTOCOMPLETE, AFTER_SIGN_OUT, UPLOAD];

fn sign_out_address(text: &str) -> Result<String, String> {
    if !text.is_empty() {
        crate::domains::web_address(text).map_err(|e| match e {
            Failure::Rejected(why) => why,
            _ => "This is not an address.".into(),
        })?;
    }
    Ok(text.into())
}

pub(crate) fn for_web(v: &Values) -> ForWeb {
    ForWeb {
        autocomplete: v.flag(&AUTOCOMPLETE),
        after_sign_out: v.text(&AFTER_SIGN_OUT).into(),
        // Megabytes, as documented, although the name speaks of bytes.
        upload_mb: v.maybe(&UPLOAD),
    }
}

/// Whether a request from `now` may use a session that began at `began`.
fn from_there(v: &Values, began: Option<IpAddr>, now: IpAddr) -> bool {
    let now = guard::source(now);
    match (v.text(&COOKIE_ADDRESS), began, now) {
        ("disabled", ..) => true,
        ("loose", Some(IpAddr::V4(a)), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()) >> 8 == 0,
        // Undocumented for IPv6: the part that a provider gives to one customer.
        ("loose", Some(IpAddr::V6(a)), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()) >> 80 == 0,
        (_, began, now) => began == Some(now),
    }
}
const TOKENS_PER_USER: usize = 100;

/// Every refused password takes this long, so that the time tells nothing.
pub(crate) const REFUSAL_TIME: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 200 });

/// The hash of a random password that was not kept, for users that cannot sign in.
pub(crate) const NOBODY: &str =
    "$6$nobodyknowsthis$gk8Y6kZ/oICbdlKqb9BiMi7qzfqphkUj8yBBvYTNdJvJC6emiUV7QQT5x8SCkKijPkzdNBypO9INZRvryso2e0";

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// API tokens of accounts: user, then token name.
    tokens: BTreeMap<String, BTreeMap<String, AccountToken>>,
    /// A hash like in /etc/shadow. Once it is set, root signs in here with this
    /// password only, and the one of the system stops working.
    pub(crate) root_password: Option<Secret>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountToken {
    hash: String,
    created_at: i64,
    expires_at: Option<i64>,
    read_only: bool,
    /// The team user who made it. It gives what their roles give at the time of use.
    #[serde(default)]
    member: Option<String>,
    /// Made by a program of the account, so it gives no more than such a program.
    #[serde(default)]
    program: bool,
}

impl AccountToken {
    /// Whether the caller may see and change it. The owner of the account may do that with all.
    fn belongs_to(&self, caller: &Caller) -> bool {
        caller.member.as_ref().is_none_or(|m| self.member.as_ref() == Some(&m.login))
    }
}

/// What this part does to the operating system.
pub trait System {
    /// The password field of the user, or nothing if there is no such user or
    /// the login has expired.
    fn password_field(&self, user: &str) -> io::Result<Option<String>>;
    fn group_id(&self, user: &str) -> io::Result<u32>;
}

/// One line of a file like /etc/passwd, split at the colons.
pub(crate) fn entry(path: &str, user: &str) -> io::Result<Option<Vec<String>>> {
    let text = fs::read(path)?;
    let text = String::from_utf8_lossy(&text);
    let line = text.lines().find(|l| l.split(':').next() == Some(user));
    Ok(line.map(|l| l.split(':').map(str::to_owned).collect()))
}

fn password_field(entry: &[String], today: i64) -> Option<String> {
    let expired = entry.get(7).and_then(|d| d.parse::<i64>().ok()).is_some_and(|day| day <= today);
    if expired { None } else { entry.get(1).cloned() }
}

impl System for system::Linux {
    fn password_field(&self, user: &str) -> io::Result<Option<String>> {
        Ok(entry("/etc/shadow", user)?.and_then(|e| password_field(&e, now() / 86400)))
    }

    fn group_id(&self, user: &str) -> io::Result<u32> {
        let found = entry("/etc/passwd", user)?.and_then(|e| e.get(3)?.parse().ok());
        found.ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// Root has no password unless a test sets one.
    pub root_password: Option<String>,
}

impl System for FakeSystem {
    fn password_field(&self, user: &str) -> io::Result<Option<String>> {
        use sha_crypt::{Algorithm, CustomizedPasswordHasher, Params, ShaCrypt};
        let hash = |p: &str| {
            let params = Params::new(1000).map_err(io::Error::other)?;
            let hash = ShaCrypt::new(Algorithm::Sha512Crypt, params).hash_password_with_params(
                p.as_bytes(),
                b"fixed salt",
                params,
            );
            hash.map(|h| h.to_string()).map_err(io::Error::other)
        };
        Ok(match (user, self.users.get(user)) {
            ("root", _) => Some(self.session.root_password.as_deref().map_or(Ok("*".into()), hash)?),
            (_, Some((password, _, locked))) => Some(format!("{}{}", if *locked { "!" } else { "" }, hash(password)?)),
            _ => None,
        })
    }

    fn group_id(&self, _: &str) -> io::Result<u32> {
        Ok(1001)
    }
}

/// How a caller proved who they are.
pub(crate) enum How {
    /// A process on this server, identified by the kernel.
    Local,
    Token,
    ReadOnlyToken,
    Password(Service, IpAddr),
    /// The right password, then the right code. Good for one sign-in. `true` if another provider took the
    /// place of the password.
    Code(Service, IpAddr, bool),
    /// Another provider confirmed who this is. Good for one sign-in.
    External(Service, IpAddr),
    /// A single-use address, which is used up by now.
    Address(Session, IpAddr),
    /// The key of the open session.
    Session(String),
    /// The same for the webmail of a mailbox, which is good for nothing else.
    Mailbox(String),
    /// A login of the web disk or of calendars, and the only folder that it opens.
    Dav(dav::Access),
    /// Nobody yet. Good only for a link from a message, and for what the web server itself asks.
    Nobody,
    /// The secret address of a dynamic name, which only moves that name.
    WebCall(Secret, IpAddr),
}

impl Caller {
    pub(crate) fn root(how: How) -> Self {
        Self {
            user: "root".into(),
            acls: ["all".to_owned()].into(),
            how,
            reach: Reach::Everything,
            member: None,
            mailbox: None,
            program: false,
        }
    }

    pub(crate) fn account(user: &str, how: How) -> Self {
        Self {
            user: user.into(),
            acls: Default::default(),
            how,
            reach: Reach::Own,
            member: None,
            mailbox: None,
            program: false,
        }
    }

    /// The account's own user, or the team user with this name. Nothing for one who may not sign in.
    fn customer(state: &store::State, login: &str, how: How) -> Option<Self> {
        if !login.contains('@') {
            return Some(Self::account(login, how));
        }
        let (account, member) = people::may_sign_in(state, login)?;
        Some(Self { member: Some(member), ..Self::account(account, how) })
    }

    /// The name that signed in: the account's, a team user's, or a mailbox's.
    pub(crate) fn name(&self) -> &str {
        if let Some(login) = &self.mailbox {
            return login;
        }
        self.member.as_ref().map_or(&self.user, |m| &m.login)
    }

    fn of_service(state: &store::State, user: &str, service: Service, how: How) -> Option<Self> {
        match service {
            Service::Admin => resellers::caller(state, user, None, how),
            Service::Customer => Self::customer(state, user, how),
            // Not an account, even where a mailbox has the name of one: see `access::mailbox`.
            Service::Mail => {
                let owner = crate::mail::owner_of(state, user)?;
                Some(Self { mailbox: Some(user.into()), ..Self::account(&owner, how) })
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Session {
    /// The account that it belongs to and ends with.
    user: String,
    /// The name that signed in: the same, or a mailbox.
    login: String,
    service: Service,
    security_token: String,
    /// A hash of the user's password field. A change of the password by any
    /// means, also outside the panel, ends the session.
    stamp: String,
    ip: Option<IpAddr>,
    opened: i64,
    last_active: i64,
    by_operator: bool,
    /// Another provider confirmed who this is, and nobody gave the password.
    external: bool,
}

impl Session {
    fn alive(&self) -> bool {
        now() < self.last_active + IDLE && now() < self.opened + LONGEST
    }
}

/// Everything that a restart forgets. Keys are hashes of the secrets.
#[derive(Default)]
pub struct Live {
    addresses: HashMap<String, Session>,
    open: HashMap<String, Session>,
    pub(crate) guard: guard::Live,
    pub(crate) two_factor: twofactor::Live,
    pub(crate) webmail: webmail::Keys,
    pub(crate) dav: dav::Live,
    pub(crate) external: external::Live,
    /// Questions to programs that links lead to.
    pub(crate) integration: usize,
}

impl Live {
    /// Where an open session came from. Of an IPv6 address only its network is known.
    pub(crate) fn place(&self, key: &str) -> Option<IpAddr> {
        self.open.get(key).and_then(|s| s.ip)
    }

    /// When this session of the service began and whose it is, if somebody gave the password for it.
    pub(crate) fn by_own_password(&self, key: &str, service: Service) -> Option<(i64, String)> {
        let session = self.open.get(key).filter(|s| s.service == service && !s.by_operator && !s.external);
        session.map(|s| (s.opened, s.login.clone()))
    }

    fn end_all(&mut self, user: &str) {
        self.addresses.retain(|_, s| s.user != user);
        self.open.retain(|_, s| s.user != user);
    }

    /// The open sessions of the account's owner, without those of mailboxes and team users: their logins name a domain.
    pub(crate) fn of_owner(&self, user: &str) -> Vec<(String, Session)> {
        let own = |s: &Session| s.user == user && s.login == user && s.service != Service::Mail;
        self.open.iter().filter(|(_, s)| own(s)).map(|(k, s)| (k.clone(), s.clone())).collect()
    }

    /// Goes on with sessions that ended for a moment only.
    pub(crate) fn go_on(&mut self, sessions: Vec<(String, Session)>) {
        self.open.extend(sessions);
    }

    /// The same for one team user.
    pub(crate) fn end_member(&mut self, login: &str) {
        let stays = |s: &Session| s.service == Service::Mail || s.login != login;
        self.addresses.retain(|_, s| stays(s));
        self.open.retain(|_, s| stays(s));
    }

    /// Ends the webmail sessions of these mailboxes. True if their secrets must leave Dovecot's file.
    pub(crate) fn end_mail(&mut self, logins: &[String]) -> bool {
        let stays = |s: &Session| s.service != Service::Mail || !logins.contains(&s.login);
        self.addresses.retain(|_, s| stays(s));
        self.open.retain(|_, s| stays(s));
        let before = self.webmail.len();
        self.webmail.retain(|login, _| !logins.contains(login));
        self.webmail.len() != before
    }
}

/// Stores a new session or address and returns its name.
fn add(to: &mut HashMap<String, Session>, session: Session) -> Result<String, Failure> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let random = random_text(64, LETTERS).map_err(internal("generate a session"))?;
    // A mailbox's session has the mailbox's name. A team user's has the account's, which the web service looks for.
    let name = if session.service == Service::Mail { &session.login } else { &session.user };
    let id = format!("{name}:{random}");
    to.retain(|_, s| s.alive());
    if to.values().filter(|s| s.login == session.login).count() >= SESSIONS_PER_USER {
        let oldest = to.iter().filter(|(_, s)| s.login == session.login).min_by_key(|(_, s)| s.last_active);
        if let Some(key) = oldest.map(|(k, _)| k.clone()) {
            to.remove(&key);
        }
    }
    to.insert(hash(&id), session);
    Ok(id)
}

fn new_security_token() -> Result<String, Failure> {
    let digits = random_text(10, b"0123456789").map_err(internal("generate a security token"))?;
    Ok(format!("cpsess{digits}"))
}

/// A password that matched, and the password field it matched.
#[derive(Clone)]
pub(crate) struct Verified(String);

impl Verified {
    pub(crate) fn field(self) -> String {
        self.0
    }

    /// For `dav`, which compares other passwords.
    pub(crate) fn new(proof: String) -> Self {
        Self(proof)
    }
}

pub(crate) fn password_fits(password: &str, field: &str) -> bool {
    // The time grows with the length of the password, and none is longer.
    if password.len() > 256 {
        return false;
    }
    // Both compare in constant time.
    if field.starts_with("$y$") {
        use yescrypt::PasswordVerifier;
        yescrypt::Yescrypt::default().verify_password(password.as_bytes(), field).is_ok()
    } else {
        use sha_crypt::PasswordVerifier;
        sha_crypt::ShaCrypt::default().verify_password(password.as_bytes(), field).is_ok()
    }
}

impl<S: system::System> Panel<S> {
    /// Checks a password without holding up other requests.
    pub(crate) fn check_password(&self, auth: &Auth) -> Result<Option<Verified>, Failure> {
        if let Auth::Dav { user, proof, service, ip } = auth {
            return self.check_dav(user, proof, *service, *ip).map(Some);
        }
        let Auth::Password { user, password, service, ip } = auth else { return Ok(None) };
        let started = Instant::now();
        let (blocked, field) = {
            let mut inner = self.lock();
            // Counts as a failure from now on, so that many at once do not get around the limits.
            let may_try = guard::begin(&mut inner, Guarded::Panel, user, *ip, password);
            // The same answer as to a wrong password: strangers learn nothing about this limit.
            let limited = user == "root" && *service == Service::Admin;
            let far = limited && !inner.store.state.protection.hardening.root_may_come_from(*ip);
            if far {
                panelkeel_log::warn!("root may not sign in from {ip}, so this password was not checked");
            }
            (!may_try, inner.sign_in_field(user, *service).filter(|_| !far))
        };
        // Strangers learn nothing about which users exist: the answer is the
        // same, and so is the work.
        let fits = !blocked && password_fits(password, field.as_deref().unwrap_or(NOBODY));
        if let (true, Some(field)) = (fits, field) {
            return Ok(Some(Verified(field)));
        }
        if blocked {
            // Without the name: some people type their password there.
            panelkeel_log::warn!("too many wrong passwords from {ip} or for this name, so this one was not checked");
        }
        std::thread::sleep(REFUSAL_TIME.saturating_sub(started.elapsed()));
        Err(Failure::AccessDenied)
    }

    /// Handles a question of the program that watches sign-ins to other
    /// services. The kernel must say that the peer is root or its own user.
    pub fn handle_guard(&self, request: Request) -> Outcome {
        if !matches!(request.auth, Auth::LoginGuard) {
            return Err(Failure::AccessDenied);
        }
        guard::from_service(&mut self.lock(), request)
    }

    /// Handles a request from a local user. `uid` must come from the kernel.
    pub fn handle_local_user(&self, request: Request, uid: u32) -> Outcome {
        if !matches!(request.auth, Auth::LocalUser) {
            return Err(Failure::AccessDenied);
        }
        if let AnyOp::Transfer(_) = request.op {
            // Both servers are asked from outside.
            return Err(Failure::AccessDenied);
        }
        let (reply, file) = self.run_with_file(&request.auth, request.op, |inner| {
            let accounts = &inner.store.state.accounts;
            let found = accounts.iter().find(|(_, a)| a.uid == uid && uid >= system::MIN_UID && a.suspension.is_none());
            let caller = found.map(|(user, _)| Caller::account(user, How::Local));
            caller.map(|c| Caller { program: true, ..c }).ok_or(Failure::AccessDenied)
        })?;
        match file {
            None => Ok(reply),
            // Customers have these files, or the commands to make them, where they are now.
            Some(_) => reject("Downloads are for the browser."),
        }
    }

    /// The only way to the operations of `asks_password`: the password is
    /// checked without the lock, under the same limits as a sign-in, so that an
    /// open session does not help to guess it.
    pub(crate) fn with_password(&self, caller: &Caller, auth: &Auth, op: AnyOp) -> Outcome {
        gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        let from = auth.ip().unwrap_or(Ipv4Addr::LOCALHOST.into());
        let (user, old, new) = match op {
            AnyOp::Session(Op::ChangePassword { user, old, new }) => (user, old, new),
            AnyOp::Session(Op::CreateMailAddress { account, login, password: Some(password), ip, security_token }) => {
                let login = self.lock().whose_mailbox(caller, account.as_deref(), &login)?.1;
                let sign_in = Auth::Password { user: login, password: password.0, service: Service::Mail, ip: from };
                let wrong = "The password of the mailbox is not right. After too many attempts, wait 15 minutes.";
                let verified = self.check_password(&sign_in).map_err(|_| Failure::Rejected(wrong.into()))?;
                let mut inner = self.lock();
                let Auth::Password { user: login, .. } = sign_in else { return Err(Failure::AccessDenied) };
                if verified.map(|v| v.0) != inner.sign_in_field(&login, Service::Mail) {
                    return reject(wrong);
                }
                guard::succeeded(&mut inner, Guarded::Panel, &login, from);
                inner.still_reaches(caller)?;
                return inner
                    .mail_address(caller, account, login, ip, security_token)
                    .map(panelkeel_proto::Reply::Session);
            }
            AnyOp::WebDisk(webdisk::Op::Digest { account, login, password: Some(password), on }) => {
                caller.may_use(&account)?;
                let mut inner = self.confirmed(caller, &account, Secret(password.0.clone()), from)?;
                let op = webdisk::Op::Digest { account, login, password: Some(password), on };
                return crate::webdisk::run(&mut inner, caller, op).map(panelkeel_proto::Reply::WebDisk);
            }
            AnyOp::Mailbox(op) => return self.mailbox_with_password(caller, op, from),
            AnyOp::WebDisk(_) => return reject("Digest sign-in needs the account's password."),
            AnyOp::Personal(personal::Op::SetContacts { account, password, old, new }) => {
                caller.may_use(&account)?;
                self.lock().account(&account)?;
                let mut inner = self.confirmed(caller, &account, password, from)?;
                return inner.set_contacts(&account, &old, &new).map(panelkeel_proto::Reply::Personal);
            }
            _ => return Err(Failure::AccessDenied),
        };
        caller.may_use(&user)?;
        self.lock().account(&user)?;
        // First, so that a new password that cannot be used costs no attempt.
        validate::password(&new.0).map_err(Failure::Rejected)?;
        if new.0 == old.0 && self.lock().store.state.account_part.must_change.contains(&user) {
            return reject("Choose a password that is different from the old one.");
        }
        strength::require(&self.lock(), Use::Passwd, &new.0)?;
        // A team user has a password of their own.
        let login = caller.name().to_owned();
        let login = if caller.member.is_some() { login } else { user.clone() };
        let current = Auth::Password { user: login.clone(), password: old.0, service: Service::Customer, ip: from };
        let wrong = "The current password is not right. After too many attempts, wait 15 minutes.";
        let verified = self.check_password(&current).map_err(|_| Failure::Rejected(wrong.into()))?;
        let hooked = match caller.member {
            None => hooks::of_password(&self.lock(), &user, &new),
            // Documented only for the passwords of accounts.
            Some(_) => Default::default(),
        };
        hooked.before(&*self.runner)?;
        let mut inner = self.lock();
        guard::succeeded(&mut inner, Guarded::Panel, &login, from);
        // It may have changed during the check.
        if verified.map(|v| v.0) != inner.sign_in_field(&login, Service::Customer) {
            return reject(wrong);
        }
        if caller.member.is_some() {
            people::set_password(&mut inner, &user, &login, &new, &Default::default())?;
            inner.live.end_member(&login);
            return Ok(panelkeel_proto::Reply::Done);
        }
        // So may what a reseller may do.
        inner.still_reaches(caller)?;
        let outcome = inner.set_password(&user, &new);
        drop(inner);
        hooked.after(&*self.runner, &outcome);
        outcome
    }
}

impl<S: system::System> Panel<S> {
    /// The state, once the account's password was right.
    fn confirmed(
        &self,
        caller: &Caller,
        user: &str,
        password: Secret,
        from: IpAddr,
    ) -> Result<std::sync::MutexGuard<'_, Inner<S>>, Failure> {
        let wrong = "The password of the account is not right. After too many attempts, wait 15 minutes.";
        let sign_in = Auth::Password { user: user.into(), password: password.0, service: Service::Customer, ip: from };
        let verified = self.check_password(&sign_in).map_err(|_| Failure::Rejected(wrong.into()))?;
        let mut inner = self.lock();
        guard::succeeded(&mut inner, Guarded::Panel, user, from);
        // Both may have changed during the check.
        if verified.map(|v| v.0) != inner.sign_in_field(user, Service::Customer) {
            return reject(wrong);
        }
        inner.still_reaches(caller)?;
        Ok(inner)
    }
}

/// Operations with a password to check, which takes longer than the lock may be held.
pub(crate) fn asks_password(op: &AnyOp) -> bool {
    matches!(
        op,
        AnyOp::Session(Op::ChangePassword { .. } | Op::CreateMailAddress { password: Some(_), .. })
            | AnyOp::Personal(personal::Op::SetContacts { .. })
            | AnyOp::Mailbox(
                mailbox::Op::ChangePassword { .. } | mailbox::Op::SetContacts { .. } | mailbox::Op::SetFactor { .. }
            )
    ) || matches!(op, AnyOp::WebDisk(webdisk::Op::Digest { account, login, on: true, .. }) if account == login)
}

impl<S: system::System> Inner<S> {
    /// What a reseller may do can change while a password is checked.
    fn still_reaches(&self, caller: &Caller) -> Result<(), Failure> {
        let now = || resellers::reach(&self.store.state, &caller.user);
        if caller.reach != Reach::Own && now().as_ref() != Some(&caller.reach) {
            return reject("Your accounts changed in the meantime. Try again.");
        }
        Ok(())
    }

    /// The account that has this mailbox or main mailbox.
    pub(crate) fn mailbox_owner(&self, login: &str) -> Option<String> {
        crate::mail::owner_of(&self.store.state, &login.to_ascii_lowercase())
    }

    /// The account and the name of a mailbox that the caller may open.
    fn whose_mailbox(&self, caller: &Caller, account: Option<&str>, login: &str) -> Result<(String, String), Failure> {
        let login = login.to_ascii_lowercase();
        let owner = match account {
            Some(account) => {
                caller.may_use(account)?;
                self.account(account)?;
                self.own_mailbox(account, &login)?;
                account.to_owned()
            }
            None => {
                caller.need("create-user-session")?;
                match self.mailbox_owner(&login) {
                    Some(owner) => owner,
                    None => return reject("There is no such mailbox."),
                }
            }
        };
        Ok((owner, login))
    }

    fn mail_address(
        &mut self,
        caller: &Caller,
        account: Option<String>,
        login: String,
        ip: Option<IpAddr>,
        security_token: Option<Secret>,
    ) -> Result<Reply, Failure> {
        let (user, login) = self.whose_mailbox(caller, account.as_deref(), &login)?;
        if self.system.mail_host().is_none() || !self.system.has_webmail() {
            return reject("Webmail is not installed on this server.");
        }
        if self.account(&user)?.suspension.is_some() {
            return reject("The account is suspended.");
        }
        self.new_address(user, login, Service::Mail, ip, security_token)
    }

    fn new_address(
        &mut self,
        user: String,
        login: String,
        service: Service,
        ip: Option<IpAddr>,
        security_token: Option<Secret>,
    ) -> Result<Reply, Failure> {
        let security_token = match security_token {
            Some(t) if is_security_token(&t.0) => t.0,
            Some(_) => return reject("The security token must be “cpsess” and 10 digits."),
            None => new_security_token()?,
        };
        let Some(field) = self.sign_in_field(&login, service) else {
            return reject("This user cannot sign in on the server.");
        };
        let session = Session {
            user,
            login,
            service,
            security_token: security_token.clone(),
            stamp: hash(&field),
            ip: ip.map(guard::source),
            opened: now(),
            last_active: now(),
            by_operator: true,
            external: false,
        };
        let expires_at = session.opened + IDLE;
        let id = add(&mut self.live.addresses, session)?;
        Ok(Reply::Session { id: Secret(id), security_token: Secret(security_token), expires_at })
    }

    /// The password field of a user who may sign in to this service.
    pub(crate) fn sign_in_field(&self, user: &str, service: Service) -> Option<String> {
        let allowed = match service {
            Service::Mail => {
                let system = |user: &str| self.system.password_field(user).ok().flatten();
                return webmail::may_open(&self.store.state, user, system).map(|(_, field)| field);
            }
            Service::Admin => user == "root" || resellers::is_active(&self.store.state, user),
            Service::Customer if user.contains('@') => {
                let field = people::password_field(&self.store.state, user);
                // As much work as for an account.
                let _ = self.system.password_field("root");
                return field;
            }
            Service::Customer => {
                // Whoever owns it signs in at the server that it belongs to.
                self.account(user).is_ok_and(|a| a.suspension.is_none()) && !self.store.state.nodes.keeps(user)
            }
        };
        if let (Service::Admin, "root", Some(own)) = (service, user, &self.store.state.session.root_password) {
            return Some(own.0.clone());
        }
        // Also read for users who may not, so that they take the same time.
        let field = self.system.password_field(if allowed { user } else { "root" });
        let field = field.unwrap_or_else(|e| {
            panelkeel_log::error!("could not read the password file: {e}");
            None
        });
        field.filter(|_| allowed)
    }

    fn matching(&self, s: &Session, security_token: &str, service: Service) -> bool {
        s.alive()
            && s.service == service
            && s.security_token == security_token
            && self.sign_in_field(&s.login, service).is_some_and(|f| hash(&f) == s.stamp)
    }
}

/// Every way to sign in except for root's own.
pub(crate) fn authenticate<S: system::System>(
    inner: &mut Inner<S>,
    auth: &Auth,
    verified: Option<Verified>,
) -> Result<Caller, Failure> {
    let found = match auth {
        Auth::Password { user, service, ip, .. } => {
            // Read again, because the password may have changed during the check.
            let field = inner.sign_in_field(user, *service);
            verified.filter(|v| Some(&v.0) == field.as_ref()).and_then(|_| {
                guard::succeeded(inner, Guarded::Panel, user, *ip);
                Caller::of_service(&inner.store.state, user, *service, How::Password(*service, *ip))
            })
        }
        Auth::Code { ticket, code, service, ip } => {
            let (user, external) = twofactor::redeem(inner, ticket, code, *service, *ip)?;
            Caller::of_service(&inner.store.state, &user, *service, How::Code(*service, *ip, external))
        }
        Auth::AccountToken { user, token, .. } => {
            let wanted = hash(token);
            let state = &inner.store.state;
            // A team user can give the account's name or their own.
            let account = if user.contains('@') { people::account_of(state, user) } else { Some(user.as_str()) };
            let tokens = account.and_then(|a| state.session.tokens.get(a));
            tokens
                .and_then(|t| t.values().find(|t| t.hash == wanted))
                .filter(|t| t.expires_at.is_none_or(|e| e > now()))
                .filter(|_| account.is_some_and(|a| inner.account(a).is_ok_and(|a| a.suspension.is_none())))
                .filter(|t| !user.contains('@') || t.member.as_ref().is_some_and(|m| m.eq_ignore_ascii_case(user)))
                .and_then(|t| {
                    let how = if t.read_only { How::ReadOnlyToken } else { How::Token };
                    let caller = Caller::customer(state, t.member.as_deref().or(account)?, how)?;
                    Some(Caller { program: t.program, ..caller })
                })
        }
        Auth::Dav { user, service, .. } => verified
            .and_then(|v| dav::access(inner, user, *service, &v.0))
            .map(|(account, access)| Caller::account(&account, How::Dav(access))),
        Auth::External(proven) => {
            external::prove(inner, proven)?;
            let how = How::External(proven.service, proven.ip);
            Caller::of_service(&inner.store.state, &proven.login, proven.service, how)
        }
        Auth::Nobody { .. } => Some(Caller::account("", How::Nobody)),
        Auth::Session { id, security_token, service, ip } => {
            let key = hash(id);
            let session = inner.live.open.get(&key);
            let session = session
                .filter(|s| {
                    inner.matching(s, security_token, *service) && from_there(&inner.store.state.settings, s.ip, *ip)
                })
                .map(|s| s.login.clone());
            session.and_then(|user| {
                let how = if *service == Service::Mail { How::Mailbox(key) } else { How::Session(key) };
                Caller::of_service(&inner.store.state, &user, *service, how)
            })
        }
        Auth::WebCall { id, ip } => crate::dns::dynamic::owner(&inner.store.state, id)
            .map(|user| Caller::account(&user, How::WebCall(id.clone(), *ip))),
        Auth::SignInAddress { id, security_token, service, ip } => {
            // Taken away first: it works once, whatever happens next.
            let session = inner.live.addresses.remove(&hash(id));
            let here = |s: &Session| s.ip.is_none_or(|wanted| wanted == guard::source(*ip));
            let session = session.filter(|s| inner.matching(s, security_token, *service) && here(s));
            session.and_then(|s| {
                let state = &inner.store.state;
                Caller::of_service(state, &s.login.clone(), *service, How::Address(s, *ip))
            })
        }
        Auth::LocalRoot | Auth::LocalUser | Auth::AutoSsl | Auth::LoginGuard | Auth::Transport | Auth::Token { .. } => {
            None
        }
    };
    found.ok_or(Failure::AccessDenied)
}

/// Keeps the session of the caller open for longer.
pub(crate) fn was_used<S>(inner: &mut Inner<S>, caller: &Caller) {
    if let How::Session(key) | How::Mailbox(key) = &caller.how
        && let Some(session) = inner.live.open.get_mut(key)
    {
        session.last_active = now();
    }
}

/// Runs before every operation, and before `access::check`. Account users have
/// no privileges, so `caller.need` refuses them. This list is a second barrier: only operations
/// that check `caller.may_use`, or that tell nothing about others, are open.
/// Whether the caller proved to be the user with the user's own password, now or when the session began.
pub(crate) fn by_password<S>(inner: &Inner<S>, caller: &Caller) -> bool {
    match &caller.how {
        How::Password(..) | How::Code(_, _, false) => true,
        How::Session(key) => inner.live.open.get(key).is_some_and(|s| !s.by_operator && !s.external),
        _ => false,
    }
}

pub(crate) fn gate(caller: &Caller, op: &AnyOp) -> Result<(), Failure> {
    if matches!(caller.how, How::Address(..) | How::Code(..) | How::External(..))
        && !matches!(op, AnyOp::Session(Op::SignIn))
    {
        return Err(Failure::AccessDenied);
    }
    let call = matches!(op, AnyOp::Dns(dns::Op::Dynamic(panelkeel_proto::dynamic::Op::Call)));
    if matches!(caller.how, How::WebCall(..)) != call {
        return Err(Failure::AccessDenied);
    }
    // A mailbox can have the name of an account, and is still not the account.
    if caller.mailbox.is_some() {
        return access::mailbox::check(caller, op);
    }
    if matches!(caller.how, How::Dav(_)) {
        let own = matches!(op, AnyOp::Dav { .. } | AnyOp::Calendars(calendars::Op::Mine));
        return if own { Ok(()) } else { Err(Failure::AccessDenied) };
    }
    if matches!(caller.how, How::Nobody) {
        let link = matches!(op, AnyOp::Settings(panelkeel_proto::settings::Op::ForWeb))
            || matches!(op, AnyOp::People(people_ops::Op::WhoseLink { .. } | people_ops::Op::UseLink { .. }));
        let web_server = matches!(op, AnyOp::WebDisk(webdisk::Op::Encryption));
        let provider =
            matches!(op, AnyOp::External(External::Buttons { .. } | External::Begin { .. } | External::Finish { .. }));
        return if link || web_server || provider { Ok(()) } else { Err(Failure::AccessDenied) };
    }
    let open_to_accounts = match op {
        AnyOp::People(people_ops::Op::WhoseLink { .. } | people_ops::Op::UseLink { .. }) => false,
        AnyOp::Calendars(calendars::Op::Mine) => false,
        AnyOp::People(_) | AnyOp::WebDisk(_) | AnyOp::Calendars(_) => true,
        // The host name and the load, which any program on the server can read.
        AnyOp::ServerInfo | AnyOp::Privileges | AnyOp::SshPort => true,
        // Each of these parts checks every operation itself.
        AnyOp::Dns(_) | AnyOp::Domains(_) | AnyOp::Quota(_) | AnyOp::Ssl(_) | AnyOp::Db(_) | AnyOp::Pg(_) => true,
        AnyOp::Plugins(plugins::Op::Menu | plugins::Op::Icon { .. } | plugins::Op::Page(_)) => true,
        AnyOp::Session(_) | AnyOp::Mail(_) | AnyOp::Apps(_) | AnyOp::Security(_) | AnyOp::Backup(_) => true,
        AnyOp::Files(_) | AnyOp::Cron(_) | AnyOp::Ftp(_) | AnyOp::Lists(_) | AnyOp::Lookup(_) => true,
        AnyOp::Resellers(_) | AnyOp::Features(_) => true,
        AnyOp::Web(_) | AnyOp::Stats(_) | AnyOp::Personal(_) | AnyOp::Delivery(_) | AnyOp::Protection(_) => true,
        AnyOp::Terminal(_) | AnyOp::Leech(_) => true,
        AnyOp::Server(panelkeel_proto::server::Op::Overview { .. }) => true,
        AnyOp::WebApps(webapps::Op::Own { .. }) | AnyOp::Mailbox(_) => true,
        AnyOp::External(
            External::Buttons { .. } | External::Connect { .. } | External::Own { .. } | External::RemoveOwn { .. },
        ) => true,
        AnyOp::Integration(Integration::Open { .. } | Integration::Icon { .. }) => true,
        AnyOp::Accounts(
            accounts::Op::EnhancementsOf { .. } | accounts::Op::BrandFor { .. } | accounts::Op::Log { .. },
        ) => true,
        // An account may hand itself over, and see what became of that.
        AnyOp::Transfer(transfer::Op::Send { .. } | transfer::Op::Sent { .. }) => true,
        _ => false,
    };
    if caller.reach == Reach::Own && !open_to_accounts {
        return Err(Failure::AccessDenied);
    }
    if matches!(caller.how, How::ReadOnlyToken) && !only_reads(op) {
        return reject("This API token is read-only, and this function is not known to only read.");
    }
    Ok(())
}

/// What a read-only API token may do. A part adds its reading operations here.
pub(crate) fn only_reads(op: &AnyOp) -> bool {
    use panelkeel_proto::convert::Op as Convert;
    matches!(
        op,
        AnyOp::ServerInfo
            | AnyOp::Privileges
            | AnyOp::Server(panelkeel_proto::server::Op::Overview { .. })
            | AnyOp::SshPort
            | AnyOp::Accounts(accounts::Op::EnhancementsOf { .. } | accounts::Op::BrandFor { .. })
            | AnyOp::Session(Op::WhoAmI | Op::Account { .. } | Op::ListSessions { .. } | Op::ListTokens { .. } | Op::HasWebmail)
            | AnyOp::Dns(dns::Op::ParseZone { .. })
            | AnyOp::Dns(dns::Op::Signing { .. })
            | AnyOp::Features(features::Op::Known | features::Op::OfAccount { .. })
            | AnyOp::Resellers(reseller::Op::Owned { .. })
            | AnyOp::Domains(domains::Op::List { .. })
            | AnyOp::Personal(
                personal::Op::Contacts { .. }
                    | personal::Op::Notices { .. }
                    | personal::Op::LastSignIn { .. }
                    | personal::Op::News { .. }
                    | personal::Op::CacheId { renew: false, .. }
            )
            | AnyOp::Quota(quota::Op::Status | quota::Op::Usage { .. })
            | AnyOp::Web(
                web::Op::Versions
                    | web::Op::Websites { .. }
                    | web::Op::ReadSettings { .. }
                    | web::Op::ReadPool { .. }
                    | web::Op::Hotlinks { .. }
                    | web::Op::PhpEndings { .. }
            )
            | AnyOp::Leech(leech::Op::List { .. } | leech::Op::Look { .. })
            | AnyOp::Stats(
                stats::Op::Traffic { .. }
                    | stats::Op::Visits { .. }
                    | stats::Op::Counting { .. }
                    | stats::Op::Visitors { .. }
                    | stats::Op::WebErrors { .. }
                    | stats::Op::ErrorFiles { .. }
                    | stats::Op::ErrorFile { .. }
                    | stats::Op::ArchiveSettings { .. }
                    | stats::Op::Archives { .. }
            )
            // Without `Download`, which holds passwords, and `Jobs` and `Log`, which name files.
            | AnyOp::Backup(
                backup::Op::Settings
                    | backup::Op::Accounts
                    | backup::Op::Sets
                    | backup::Op::Destinations
                    | backup::Op::Transfers
                    | backup::Op::Sent
                    | backup::Op::Archives { .. }
                    | backup::Op::Progress { .. }
                    | backup::Op::Folder { .. }
                    | backup::Op::Versions { .. }
                    | backup::Op::SiteBackups { .. }
                    | backup::Op::SiteSpace { .. }
                    | backup::Op::SiteJobs { .. }
                    | backup::Op::Convert(Convert::Domains | Convert::Details { .. } | Convert::Jobs { .. })
            )
            // Without `Best` and `Show`, which also return private keys.
            | AnyOp::Ssl(
                ssl::Op::Hosts { .. }
                    | ssl::Op::Certificates { .. }
                    | ssl::Op::Keys { .. }
                    | ssl::Op::AutoProblems { .. }
                    | ssl::Op::AutoExcluded { .. }
                    | ssl::Op::AutoStatus { .. }
                    | ssl::Op::Requests { .. }
                    | ssl::Op::ShowRequest { .. }
                    | ssl::Op::Chain { .. }
                    | ssl::Op::KeyType { .. }
                    | ssl::Op::Items
                    | ssl::Op::ServiceName { .. }
                    | ssl::Op::Foreign { .. }
                    | ssl::Op::AutoProgress { .. }
                    | ssl::Op::AutoSchedule
                    | ssl::Op::AutoLogs
                    | ssl::Op::AutoLog { .. }
                    | ssl::Op::AutoOptions
            )
            | AnyOp::Db(
                db::Op::Server { .. }
                    | db::Op::Restrictions { .. }
                    | db::Op::Databases { .. }
                    | db::Op::Users { .. }
                    | db::Op::Privileges { .. }
                    | db::Op::Routines { .. }
                    | db::Op::Hosts { .. }
            )
            | AnyOp::Pg(pg::Op::Restrictions { .. } | pg::Op::Databases { .. } | pg::Op::Users { .. })
            // Without `Apps`, which has the apps' passwords in it.
            | AnyOp::Apps(panelkeel_proto::apps::Op::Sites { .. } | panelkeel_proto::apps::Op::Repositories { .. } | panelkeel_proto::apps::Op::ReadRepository { .. } | panelkeel_proto::apps::Op::Libraries { .. } | panelkeel_proto::apps::Op::Deployments { .. } | panelkeel_proto::apps::Op::Jobs { .. }
                | panelkeel_proto::apps::Op::Keys { work: KeyWork::List { .. } | KeyWork::CheckHost { .. }, .. })
            // Without the list of an account, which has the variables of applications.
            | AnyOp::WebApps(
                webapps::Op::Own { work: webapps::Work::Available | webapps::Work::HasFeature | webapps::Work::Domains, .. }
                    | webapps::Op::All { .. }
                    | webapps::Op::Versions
                    | webapps::Op::Health
                    | webapps::Op::Flapping { .. }
            )
            | AnyOp::Lists(panelkeel_proto::lists::Op::Names { .. } | panelkeel_proto::lists::Op::List { .. } | panelkeel_proto::lists::Op::Members { .. } | panelkeel_proto::lists::Op::Waiting { .. } | panelkeel_proto::lists::Op::Delegates { .. })
            | AnyOp::Mailbox(mailbox::Op::Me | mailbox::Op::Factors { .. })
            | AnyOp::Lookup(lookup::Op::Name { .. } | lookup::Op::Local { .. } | lookup::Op::NameServers { .. } | lookup::Op::Pointers { .. } | lookup::Op::Route { .. })
            // Without the check of a password, which would help to guess it.
            | AnyOp::Mail(
                mail::Op::Overview { .. }
                    | mail::Op::Usage { .. }
                    | mail::Op::Held { delete: false, .. }
                    | mail::Op::Folders { .. }
                    | mail::Op::CheckDomains { .. }
                    | mail::Op::UserForward { .. }
            )
            | AnyOp::Delivery(_)
            // Without `Providers`, which has the secrets of the clients.
            | AnyOp::External(External::Buttons { .. } | External::Own { .. } | External::Links)
            | AnyOp::Integration(
                Integration::Link { .. } | Integration::Links { .. } | Integration::Groups { .. } | Integration::Icon { .. }
            )
            | AnyOp::Protection(
                protection::Op::GreylistDomains { .. }
                    | protection::Op::ScanAreas { .. }
                    | protection::Op::ScanStatus { .. }
                    | protection::Op::WaitingBoxes { .. }
            )
            | AnyOp::People(
                people_ops::Op::Team { .. }
                    | people_ops::Op::History { .. }
                    | people_ops::Op::Me
                    | people_ops::Op::Roles
                    | people_ops::Op::Users { .. }
            )
            | AnyOp::WebDisk(webdisk::Op::List { .. })
            | AnyOp::Calendars(calendars::Op::Users { .. } | calendars::Op::Work { act: Act::Collections, .. })
            | AnyOp::Cron(cron::Op { work: cron::Work::List, .. })
            | AnyOp::Ftp(ftp::Op::Server | ftp::Op::List { .. } | ftp::Op::Sessions { .. })
            | AnyOp::Security(
                security::Op::Block { change: None, .. }
                    | security::Op::Shell { set: None, .. }
                    | security::Op::Strength(StrengthOp::Measure(_) | StrengthOp::Read)
                    | security::Op::TwoFactor(TwoFactorOp::Policy | TwoFactorOp::Issuer | TwoFactorOp::List { .. })
                    | security::Op::Waf(WafOp::Installed | WafOp::Domains { .. })
            )
    ) || matches!(op, AnyOp::Files(files) if files.work.only_reads())
        || matches!(op, AnyOp::Protection(protection::Op::Waiting { work, .. }) if work.only_reads())
}

pub(crate) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::WhoAmI => Ok(Reply::User(caller.user.clone())),
        Op::Account { user } => {
            caller.may_use(&user)?;
            let account = inner.account(&user)?.clone();
            let gid = inner.system.group_id(&user).map_err(internal("look up the group"))?;
            Ok(Reply::Account { info: Box::new(inner.info(&user, &account)), gid })
        }
        Op::SignIn => {
            let external = matches!(caller.how, How::External(..) | How::Code(_, _, true));
            let (service, ip, security_token, by_operator) = match &caller.how {
                How::Password(service, ip) | How::Code(service, ip, _) | How::External(service, ip) => {
                    (*service, *ip, new_security_token()?, false)
                }
                // Scripts keep using the security token of the address they were given.
                How::Address(s, ip) => (s.service, *ip, s.security_token.clone(), true),
                _ => return Err(Failure::AccessDenied),
            };
            let name = caller.name().to_owned();
            let Some(field) = inner.sign_in_field(&name, service) else { return Err(Failure::AccessDenied) };
            if matches!(caller.how, How::Password(..) | How::External(..)) && twofactor::needed(inner, service, &name) {
                let ticket = twofactor::ticket(inner, &name, service, ip, hash(&field), external)?;
                return Ok(Reply::NeedsCode { ticket });
            }
            let user = if service == Service::Mail {
                let owner = webmail::may_open(&inner.store.state, &name, |_| Some(field.clone()));
                owner.ok_or(Failure::AccessDenied)?.0
            } else {
                caller.user.clone()
            };
            if inner.store.state.settings.flag(&LOG_SIGN_INS) {
                let how = if by_operator { "through the administrator" } else { "with a password" };
                panelkeel_log::info!("{name} signed in from {ip} {how} ({service:?})");
            }
            let session = Session {
                user,
                login: name.clone(),
                service,
                security_token: security_token.clone(),
                stamp: hash(&field),
                ip: Some(guard::source(ip)),
                opened: now(),
                last_active: now(),
                by_operator,
                external,
            };
            if service == Service::Customer && !by_operator {
                inner.signed_in(&caller.user, ip);
            }
            if service == Service::Mail && !by_operator && name.contains('@') {
                inner.mailbox_opened(&caller.user, &name, ip);
            }
            let expires_at = session.opened + LONGEST;
            let id = add(&mut inner.live.open, session)?;
            if caller.member.is_some() {
                people::signed_in(inner, &caller.user, &name);
            }
            Ok(Reply::Session { id: Secret(id), security_token: Secret(security_token), expires_at })
        }
        // Handled in `Panel::with_password`.
        Op::ChangePassword { .. } => Err(Failure::AccessDenied),
        Op::SignOut => {
            let (How::Session(key) | How::Mailbox(key)) = &caller.how else {
                return reject("There is no session to end.");
            };
            inner.live.open.remove(key);
            Ok(Reply::Done)
        }
        Op::CreateAddress { user, service, security_token } => {
            match service {
                Service::Customer => {
                    caller.need("create-user-session")?;
                    let account = inner.account(&user)?;
                    if account.suspension.is_some() {
                        return reject("The account is suspended.");
                    }
                    let own = account.owner == caller.user;
                    let open = match inner.store.state.settings.text(&MAY_OPEN) {
                        "owner_root" => true,
                        "owner" => own,
                        _ => false,
                    };
                    if !open {
                        return reject("The settings of this server do not let you sign in to this account.");
                    }
                }
                // Root's can do everything, so it takes a caller who already can. `access` refuses
                // resellers with all privileges to a weaker caller.
                Service::Admin => {
                    caller.need("create-user-session")?;
                    caller.need(if user == "root" { "all" } else { resellers::ACL })?;
                    if user != "root" && !resellers::is_active(&inner.store.state, &user) {
                        return reject("Only root and resellers can sign in to server management.");
                    }
                }
                Service::Mail => return Err(Failure::AccessDenied),
            }
            inner.new_address(user.clone(), user, service, None, security_token)
        }
        Op::CreateMailAddress { password: Some(_), .. } => Err(Failure::AccessDenied),
        Op::CreateMailAddress { account, login, password: None, ip, security_token } => {
            inner.mail_address(caller, account, login, ip, security_token)
        }
        Op::Webmail => match caller.how {
            How::Mailbox(_) => inner.open_webmail(caller.name()).map(Reply::Webmail),
            _ => Err(Failure::AccessDenied),
        },
        Op::HasWebmail => Ok(Reply::HasWebmail(inner.webmail_works())),
        Op::ListSessions { user } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            // The owner sees everybody's.
            let visible = |s: &Session| caller.member.as_ref().is_none_or(|m| m.login == s.login);
            let mine = inner
                .live
                .open
                .iter()
                .filter(|(_, s)| s.user == user && s.service == Service::Customer && s.alive() && visible(s));
            let mut list: Vec<SessionInfo> = mine
                .map(|(key, s)| SessionInfo {
                    ip: s.ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    last_active: s.last_active,
                    current: matches!(&caller.how, How::Session(k) if k == key),
                    by_operator: s.by_operator,
                    login: s.login.clone(),
                })
                .collect();
            list.sort_by_key(|s| (!s.current, -s.last_active));
            Ok(Reply::Sessions(list))
        }
        Op::CreateToken { user, name, expires_at, read_only } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            validate::token_name(&name).map_err(Failure::Rejected)?;
            if expires_at.is_some_and(|e| e <= now()) {
                return reject("The expiry time is in the past.");
            }
            let mine = inner.store.state.session.tokens.get(&user);
            if mine.is_some_and(|t| t.contains_key(&name)) {
                return reject("A token with this name already exists.");
            }
            if mine.is_some_and(|t| t.len() >= TOKENS_PER_USER) {
                return reject(format!("An account can have at most {TOKENS_PER_USER} API tokens."));
            }
            let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let token = random_text(32, letters).map_err(internal("generate a token"))?;
            let created_at = now();
            let member = caller.member.as_ref().map(|m| m.login.clone());
            let entry =
                AccountToken { hash: hash(&token), created_at, expires_at, read_only, member, program: caller.program };
            inner.save(|s| {
                s.session.tokens.entry(user).or_default().insert(name, entry);
            })?;
            Ok(Reply::Token { created_at, token: Secret(token) })
        }
        Op::ListTokens { user } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            let mine = inner.store.state.session.tokens.get(&user).into_iter().flatten();
            let list = mine.filter(|(_, t)| t.belongs_to(caller)).map(|(name, t)| AccountTokenInfo {
                name: name.clone(),
                created_at: t.created_at,
                expires_at: t.expires_at,
                read_only: t.read_only,
            });
            Ok(Reply::Tokens(list.collect()))
        }
        Op::RenameToken { user, name, new_name } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            validate::token_name(&new_name).map_err(Failure::Rejected)?;
            let mine = inner.store.state.session.tokens.get(&user);
            if !mine.is_some_and(|t| t.get(&name).is_some_and(|t| t.belongs_to(caller))) {
                return reject("There is no token with this name.");
            }
            if mine.is_some_and(|t| t.contains_key(&new_name)) {
                return reject("A token with the new name already exists.");
            }
            inner.save(|s| {
                let mine = s.session.tokens.entry(user).or_default();
                if let Some(token) = mine.remove(&name) {
                    mine.insert(new_name, token);
                }
            })?;
            Ok(Reply::Done)
        }
        Op::RevokeToken { user, name } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            inner.save(|s| {
                if let Some(mine) = s.session.tokens.get_mut(&user) {
                    mine.retain(|n, t| *n != name || !t.belongs_to(caller));
                }
            })?;
            Ok(Reply::Done)
        }
    }
}

/// Gives root a password for the panel alone. Ends every open
/// session of root except the one that asks.
pub(crate) fn set_root_password<S: system::System>(
    inner: &mut Inner<S>,
    caller: &Caller,
    password: &Secret,
) -> Result<(), Failure> {
    use sha_crypt::{Algorithm, PasswordHasher, ShaCrypt};
    caller.need("all")?;
    validate::password(&password.0).map_err(Failure::Rejected)?;
    // The sign-in page of the whole server is open to the internet.
    if password.0.chars().count() < 12 {
        return reject("The administrator's password must have at least 12 characters.");
    }
    let made = ShaCrypt::from(Algorithm::Sha512Crypt).hash_password(password.0.as_bytes());
    let field = made.map_err(|e| internal("prepare the password")(io::Error::other(e)))?.to_string();
    let stamp = hash(&field);
    inner.save(|s| s.session.root_password = Some(Secret(field)))?;
    let own = match &caller.how {
        // A reseller with all privileges keeps their own session as it is.
        How::Session(key) if caller.user == "root" => inner.live.open.remove_entry(key),
        _ => None,
    };
    inner.live.end_all("root");
    if let Some((key, session)) = own {
        inner.live.open.insert(key, Session { stamp, ..session });
    }
    Ok(())
}

/// Signs the user out everywhere and cancels unused sign-in addresses.
pub(crate) fn end_all<S>(inner: &mut Inner<S>, user: &str) {
    inner.live.end_all(user);
}

/// Ends everything that a team user left open, and their tokens. For one who is gone or blocked for good.
pub(crate) fn member_removed(inner: &mut Inner<impl system::System>, account: &str, login: &str) -> io::Result<()> {
    inner.live.end_member(login);
    inner.live.two_factor.forget_user(login);
    inner.store.update(|s| {
        s.security.two_factor.forget_user(login);
        s.external.forget_member(login);
        if let Some(tokens) = s.session.tokens.get_mut(account) {
            tokens.retain(|_, t| t.member.as_deref() != Some(login));
        }
    })
}

/// Runs once the account exists. An error undoes the whole creation.
pub(crate) fn account_created<S: system::System>(_: &mut Inner<S>, _user: &str) -> io::Result<()> {
    Ok(())
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
pub(crate) fn account_removed<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    inner.live.end_all(user);
    if inner.store.state.session.tokens.contains_key(user) {
        inner.store.update(|s| s.session.tokens.remove(user))?;
    }
    Ok(())
}

/// Runs after an account is suspended (`true`) or unsuspended. Must be repeatable.
pub(crate) fn account_suspended<S: system::System>(inner: &mut Inner<S>, user: &str, _: bool) -> io::Result<()> {
    inner.live.end_all(user);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::every::{all_operations, create, operations_of_parts};
    use crate::store::Store;
    use panelkeel_proto::Reply as AnyReply;

    pub(crate) const HERE: &str = "192.0.2.10";
    const ROOT_PASSWORD: &str = "root-password";

    pub(crate) fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let session = Fake { root_password: Some(ROOT_PASSWORD.into()) };
        let p = Panel::new(store, FakeSystem { session, ..Default::default() });
        for user in ["alice", "bob"] {
            root(&p, create(user)).unwrap();
        }
        (p, dir)
    }

    fn root(p: &Panel<FakeSystem>, op: AnyOp) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    pub(crate) fn ask(p: &Panel<FakeSystem>, auth: Auth, op: AnyOp) -> Outcome {
        p.handle(Request { auth, op }, false)
    }

    fn password(user: &str, password: &str, service: Service, ip: &str) -> Auth {
        Auth::Password { user: user.into(), password: password.into(), service, ip: ip.parse().unwrap() }
    }

    pub(crate) fn alice() -> Auth {
        password("alice", "alice-password", Service::Customer, HERE)
    }

    /// As if this many seconds had passed since every session was used.
    pub(crate) fn shift_all(p: &Panel<FakeSystem>, seconds: i64) {
        p.lock().live.open.values_mut().for_each(|s| s.last_active -= seconds);
    }

    pub(crate) type Pair = (String, String);

    pub(crate) fn pair(outcome: Outcome) -> Pair {
        match outcome {
            Ok(AnyReply::Session(Reply::Session { id, security_token, .. })) => (id.0, security_token.0),
            other => panic!("{other:?}"),
        }
    }

    pub(crate) fn session((id, token): &Pair, ip: &str) -> Auth {
        let (id, security_token) = (id.clone(), token.clone());
        Auth::Session { id, security_token, service: Service::Customer, ip: ip.parse().unwrap() }
    }

    fn by_address((id, token): &Pair, service: Service) -> Auth {
        let (id, security_token) = (id.clone(), token.clone());
        Auth::SignInAddress { id, security_token, service, ip: HERE.parse().unwrap() }
    }

    fn address(user: &str, service: Service) -> AnyOp {
        AnyOp::Session(Op::CreateAddress { user: user.into(), service, security_token: None })
    }

    fn token(p: &Panel<FakeSystem>, read_only: bool) -> Auth {
        let name = format!("t{read_only}");
        let op = Op::CreateToken { user: "alice".into(), name, expires_at: None, read_only };
        let Ok(AnyReply::Session(Reply::Token { token, .. })) = root(p, AnyOp::Session(op)) else { panic!() };
        Auth::AccountToken { user: "alice".into(), token: token.0, ip: HERE.parse().unwrap() }
    }

    const SIGN_IN: AnyOp = AnyOp::Session(Op::SignIn);
    const WHO: AnyOp = AnyOp::Session(Op::WhoAmI);

    fn denied(outcome: Outcome) -> bool {
        matches!(outcome, Err(Failure::AccessDenied))
    }

    fn copy(auth: &Auth) -> Auth {
        serde_json::from_slice(&serde_json::to_vec(auth).unwrap()).unwrap()
    }

    /// One place that catches a part that forgets to check its caller.
    #[test]
    fn an_account_user_cannot_use_another_accounts_parts() {
        use panelkeel_proto::{db::Op as Db, pg::Op as Pg};
        let (p, dir) = panel();
        let (data, user) = ("bob_data".to_owned(), "bob_user".to_owned());
        for op in [
            Db::CreateDatabase { account: "bob".into(), name: data.clone(), prefix_size: 16 },
            Db::CreateUser {
                account: "bob".into(),
                name: user.clone(),
                password: Secret("bobs-password".into()),
                prefix_size: 16,
            },
        ] {
            root(&p, AnyOp::Db(op)).unwrap();
        }
        root(&p, AnyOp::Db(Db::AddHost { account: "bob".into(), host: "192.0.2.7".into() })).unwrap();
        root(&p, AnyOp::Pg(Pg::CreateDatabase { account: "bob".into(), name: data })).unwrap();
        let password = Secret("bobs-password".into());
        root(&p, AnyOp::Pg(Pg::CreateUser { account: "bob".into(), name: user, password })).unwrap();
        let domain = p.lock().store.state.accounts["bob"].domain.clone();
        let read_only = token(&p, true);
        let state = || std::fs::read_to_string(dir.path().join("state.json")).unwrap();
        let before = state();
        // Its answer is the same for everyone.
        let harmless = ["Ssl(AutoProvider"];
        for op in operations_of_parts("bob", &domain) {
            let name = name(&op);
            let text = format!("{op:?}");
            if harmless.contains(&name.as_str()) {
                continue;
            }
            let again: AnyOp = serde_json::from_slice(&serde_json::to_vec(&op).unwrap()).unwrap();
            assert!(ask(&p, alice(), op).is_err(), "{text}");
            assert!(ask(&p, copy(&read_only), again).is_err(), "{text} with a read-only token");
        }
        assert_eq!(state(), before, "nothing changed");
        p.with_system(|s| assert!(!s.files.0.root.join("bob").exists(), "nobody worked on bob's files"));
        let databases = |user: &str| AnyOp::Db(Db::Databases { account: user.into() });
        assert!(ask(&p, copy(&read_only), databases("alice")).is_ok());
        let create = Db::CreateDatabase { account: "alice".into(), name: "alice_x".into(), prefix_size: 16 };
        assert!(ask(&p, read_only, AnyOp::Db(create)).is_err());
    }

    /// The name of the operation, without its values.
    fn name(op: &AnyOp) -> String {
        let text = format!("{op:?}");
        text.split([' ', '{']).next().unwrap().trim_end_matches(')').to_owned()
    }

    #[test]
    fn an_account_user_can_do_nothing_else() {
        let (p, dir) = panel();
        let open = pair(ask(&p, alice(), SIGN_IN));
        let token = token(&p, false);
        let harmless = ["ServerInfo", "Privileges", "Session(WhoAmI", "Session(HasWebmail"];
        let own = ["Session(Account", "Session(ListSessions", "Session(CreateToken", "Session(ListTokens"]
            .into_iter()
            .chain(["Session(RenameToken", "Session(RevokeToken", "Hooks(Before(Email::list_pops"]);
        let own: Vec<&str> = own.chain(harmless).collect();
        let state = || std::fs::read_to_string(dir.path().join("state.json")).unwrap();
        let before = state();

        for way in 0..4 {
            let try_it = |op: AnyOp| match way {
                0 => ask(&p, alice(), op),
                1 => ask(&p, session(&open, HERE), op),
                2 => ask(&p, copy(&token), op),
                _ => p.handle_local_user(Request { auth: Auth::LocalUser, op }, 1001),
            };
            for op in all_operations("bob") {
                let name = name(&op);
                // These two act on the caller's own session, and are tested below.
                if name == "Session(SignIn" || name == "Session(SignOut" {
                    continue;
                }
                assert_eq!(try_it(op).is_ok(), harmless.contains(&name.as_str()), "{name} on bob, way {way}");
            }
            assert_eq!(state(), before, "nothing changed");
            for op in all_operations("alice") {
                let name = name(&op);
                // Depends on the password as well, and is tested below.
                if name == "Session(CreateMailAddress" {
                    continue;
                }
                if name == "Session(SignIn" || name == "Session(SignOut" {
                    continue;
                }
                assert_eq!(try_it(op).is_ok(), own.contains(&name.as_str()), "{name} on alice, way {way}");
            }
            assert_eq!(state(), before, "only alice's token came, and went again");
        }
        let Ok(AnyReply::Privileges(all)) = ask(&p, alice(), AnyOp::Privileges) else { panic!() };
        assert!(all.values().all(|v| !v));
        // Only a password or a sign-in address opens a session.
        assert!(denied(ask(&p, token, SIGN_IN)));
        assert!(denied(ask(&p, session(&open, HERE), SIGN_IN)));
        assert!(ask(&p, alice(), AnyOp::Session(Op::SignOut)).is_err());
    }

    #[test]
    fn a_password_change_needs_the_current_one() {
        let (p, _d) = panel();
        let change = |user: &str, old: &str, new: &str| {
            AnyOp::Session(Op::ChangePassword { user: user.into(), old: Secret(old.into()), new: Secret(new.into()) })
        };
        let open = pair(ask(&p, alice(), SIGN_IN));
        let here = || session(&open, HERE);
        assert!(ask(&p, here(), change("alice", "wrong", "next-password")).is_err());
        assert!(ask(&p, here(), change("alice", "alice-password", "x")).is_err(), "too short");
        assert!(ask(&p, here(), change("bob", "bob-password", "next-password")).is_err(), "another account");
        let read_only = token(&p, true);
        assert!(ask(&p, read_only, change("alice", "alice-password", "next-password")).is_err());
        assert!(ask(&p, here(), WHO).is_ok());
        ask(&p, here(), change("alice", "alice-password", "next-password")).unwrap();
        assert!(denied(ask(&p, here(), WHO)), "every session ends");
        assert!(denied(ask(&p, alice(), WHO)));
        assert!(ask(&p, password("alice", "next-password", Service::Customer, HERE), WHO).is_ok());
        let local = |op| p.handle_local_user(Request { auth: Auth::LocalUser, op }, 1001);
        local(change("alice", "next-password", "third-password")).unwrap();
        // Guessing with an open session has the limits of a sign-in.
        let open = pair(ask(&p, password("alice", "third-password", Service::Customer, HERE), SIGN_IN));
        for n in 0..5 {
            let guess = format!("guess {n}");
            assert!(ask(&p, session(&open, HERE), change("alice", &guess, "next-password")).is_err());
        }
        assert!(ask(&p, session(&open, HERE), change("alice", "third-password", "next-password")).is_err());
    }

    #[test]
    fn local_users_are_only_who_the_kernel_says() {
        let (p, _d) = panel();
        let who = |uid| p.handle_local_user(Request { auth: Auth::LocalUser, op: WHO }, uid);
        assert!(matches!(who(1002), Ok(AnyReply::Session(Reply::User(u))) if u == "bob"));
        for uid in [0, 1, 999, 1003, u32::MAX] {
            assert!(denied(who(uid)), "{uid}");
        }
        // Neither socket accepts what belongs to the other.
        for auth in [Auth::LocalRoot, alice(), password("root", ROOT_PASSWORD, Service::Admin, HERE)] {
            assert!(denied(p.handle_local_user(Request { auth, op: WHO }, 1001)));
        }
        assert!(denied(p.handle(Request { auth: Auth::LocalUser, op: WHO }, true)));
        root(&p, AnyOp::SuspendAccount { user: "bob".into(), reason: "x".into(), lock: false, leave_ftp: false })
            .unwrap();
        assert!(denied(who(1002)));
    }

    #[test]
    fn passwords_work_only_for_their_service() {
        let (p, _d) = panel();
        assert!(ask(&p, alice(), WHO).is_ok());
        assert!(ask(&p, password("root", ROOT_PASSWORD, Service::Admin, HERE), AnyOp::ListPackages).is_ok());
        for (user, pass, service) in [
            ("alice", "alice-password", Service::Admin),
            ("root", ROOT_PASSWORD, Service::Customer),
            ("alice", "bob-password", Service::Customer),
            ("alice", "", Service::Customer),
            ("daemon", "", Service::Customer),
            ("nobody", "alice-password", Service::Customer),
            ("", "", Service::Admin),
        ] {
            // Each from its own address, so that the limit plays no part.
            let ip = format!("192.0.2.{}", 100 + pass.len() + user.len());
            assert!(denied(ask(&p, password(user, pass, service, &ip), WHO)), "{user}");
        }
        assert!(!password_fits(&"x".repeat(300), NOBODY));
        for field in ["", "*", "!", "!!", "x"] {
            assert!(!password_fits("", field) && !password_fits(field, field), "{field}");
        }
    }

    #[test]
    fn hashes_of_the_operating_system() {
        // Made with libxcrypt: SHA-512, SHA-256, SHA-512 with rounds, yescrypt.
        for field in include_str!("../tests/hashes.txt").lines() {
            assert!(password_fits("p:ss wörd&1", field), "{field}");
            assert!(!password_fits("p:ss wörd&2", field) && !password_fits("p:ss wörd&1", &format!("!{field}")));
        }
        let line = |days: &str| format!("bob:$6$x:20000:0:99999:7::{days}:").split(':').map(Into::into).collect();
        let field = |days| password_field(&Vec::<String>::from_iter::<Vec<String>>(line(days)), 20500);
        assert_eq!(field(""), Some("$6$x".into()));
        assert_eq!((field("20501").is_some(), field("20500"), field("1")), (true, None, None));
    }

    #[test]
    fn guessing_is_limited() {
        let (p, _d) = panel();
        let wrong = |n: u32| password("bob", &format!("wrong {n}"), Service::Customer, "203.0.113.5");
        assert!((0..5).all(|n| denied(ask(&p, wrong(n), WHO))));
        let bob = |ip: &str| ask(&p, password("bob", "bob-password", Service::Customer, ip), WHO);
        assert!(denied(bob("203.0.113.5")), "blocked even with the right password");
        assert!(bob("203.0.113.6").is_ok(), "others are not");
        for _ in 0..50 {
            assert!(bob("203.0.113.7").is_ok(), "right passwords do not count");
        }
    }

    fn two_factor(op: TwoFactorOp) -> AnyOp {
        AnyOp::Security(security::Op::TwoFactor(op))
    }

    fn turn_on(p: &Panel<FakeSystem>, user: &str, age: i64) -> String {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let set = TwoFactorOp::Set {
            user: Some(user.into()),
            secret: Secret(secret.into()),
            code: twofactor::code_at(secret, now() - age),
        };
        root(p, two_factor(set)).unwrap();
        secret.into()
    }

    fn needs_code(outcome: Outcome) -> String {
        match outcome {
            Ok(AnyReply::Session(Reply::NeedsCode { ticket })) => ticket.0,
            other => panic!("{other:?}"),
        }
    }

    fn code(ticket: &str, code: &str, service: Service, ip: &str) -> Auth {
        Auth::Code { ticket: ticket.into(), code: code.into(), service, ip: ip.parse().unwrap() }
    }

    #[test]
    fn a_second_factor_is_asked_for() {
        let (p, _d) = panel();
        let token = token(&p, false);
        // With the code of a moment ago, so that the current one is still unused.
        let secret = turn_on(&p, "alice", 30);
        // The password alone opens nothing, also not a new password.
        assert!(matches!(ask(&p, alice(), WHO), Err(Failure::Rejected(m)) if m.contains("API token")));
        let change = Op::ChangePassword {
            user: "alice".into(),
            old: Secret("alice-password".into()),
            new: Secret("next-password".into()),
        };
        assert!(ask(&p, alice(), AnyOp::Session(change)).is_err());
        assert!(ask(&p, copy(&token), WHO).is_ok(), "programs keep their tokens");
        let ticket = needs_code(ask(&p, alice(), SIGN_IN));
        let right = twofactor::code_at(&secret, now());
        let answer = |typed: &str, service, ip: &str| ask(&p, code(&ticket, typed, service, ip), SIGN_IN);
        assert!(matches!(answer("000000", Service::Customer, HERE), Err(Failure::Rejected(_))));
        assert!(denied(ask(&p, code(&ticket, &right, Service::Customer, HERE), WHO)), "good only to sign in");
        // That attempt used the code up. The next ticket needs another one.
        let ticket = needs_code(ask(&p, alice(), SIGN_IN));
        let again = |typed: &str| ask(&p, code(&ticket, typed, Service::Customer, HERE), SIGN_IN);
        assert!(again(&right).is_err(), "a code works once");
        let next = twofactor::code_at(&secret, now() + 30);
        let open = pair(again(&next));
        assert!(ask(&p, session(&open, HERE), WHO).is_ok());
        assert!(denied(again(&next)), "the ticket is used up");
        for (service, ip) in [(Service::Admin, HERE), (Service::Customer, "192.0.2.99")] {
            let ticket = needs_code(ask(&p, alice(), SIGN_IN));
            assert!(denied(ask(&p, code(&ticket, "123456", service, ip), SIGN_IN)));
        }
        // A stranger learns nothing from the first step.
        assert!(denied(ask(&p, password("alice", "wrong", Service::Customer, HERE), SIGN_IN)));
    }

    #[test]
    fn codes_cannot_be_guessed() {
        let (p, _d) = panel();
        turn_on(&p, "alice", 0);
        let ticket = needs_code(ask(&p, alice(), SIGN_IN));
        let wrong =
            |ticket: &str, n: u32, ip: &str| ask(&p, code(ticket, &format!("x{n}"), Service::Customer, ip), SIGN_IN);
        assert!((0..5).all(|n| matches!(wrong(&ticket, n, HERE), Err(Failure::Rejected(_)))));
        assert!(denied(wrong(&ticket, 6, HERE)), "the address is blocked");
        assert!(denied(ask(&p, alice(), SIGN_IN)), "also for the first step");
        // From many addresses, the limit of the user ends it.
        let mut checked = 0;
        for n in 0..30 {
            let ip = format!("203.0.113.{n}");
            let ticket = needs_code(ask(&p, password("alice", "alice-password", Service::Customer, &ip), SIGN_IN));
            checked += u32::from(matches!(wrong(&ticket, n, &ip), Err(Failure::Rejected(_))));
        }
        assert_eq!(checked, 15);
        // Root's way back in.
        root(&p, two_factor(TwoFactorOp::Remove { users: vec!["alice".into()] })).unwrap();
        pair(ask(&p, password("alice", "alice-password", Service::Customer, "203.0.113.99"), SIGN_IN));
    }

    #[test]
    fn a_new_password_ends_a_waiting_second_step() {
        let (p, _d) = panel();
        let secret = turn_on(&p, "alice", 30);
        let ticket = needs_code(ask(&p, alice(), SIGN_IN));
        root(&p, AnyOp::SetPassword { user: "alice".into(), password: Secret("next-password".into()) }).unwrap();
        let right = twofactor::code_at(&secret, now());
        assert!(denied(ask(&p, code(&ticket, &right, Service::Customer, HERE), SIGN_IN)));
        // Turned off for everyone, nobody is asked. What they set up stays.
        root(&p, two_factor(TwoFactorOp::SetPolicy(false))).unwrap();
        pair(ask(&p, password("alice", "next-password", Service::Customer, HERE), SIGN_IN));
        root(&p, two_factor(TwoFactorOp::SetPolicy(true))).unwrap();
        needs_code(ask(&p, password("alice", "next-password", Service::Customer, HERE), SIGN_IN));
    }

    #[test]
    fn a_session_needs_its_token_address_and_service() {
        let (p, _d) = panel();
        let mine = pair(ask(&p, alice(), SIGN_IN));
        assert!(mine.0.starts_with("alice:") && mine.0.len() == 70 && is_security_token(&mine.1));
        assert!(ask(&p, session(&mine, HERE), WHO).is_ok());
        assert!(denied(ask(&p, session(&(mine.0.clone(), "cpsess0000000000".into()), HERE), WHO)));
        assert!(denied(ask(&p, session(&(mine.0.clone() + "x", mine.1.clone()), HERE), WHO)));
        assert!(denied(ask(&p, session(&(mine.0.replace("alice", "bob"), mine.1.clone()), HERE), WHO)));
        assert!(denied(ask(&p, session(&mine, "192.0.2.11"), WHO)));
        let (id, security_token) = mine.clone();
        let other = Auth::Session { id, security_token, service: Service::Admin, ip: HERE.parse().unwrap() };
        assert!(denied(ask(&p, other, WHO)));
        assert!(ask(&p, session(&mine, HERE), WHO).is_ok(), "wrong attempts do not end it");
        // Only hashes are kept.
        assert!(p.lock().live.open.keys().all(|k| !mine.0.contains(k) && k.len() == 64));
        ask(&p, session(&mine, HERE), AnyOp::Session(Op::SignOut)).unwrap();
        assert!(denied(ask(&p, session(&mine, HERE), WHO)));
    }

    #[test]
    fn sessions_end_by_time_password_and_suspension() {
        let (p, _d) = panel();
        let new = || pair(ask(&p, alice(), SIGN_IN));
        let works = |s: &Pair| ask(&p, session(s, HERE), WHO).is_ok();
        let shift = |change: fn(&mut Session)| p.lock().live.open.values_mut().for_each(change);

        let s = new();
        shift(|s| s.last_active -= IDLE - 5);
        assert!(works(&s));
        shift(|s| s.last_active -= IDLE - 5);
        assert!(works(&s), "use keeps it open");
        shift(|s| s.last_active -= IDLE);
        assert!(!works(&s));

        let s = new();
        shift(|s| s.opened -= LONGEST);
        assert!(!works(&s));

        let bobs = pair(ask(&p, password("bob", "bob-password", Service::Customer, HERE), SIGN_IN));
        let s = new();
        let link = pair(root(&p, address("alice", Service::Customer)));
        root(&p, AnyOp::SetPassword { user: "alice".into(), password: Secret("second-pass".into()) }).unwrap();
        assert!(!works(&s) && denied(ask(&p, by_address(&link, Service::Customer), SIGN_IN)));
        root(&p, AnyOp::SetPassword { user: "alice".into(), password: Secret("alice-password".into()) }).unwrap();
        assert!(!works(&s), "not even after the old password is back");

        let s = new();
        // Changed outside the panel, for example with passwd.
        p.lock().system.users.get_mut("alice").unwrap().0 = "third-pass".into();
        assert!(!works(&s));
        p.lock().system.users.get_mut("alice").unwrap().0 = "alice-password".into();

        let s = new();
        let token = token(&p, false);
        let suspend =
            || AnyOp::SuspendAccount { user: "alice".into(), reason: "x".into(), lock: false, leave_ftp: false };
        root(&p, suspend()).unwrap();
        assert!(!works(&s) && denied(ask(&p, alice(), WHO)) && denied(ask(&p, copy(&token), WHO)));
        assert!(root(&p, address("alice", Service::Customer)).is_err());
        root(&p, AnyOp::UnsuspendAccount { user: "alice".into() }).unwrap();
        assert!(!works(&s), "a suspension ends sessions for good");
        assert!(ask(&p, alice(), WHO).is_ok() && ask(&p, copy(&token), WHO).is_ok());
        assert!(ask(&p, session(&bobs, HERE), WHO).is_ok(), "nobody else is affected");

        // A new account with an old name inherits nothing.
        let s = new();
        root(&p, AnyOp::RemoveAccount { user: "alice".into(), keep_dns: false }).unwrap();
        root(&p, create("alice")).unwrap();
        assert!(!works(&s) && denied(ask(&p, token, WHO)));
    }

    #[test]
    fn a_sign_in_address_works_once() {
        let (p, _d) = panel();
        let link = pair(root(&p, address("alice", Service::Customer)));
        assert!(denied(ask(&p, session(&link, HERE), WHO)), "it is not a session");
        let mine = pair(ask(&p, by_address(&link, Service::Customer), SIGN_IN));
        assert_eq!(mine.1, link.1, "scripts rely on the security token of the address");
        assert_ne!(mine.0, link.0);
        assert!(ask(&p, session(&mine, HERE), WHO).is_ok());
        assert!(denied(ask(&p, by_address(&link, Service::Customer), SIGN_IN)));
        // Any use counts, also a wrong one.
        let link = pair(root(&p, address("alice", Service::Customer)));
        assert!(denied(ask(&p, by_address(&link, Service::Customer), WHO)));
        assert!(denied(ask(&p, by_address(&link, Service::Customer), SIGN_IN)));
        let link = pair(root(&p, address("alice", Service::Customer)));
        assert!(denied(ask(&p, by_address(&link, Service::Admin), SIGN_IN)));
        let link = pair(root(&p, address("alice", Service::Customer)));
        p.lock().live.addresses.values_mut().for_each(|s| s.last_active -= IDLE);
        assert!(denied(ask(&p, by_address(&link, Service::Customer), SIGN_IN)));
    }

    #[test]
    fn a_weak_token_cannot_sign_in_as_root() {
        let (p, _d) = panel();
        let acls = ["create-user-session".to_owned()].into();
        let op = AnyOp::CreateToken { name: "billing".into(), acls, expires_at: None, allowed_ips: vec![] };
        let Ok(AnyReply::Token { token, .. }) = root(&p, op) else { panic!() };
        let auth = || Auth::Token { user: "root".into(), token: token.0.clone(), ip: HERE.parse().unwrap() };
        assert!(ask(&p, auth(), address("alice", Service::Customer)).is_ok());
        let refused = ask(&p, auth(), address("root", Service::Admin));
        assert_eq!(refused.unwrap_err(), Failure::MissingPrivilege("all".into()));
        assert!(ask(&p, auth(), address("root", Service::Customer)).is_err());
        assert!(root(&p, address("alice", Service::Admin)).is_err());
        // Using an account takes another privilege.
        let account = AnyOp::Session(Op::Account { user: "alice".into() });
        assert_eq!(ask(&p, auth(), account).unwrap_err(), Failure::MissingPrivilege("cpanel-api".into()));
        let link = pair(root(&p, address("root", Service::Admin)));
        assert!(ask(&p, by_address(&link, Service::Admin), SIGN_IN).is_ok());
    }

    #[test]
    fn a_read_only_token_only_reads() {
        let (p, _d) = panel();
        let token = token(&p, true);
        assert!(ask(&p, copy(&token), AnyOp::Session(Op::ListTokens { user: "alice".into() })).is_ok());
        for op in [
            Op::CreateToken { user: "alice".into(), name: "more".into(), expires_at: None, read_only: false },
            Op::RenameToken { user: "alice".into(), name: "ttrue".into(), new_name: "x".into() },
            Op::RevokeToken { user: "alice".into(), name: "ttrue".into() },
        ] {
            assert!(matches!(ask(&p, copy(&token), AnyOp::Session(op)), Err(Failure::Rejected(_))));
        }
        let expired = p.lock().store.update(|s| {
            s.session.tokens.get_mut("alice").unwrap().get_mut("ttrue").unwrap().expires_at = Some(now());
        });
        expired.unwrap();
        assert!(denied(ask(&p, token, WHO)));
    }

    #[test]
    fn one_user_has_a_limited_number_of_sessions() {
        let (p, _d) = panel();
        let first = pair(ask(&p, alice(), SIGN_IN));
        p.lock().live.open.values_mut().for_each(|s| s.last_active -= 1);
        for _ in 0..SESSIONS_PER_USER {
            pair(ask(&p, alice(), SIGN_IN));
        }
        assert!(denied(ask(&p, session(&first, HERE), WHO)));
        assert_eq!(p.lock().live.open.len(), SESSIONS_PER_USER);
    }

    #[test]
    fn secrets_do_not_print() {
        let (p, _d) = panel();
        let link = pair(root(&p, address("alice", Service::Customer)));
        for auth in [alice(), session(&link, HERE), by_address(&link, Service::Customer), token(&p, false)] {
            let shown = format!("{auth:?}");
            assert!(shown.contains("\"alice\" from 192.0.2.10"), "{shown}");
            for secret in ["alice-password", &link.0[6..], &link.1] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
        assert!(!format!("{:?}", password("x\nfake line", "p", Service::Customer, HERE)).contains('\n'));
    }

    // ---- webmail ----

    const INFO: &str = "info@alice.example";

    fn mailbox(p: &Panel<FakeSystem>, account: &str, address: &str) {
        let op = mail::Op::AddMailbox {
            account: account.into(),
            address: address.into(),
            password: mail::NewPassword::Plain(Secret("mailbox-password".into())),
            quota: mail::Quota::Default,
            welcome: false,
        };
        root(p, AnyOp::Mail(op)).unwrap();
    }

    fn mail_address(account: Option<&str>, login: &str, ip: Option<&str>) -> AnyOp {
        AnyOp::Session(Op::CreateMailAddress {
            account: account.map(Into::into),
            login: login.into(),
            password: None,
            ip: ip.map(|ip| ip.parse().unwrap()),
            security_token: None,
        })
    }

    fn of_mail((id, token): &Pair, address: bool) -> Auth {
        let (id, security_token, service, ip) = (id.clone(), token.clone(), Service::Mail, HERE.parse().unwrap());
        match address {
            true => Auth::SignInAddress { id, security_token, service, ip },
            false => Auth::Session { id, security_token, service, ip },
        }
    }

    fn webmail(p: &Panel<FakeSystem>, session: &Pair) -> Result<Webmail, Failure> {
        match ask(p, of_mail(session, false), AnyOp::Session(Op::Webmail)) {
            Ok(AnyReply::Session(Reply::Webmail(w))) => Ok(w),
            Err(e) => Err(e),
            other => panic!("{other:?}"),
        }
    }

    fn keys(p: &Panel<FakeSystem>) -> String {
        let mut text = String::new();
        p.with_system(|s| text.clone_from(&s.mail.files[std::path::Path::new("/etc/panelkeel-mail/webmail")].text));
        text
    }

    #[test]
    fn a_webmail_session_opens_one_mailbox_and_nothing_else() {
        let (p, _dir) = panel();
        mailbox(&p, "alice", INFO);
        let sign_in = || AnyOp::Session(Op::SignIn);
        let open = pair(ask(&p, password(INFO, "mailbox-password", Service::Mail, HERE), sign_in()));
        assert!(open.0.starts_with("info@alice.example:"));
        let w = webmail(&p, &open).unwrap();
        assert_eq!((&*w.login, &*w.account, &*w.address), (INFO, "alice", INFO));
        assert!(keys(&p).starts_with(&format!("{INFO}:{{SHA256.HEX}}{}:", hash(&w.secret.0))));
        assert!(!keys(&p).contains(&w.secret.0));
        // The same secret again, also for a second session.
        let own = pair(ask(&p, alice(), mail_address(Some("alice"), INFO, None)));
        let second = pair(ask(&p, of_mail(&own, true), sign_in()));
        assert_eq!(webmail(&p, &second).unwrap().secret.0, w.secret.0);
        assert!(ask(&p, of_mail(&own, true), sign_in()).is_err(), "an address works once");

        // The account's own mailbox has its name, and is still not the account.
        let main = pair(ask(&p, password("alice", "alice-password", Service::Mail, HERE), sign_in()));
        assert_eq!(webmail(&p, &main).unwrap().address, "alice@alice.example");
        let as_mailbox: [&dyn Fn() -> Auth; 2] =
            [&|| of_mail(&main, false), &|| password("alice", "alice-password", Service::Mail, HERE)];
        for auth in as_mailbox {
            for op in [
                AnyOp::Session(Op::ListTokens { user: "alice".into() }),
                AnyOp::Session(Op::Account { user: "alice".into() }),
                mail_address(Some("alice"), INFO, None),
            ] {
                assert!(matches!(ask(&p, auth(), op), Err(Failure::Rejected(_))));
            }
        }
        // Each service has its own sessions.
        let (id, token) = main.clone();
        let mixed = Auth::Session { id, security_token: token, service: Service::Customer, ip: HERE.parse().unwrap() };
        assert!(ask(&p, mixed, AnyOp::Privileges).is_err());
        assert!(ask(&p, alice(), AnyOp::Session(Op::Webmail)).is_err());
        assert!(ask(&p, password(INFO, "mailbox-password", Service::Customer, HERE), sign_in()).is_err());

        ask(&p, of_mail(&main, false), AnyOp::Session(Op::SignOut)).unwrap();
        assert!(webmail(&p, &main).is_err());
    }

    #[test]
    fn who_may_open_a_mailbox() {
        let (p, _dir) = panel();
        mailbox(&p, "alice", INFO);
        let bob = || password("bob", "bob-password", Service::Customer, HERE);
        for op in [
            mail_address(Some("alice"), INFO, None),
            mail_address(Some("bob"), INFO, None),
            mail_address(None, INFO, None),
        ] {
            assert!(ask(&p, bob(), op).is_err());
        }
        assert!(ask(&p, alice(), mail_address(None, INFO, None)).is_err(), "without an account, only for operators");
        root(&p, mail_address(None, INFO, None)).unwrap();
        assert!(root(&p, mail_address(None, "no@alice.example", None)).is_err());

        // Bound to the address that the caller named.
        let elsewhere = pair(ask(&p, alice(), mail_address(Some("alice"), INFO, Some("198.51.100.1"))));
        assert!(ask(&p, of_mail(&elsewhere, true), AnyOp::Session(Op::SignIn)).is_err());

        // The check of a password counts like a sign-in.
        let checked = |password: &str| {
            AnyOp::Session(Op::CreateMailAddress {
                account: Some("alice".into()),
                login: INFO.into(),
                password: Some(Secret(password.into())),
                ip: None,
                security_token: None,
            })
        };
        ask(&p, alice(), checked("mailbox-password")).unwrap();
        // The same wrong password again counts once.
        let limit = security::GuardSettings::default().address_failures;
        for n in 0..limit {
            assert!(ask(&p, alice(), checked(&format!("guess-{n}"))).is_err());
        }
        assert!(ask(&p, alice(), checked("mailbox-password")).is_err());

        p.with_system(|s| s.webmail.missing = true);
        assert!(root(&p, mail_address(None, INFO, None)).is_err());
    }

    #[test]
    fn webmail_ends_with_the_mailbox() {
        let changes: [fn() -> AnyOp; 6] = [
            || change(mail::Change::Password(Secret("another-password".into()))),
            || change(mail::Change::SuspendLogin(true)),
            || AnyOp::Mail(mail::Op::EndSessions { account: "alice".into() }),
            || AnyOp::Mail(mail::Op::DeleteMailbox { account: "alice".into(), address: INFO.into(), keep_files: true }),
            || AnyOp::SuspendAccount { user: "alice".into(), reason: String::new(), lock: false, leave_ftp: false },
            || AnyOp::RemoveAccount { user: "alice".into(), keep_dns: false },
        ];
        fn change(change: mail::Change) -> AnyOp {
            AnyOp::Mail(mail::Op::ChangeMailbox { account: "alice".into(), address: INFO.into(), change })
        }
        for (n, op) in changes.iter().enumerate() {
            let (p, _dir) = panel();
            mailbox(&p, "alice", INFO);
            let open =
                pair(ask(&p, password(INFO, "mailbox-password", Service::Mail, HERE), AnyOp::Session(Op::SignIn)));
            let store = webmail(&p, &open).unwrap().store;
            root(&p, op()).unwrap();
            assert!(webmail(&p, &open).is_err(), "change {n}");
            assert!(!keys(&p).contains(INFO), "change {n}: {}", keys(&p));
            let mut forgotten = vec![];
            p.with_system(|s| forgotten.clone_from(&s.webmail.forgotten));
            // Contacts and settings go with the mailbox, or its next owner would see them.
            assert_eq!(forgotten.contains(&store), n == 3 || n == 5, "change {n}");
        }
    }

    #[test]
    fn root_can_have_a_password_for_the_panel_alone() {
        let (p, _d) = panel();
        let sign_in = |word: &str| ask(&p, password("root", word, Service::Admin, HERE), SIGN_IN);
        let admin = |(id, token): &Pair| {
            let (id, security_token) = (id.clone(), token.clone());
            Auth::Session { id, security_token, service: Service::Admin, ip: HERE.parse().unwrap() }
        };
        let set = |auth: Auth, word: &str| {
            ask(&p, auth, AnyOp::SetPassword { user: "root".into(), password: Secret(word.into()) })
        };
        let (mine, other) = (pair(sign_in(ROOT_PASSWORD)), pair(sign_in(ROOT_PASSWORD)));
        let unused = pair(root(&p, address("root", Service::Admin)));
        assert!(set(admin(&mine), "too short").is_err());
        assert!(set(alice(), "a-much-longer-password").is_err());
        set(admin(&mine), "a-much-longer-password").unwrap();
        ask(&p, admin(&mine), WHO).unwrap();
        assert!(denied(ask(&p, admin(&other), WHO)));
        assert!(denied(ask(&p, by_address(&unused, Service::Admin), SIGN_IN)));
        assert!(denied(sign_in(ROOT_PASSWORD)), "the system's password stops working at once");
        sign_in("a-much-longer-password").unwrap();
        // The way back for whoever forgot it: a link, made by root on the server.
        let link = pair(root(&p, address("root", Service::Admin)));
        let back = pair(ask(&p, by_address(&link, Service::Admin), SIGN_IN));
        set(admin(&back), "another-long-password").unwrap();
        assert!(denied(sign_in("a-much-longer-password")));
        sign_in("another-long-password").unwrap();
        // Only the panel's: nothing of the system changed.
        assert_eq!(p.lock().system.session.root_password.as_deref(), Some(ROOT_PASSWORD));
        assert!(!format!("{:?}", p.lock().store.state.session).contains("$6$"));
    }
}
