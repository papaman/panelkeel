//! Sign-in with a second factor: codes that change every 30 seconds (RFC 6238).

use super::guard;
use crate::{Caller, Inner, access, hash, internal, now, people, random_text, reject, session, store, system};
use hmac::{Hmac, KeyInit, Mac};
use panelkeel_proto::security::{Reply, Service, TwoFactorOp};
use panelkeel_proto::{Failure, Secret, session as names};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const STEP: i64 = 30;
/// Time to type the code after the password.
const PATIENCE: i64 = 5 * 60;
const TRIES: u32 = 5;
/// Wrong codes for one user within an hour, over all addresses. Only somebody
/// with the right password gets this far.
const TRIES_PER_HOUR: u32 = 20;
const MOST_TICKETS: usize = 10_000;
/// The letters of base32 (RFC 4648).
const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Nobody can use it. What they set up stays.
    off: bool,
    /// The name of the server in the apps, by who asks: root's is for everyone.
    issuer: BTreeMap<String, String>,
    users: BTreeMap<String, Factor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Factor {
    secret: Secret,
    since: i64,
}

impl PartialEq for Factor {
    fn eq(&self, other: &Self) -> bool {
        (&self.secret.0, self.since) == (&other.secret.0, other.since)
    }
}

impl Factor {
    pub(crate) fn since(&self) -> i64 {
        self.since
    }

    pub(crate) fn is_usable(&self) -> bool {
        bytes(&self.secret.0).is_some()
    }
}

/// Somebody who gave the right password and still owes the code.
struct Ticket {
    user: String,
    service: names::Service,
    ip: IpAddr,
    /// A new password makes it useless.
    stamp: String,
    until: i64,
    tries: u32,
    /// Another provider took the place of the password.
    external: bool,
}

#[derive(Default)]
pub struct Live {
    /// By the hash of their name.
    tickets: HashMap<String, Ticket>,
    /// The last step whose code each user used. A code works once.
    used: HashMap<String, i64>,
    wrong: HashMap<String, (u32, i64)>,
}

impl State {
    pub(super) fn is_on(&self, user: &str) -> bool {
        !self.off && self.users.contains_key(user)
    }

    pub(crate) fn is_offered(&self) -> bool {
        !self.off
    }

    pub(crate) fn has(&self, user: &str) -> bool {
        self.users.contains_key(user)
    }

    pub(crate) fn forget_user(&mut self, user: &str) {
        self.users.remove(user);
        self.issuer.remove(user);
    }
}

impl Live {
    pub(crate) fn forget_user(&mut self, user: &str) {
        self.tickets.retain(|_, t| mark(t.service, &t.user) != user);
        self.used.remove(user);
        self.wrong.remove(user);
    }

    pub(crate) fn forget_mailbox(&mut self, login: &str) {
        self.forget_user(&mark(names::Service::Mail, login));
    }

    pub(crate) fn code_used(&mut self, login: &str, step: i64) {
        self.used.insert(mark(names::Service::Mail, login), step);
    }
}

/// A mailbox can have the name of a team user, and is still somebody else.
/// Without a domain it is the account's own, and opens like the account.
fn mark(service: names::Service, user: &str) -> String {
    if is_mailbox(service, user) { format!("mailbox {user}") } else { user.into() }
}

fn is_mailbox(service: names::Service, user: &str) -> bool {
    service == names::Service::Mail && user.contains('@')
}

fn find<'a>(state: &'a store::State, service: names::Service, user: &str) -> Option<&'a Factor> {
    if is_mailbox(service, user) {
        return state.mail.accounts.values().find_map(|m| m.owners.get(user)?.factor.as_ref());
    }
    state.security.two_factor.users.get(user)
}

fn bytes(secret: &str) -> Option<Vec<u8>> {
    let (mut out, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for c in secret.trim_end_matches('=').bytes().filter(|c| *c != b' ') {
        let value = LETTERS.iter().position(|l| *l == c.to_ascii_uppercase())?;
        held = (held << 5 | value as u32) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    // Apps accept shorter ones, but 80 bits is the least that is safe to keep.
    (10..=64).contains(&out.len()).then_some(out)
}

fn code(key: &[u8], step: i64) -> Option<String> {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let at = usize::from(digest[19] & 15);
    let number = u32::from_be_bytes(digest[at..at + 4].try_into().ok()?) & 0x7fff_ffff;
    Some(format!("{:06}", number % 1_000_000))
}

/// The step that this code belongs to, if it is a current one.
fn step(secret: &str, typed: &str, time: i64) -> Option<i64> {
    let typed: String = typed.chars().filter(|c| *c != ' ').collect();
    let key = bytes(secret)?;
    let current = time / STEP;
    // One step either way, because clocks differ. Hashes, so that the time tells nothing.
    (current - 1..=current + 1).find(|s| code(&key, *s).is_some_and(|c| hash(&c) == hash(&typed)))
}

/// Whether this user needs a code after the password.
pub(crate) fn needed<S>(inner: &Inner<S>, service: names::Service, user: &str) -> bool {
    let state = &inner.store.state;
    !state.security.two_factor.off && find(state, service, user).is_some()
}

/// Remembers that the password was right. Returns the name for the second step.
pub(crate) fn ticket<S>(
    inner: &mut Inner<S>,
    user: &str,
    service: names::Service,
    ip: IpAddr,
    stamp: String,
    external: bool,
) -> Result<Secret, Failure> {
    let id = random_text(64, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        .map_err(internal("start the second step"))?;
    let tickets = &mut inner.live.two_factor.tickets;
    tickets.retain(|_, t| now() < t.until);
    if tickets.len() >= MOST_TICKETS {
        return reject("Too many people are signing in. Try again in a few minutes.");
    }
    let ip = guard::source(ip);
    let ticket = Ticket { user: user.into(), service, ip, stamp, until: now() + PATIENCE, tries: 0, external };
    tickets.insert(hash(&id), ticket);
    Ok(Secret(id))
}

/// Checks the code of the second step. Returns the user, and whether another provider did the first.
pub(crate) fn redeem<S: system::System>(
    inner: &mut Inner<S>,
    id: &str,
    typed: &str,
    service: names::Service,
    ip: IpAddr,
) -> Result<(String, bool), Failure> {
    let key = hash(id);
    let Some(ticket) = inner.live.two_factor.tickets.get_mut(&key) else { return Err(Failure::AccessDenied) };
    ticket.tries += 1;
    let good = now() < ticket.until && ticket.service == service && ticket.ip == guard::source(ip);
    let (user, stamp, tries) = (ticket.user.clone(), ticket.stamp.clone(), ticket.tries);
    let external = ticket.external;
    // The account may be suspended by now, or have another password.
    let same = inner.sign_in_field(&user, service).is_some_and(|f| hash(&f) == stamp);
    if !good || !same || tries > TRIES {
        inner.live.two_factor.tickets.remove(&key);
        return Err(Failure::AccessDenied);
    }
    check(inner, service, &user, typed, ip)?;
    inner.live.two_factor.tickets.remove(&key);
    Ok((user, external))
}

/// Checks a code, and counts the wrong ones. Denied means that there were too many.
pub(crate) fn check<S: system::System>(
    inner: &mut Inner<S>,
    service: names::Service,
    user: &str,
    typed: &str,
    ip: IpAddr,
) -> Result<(), Failure> {
    let mark = mark(service, user);
    let wrong = inner.live.two_factor.wrong.entry(mark.clone()).or_insert((0, now()));
    if now() >= wrong.1 + 3600 {
        *wrong = (0, now());
    }
    if wrong.0 >= TRIES_PER_HOUR {
        panelkeel_log::warn!("too many wrong sign-in codes for {user}, so this one was not checked");
        return Err(Failure::AccessDenied);
    }
    if !guard::begin(inner, Service::Panel, user, ip, &format!("code {typed}")) {
        return Err(Failure::AccessDenied);
    }
    if !accept(inner, service, user, typed) {
        if let Some(wrong) = inner.live.two_factor.wrong.get_mut(&mark) {
            wrong.0 += 1;
        }
        return reject("This code is not right. Codes change every 30 seconds, and each works once.");
    }
    guard::succeeded(inner, Service::Panel, user, ip);
    inner.live.two_factor.wrong.remove(&mark);
    Ok(())
}

fn accept<S>(inner: &mut Inner<S>, service: names::Service, user: &str, typed: &str) -> bool {
    let Some(factor) = find(&inner.store.state, service, user) else { return true };
    let Some(step) = step(&factor.secret.0, typed, now()) else { return false };
    let (used, mark) = (&mut inner.live.two_factor.used, mark(service, user));
    if used.get(&mark).is_some_and(|last| step <= *last) {
        return false;
    }
    used.insert(mark, step);
    true
}

/// A new secret, and the address that the picture for the app holds.
pub(crate) fn generate<S: system::System>(inner: &Inner<S>, user: &str) -> Result<(Secret, Secret), Failure> {
    let secret = random_text(32, LETTERS).map_err(internal("generate a secret"))?;
    let server = encoded(&issuer(inner, user).0);
    let address = format!(
        "otpauth://totp/{server}:{}?secret={secret}&issuer={server}&algorithm=SHA1&digits=6&period={STEP}",
        encoded(user)
    );
    Ok((Secret(secret), Secret(address)))
}

/// The factor that a code proves to work, and the step of the code.
pub(crate) fn prove(secret: Secret, code: &str, time: i64) -> Result<(Factor, i64), Failure> {
    if bytes(&secret.0).is_none() {
        return reject("The secret must be at least 16 letters and digits in base32.");
    }
    let Some(step) = step(&secret.0, code, time) else {
        return reject("This code is not right. Check that the clocks of the server and of your device are right.");
    };
    Ok((Factor { secret, since: time }, step))
}

fn issuer<S: system::System>(inner: &Inner<S>, user: &str) -> (String, String) {
    let s = &inner.store.state.security.two_factor;
    let everywhere = s.issuer.get("root").cloned().unwrap_or_else(|| inner.system.hostname());
    (s.issuer.get(user).cloned().unwrap_or_else(|| everywhere.clone()), everywhere)
}

/// For addresses like otpauth://totp/NAME?…
fn encoded(text: &str) -> String {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._~@".contains(&b);
    text.bytes().map(|b| if safe(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Whose second factor the caller may change: their own, or that of an account.
fn whom<S: system::System>(inner: &Inner<S>, caller: &Caller, user: Option<String>) -> Result<String, Failure> {
    // A team user is always about themselves, whatever name of the account a program gives.
    let user = match (&caller.member, user) {
        (Some(member), Some(user)) if user != caller.user && user != member.login => return Err(Failure::AccessDenied),
        (Some(member), _) => return Ok(member.login.clone()),
        (None, user) => user.unwrap_or_else(|| caller.user.clone()),
    };
    if let Some(account) = people::account_of(&inner.store.state, &user) {
        caller.may_use(account)?;
        return Ok(user);
    }
    if user == "root" {
        caller.need("all")?;
    } else {
        caller.may_use(&user)?;
        inner.account(&user)?;
    }
    Ok(user)
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: TwoFactorOp) -> Result<Reply, Failure> {
    match op {
        TwoFactorOp::Policy => Ok(Reply::On(!inner.store.state.security.two_factor.off)),
        TwoFactorOp::SetPolicy(on) => {
            caller.need("all")?;
            inner.save(|s| s.security.two_factor.off = !on)?;
            Ok(Reply::Done)
        }
        TwoFactorOp::Issuer => {
            let (issuer, everywhere) = issuer(inner, caller.name());
            Ok(Reply::Issuer { issuer, everywhere })
        }
        TwoFactorOp::SetIssuer(issuer) => {
            caller.need("all")?;
            // A colon separates the parts of the name in the apps.
            if issuer.is_empty() || issuer.chars().count() > 64 || issuer.contains(|c: char| c == ':' || c.is_control())
            {
                return reject("The name must have 1 to 64 characters, without a colon.");
            }
            let user = caller.user.clone();
            inner.save(|s| _ = s.security.two_factor.issuer.insert(user, issuer))?;
            Ok(Reply::Done)
        }
        TwoFactorOp::Generate { user } => {
            let user = whom(inner, caller, user)?;
            let (secret, address) = generate(inner, &user)?;
            Ok(Reply::Generated { secret, address })
        }
        TwoFactorOp::Set { user, secret, code } => {
            let user = whom(inner, caller, user)?;
            // An open session alone must not replace a second factor by the thief's.
            if inner.store.state.security.two_factor.users.contains_key(&user) && caller.name() == user {
                return reject("Two-factor sign-in is already on. Turn it off first.");
            }
            let (factor, step) = prove(secret, &code, now())?;
            inner.save(|s| _ = s.security.two_factor.users.insert(user.clone(), factor))?;
            inner.live.two_factor.forget_user(&user);
            inner.live.two_factor.used.insert(user.clone(), step);
            inner.two_factor_changed(&user, true);
            Ok(Reply::Done)
        }
        TwoFactorOp::Remove { users } => {
            if users.iter().any(|u| *u != caller.user) {
                caller.need("cpanel-api")?;
            }
            let (mut done, mut failed) = (Vec::new(), BTreeMap::new());
            for user in users {
                // Documented: also reported for a user who had it off.
                let s = &inner.store.state;
                let owner = people::account_of(s, &user).unwrap_or(&user);
                let exists =
                    user == "root" || s.accounts.contains_key(&user) || s.security.two_factor.users.contains_key(&user);
                // Strangers learn nothing about which accounts exist.
                if exists && caller.reaches(owner) {
                    done.push(user);
                } else {
                    failed.insert(user, "There is no user with this name.".into());
                }
            }
            remove(inner, &done)?;
            Ok(Reply::Removed { done, failed })
        }
        TwoFactorOp::RemoveOwn { user } => {
            let user = whom(inner, caller, Some(user))?;
            if !inner.store.state.security.two_factor.users.contains_key(&user) {
                return reject("Two-factor sign-in is not on.");
            }
            remove(inner, &[user])?;
            Ok(Reply::Done)
        }
        TwoFactorOp::List { user } => {
            let user = match user {
                Some(user) => Some(whom(inner, caller, Some(user))?),
                None => {
                    caller.need("list-accts")?;
                    None
                }
            };
            let all = &inner.store.state.security.two_factor.users;
            let mine = all.iter().filter(|(u, _)| match &user {
                Some(wanted) => wanted == *u,
                None => caller.reaches(people::account_of(&inner.store.state, u).unwrap_or(u)),
            });
            Ok(Reply::Users(mine.map(|(u, f)| (u.clone(), f.since)).collect()))
        }
    }
}

fn remove<S: system::System>(inner: &mut Inner<S>, users: &[String]) -> Result<(), Failure> {
    let had: Vec<_> = users.iter().filter(|u| inner.store.state.security.two_factor.users.contains_key(*u)).collect();
    inner.save(|s| s.security.two_factor.users.retain(|u, _| !users.contains(u)))?;
    users.iter().for_each(|u| inner.live.two_factor.forget_user(u));
    had.into_iter().for_each(|u| inner.two_factor_changed(u, false));
    Ok(())
}

/// Passwords alone are not enough for these users, also not in scripts.
pub(crate) fn gate<S>(inner: &Inner<S>, caller: &Caller, op: &panelkeel_proto::Op) -> Result<(), Failure> {
    // Here too, because every request passes, whatever way it takes afterwards.
    access::mailbox::check(caller, op)?;
    let signs_in = matches!(op, panelkeel_proto::Op::Session(names::Op::SignIn));
    let session::How::Password(service, _) = caller.how else { return crate::accounts::gate(inner, caller, op) };
    if !signs_in && needed(inner, service, caller.name()) {
        return reject(
            "This user has two-factor sign-in, so a password alone is not enough. Use an API token in programs.",
        );
    }
    crate::accounts::gate(inner, caller, op)
}

/// The code that an app shows at this time. For tests, also those of other parts.
#[doc(hidden)]
pub fn code_at(secret: &str, time: i64) -> String {
    bytes(secret).and_then(|key| code(&key, time / STEP)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From RFC 6238, appendix B, shortened to 6 digits.
    #[test]
    fn codes_match_the_standard() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let key = bytes(secret).unwrap();
        assert_eq!(key, b"12345678901234567890");
        for (time, wanted) in [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (20000000000, "353130")]
        {
            assert_eq!(code(&key, time / STEP).unwrap(), wanted);
            assert_eq!(step(secret, wanted, time), Some(time / STEP));
            assert_eq!(step(secret, wanted, time + 2 * STEP), None);
        }
        assert_eq!(step(secret, "287 082", 59 + STEP), Some(1));
        for bad in ["", "GEZDGNBV", "not base32 at all!!!!", "0189018901890189"] {
            assert!(bytes(bad).is_none(), "{bad}");
        }
    }
}
