//! The further users of an account. A subaccount has one password for its
//! mailbox, FTP login and web disk. A team user is a subaccount that can also
//! sign in to the panel, where `access::team` decides what their roles open.
//!
//! The services stay with their parts. This part only knows which of their
//! logins belong to a user, and passes a new password on to them.

mod history;
#[cfg(test)]
mod tests;

use crate::mail::hash_password;
use crate::security::strength;
use crate::settings::{Key, KeyKind};
use crate::{
    Caller, Inner, access, features, ftp, hash, internal, mail, now, random_text, reject, session, store, system,
    validate, webdisk,
};
pub(crate) use history::note;
use panelkeel_proto::mail::{Change as MailChange, NewPassword, Op as MailOp, Quota};
use panelkeel_proto::security::Use;
use panelkeel_proto::{Failure, Secret, ftp as ftp_ops, people::*, webdisk as disk_ops};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// The name is the documented one.
const API_LOG: Key = Key::main("enable_api_log", KeyKind::Flag, "0", "history of teams");
/// Whether the message about a new user holds a link. Documented, as is the next one.
const INVITE: Key = Key::main("invite_sub", KeyKind::Flag, "1", "users of accounts");
const RESET: Key = Key::main("resetpass_sub", KeyKind::Flag, "1", "users of accounts");
pub const SETTINGS: &[Key] = &[API_LOG, INVITE, RESET];

/// Undocumented how long a link works.
const LINK_LIFETIME: i64 = 3 * 86400;
/// Documented for notes and reasons.
const LONGEST_NOTE: usize = 100;
/// Undocumented. More would make every change of the state file slow.
const MOST_USERS: usize = 1000;
/// The languages of the screens.
const LANGUAGES: &[&str] = &["en"];

/// By account. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, People>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct People {
    /// By complete name, in lower case.
    users: BTreeMap<String, Person>,
    /// Logins of services that nobody wants to link.
    dismissed: BTreeMap<String, BTreeSet<Service>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Person {
    real_name: String,
    /// The contact address of a team user.
    alternate_email: String,
    guid: String,
    created_at: i64,
    /// In the form of /etc/shadow.
    hash: Secret,
    /// Whether anybody knows the password.
    has_password: bool,
    link: Option<Link>,
    linked: BTreeSet<Service>,
    team: Option<Team>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Link {
    /// The link itself is only in the message.
    hash: String,
    until: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Team {
    second_contact: String,
    roles: BTreeSet<Role>,
    notes: String,
    locale: String,
    expires_at: Option<i64>,
    expire_reason: String,
    suspended_at: Option<i64>,
    suspend_reason: String,
    last_sign_in: Option<i64>,
}

impl Team {
    fn is_open(&self) -> bool {
        self.suspended_at.is_none() && self.expires_at.is_none_or(|at| at > now())
    }
}

/// A team user who is signed in.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Member {
    pub login: String,
    pub roles: BTreeSet<Role>,
}

fn find<'a>(state: &'a store::State, login: &str) -> Option<(&'a str, &'a Person)> {
    let login = login.to_ascii_lowercase();
    state.people.accounts.iter().find_map(|(account, p)| Some((account.as_str(), p.users.get(&login)?)))
}

/// The account that has this user.
pub(crate) fn account_of<'a>(state: &'a store::State, login: &str) -> Option<&'a str> {
    if login.contains('@') { find(state, login).map(|(account, _)| account) } else { None }
}

/// The account and the roles of a team user who may sign in to the panel now.
pub(crate) fn may_sign_in<'a>(state: &'a store::State, login: &str) -> Option<(&'a str, Member)> {
    let (account, person) = find(state, login)?;
    let team = person.team.as_ref().filter(|t| t.is_open())?;
    state.accounts.get(account).filter(|a| a.suspension.is_none())?;
    Some((account, Member { login: login.to_ascii_lowercase(), roles: team.roles.clone() }))
}

/// The hash of the password of a team user who may sign in now.
pub(crate) fn password_field(state: &store::State, login: &str) -> Option<String> {
    may_sign_in(state, login)?;
    find(state, login).filter(|(_, p)| p.has_password).map(|(_, p)| p.hash.0.clone())
}

/// Whether a login of a service belongs to a team user who is suspended or expired.
pub(crate) fn is_blocked(state: &store::State, login: &str, service: Service) -> bool {
    find(state, login)
        .is_some_and(|(_, p)| p.linked.contains(&service) && p.team.as_ref().is_some_and(|t| !t.is_open()))
}

/// Remembers the time. Not worth an error: the person is in.
pub(crate) fn signed_in<S: system::System>(p: &mut Inner<S>, account: &str, login: &str) {
    let saved = p.store.update(|s| {
        if let Some(team) = person_mut(s, account, login).and_then(|p| p.team.as_mut()) {
            team.last_sign_in = Some(now());
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("could not note a sign-in: {e}");
    }
}

fn person_mut<'a>(state: &'a mut store::State, account: &str, login: &str) -> Option<&'a mut Person> {
    state.people.accounts.get_mut(account)?.users.get_mut(login)
}

fn no_user<T>(login: &str) -> Result<T, Failure> {
    reject(format!("There is no user “{}”.", login.escape_debug()))
}

fn person<S>(p: &Inner<S>, account: &str, login: &str) -> Result<Person, Failure> {
    match p.store.state.people.accounts.get(account).and_then(|a| a.users.get(login)) {
        Some(person) => Ok(person.clone()),
        None => no_user(login),
    }
}

fn member<S>(p: &Inner<S>, account: &str, login: &str) -> Result<(Person, Team), Failure> {
    let person = person(p, account, login)?;
    match person.team.clone() {
        Some(team) => Ok((person, team)),
        None => reject(format!("“{login}” is not a team user.")),
    }
}

/// The complete name in lower case, if it is a good one on a domain of the account.
pub(crate) fn good_login<S: system::System>(p: &Inner<S>, account: &str, login: &str) -> Result<String, Failure> {
    let login = login.to_ascii_lowercase();
    let Some((name, domain)) = login.split_once('@') else { return reject("The name needs a domain.") };
    let good = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if name.is_empty() || name.len() > 64 || !name.bytes().all(good) || name.starts_with(['.', '-']) {
        return reject(format!(
            "“{}” is not a good name. Use letters, digits, dots, hyphens and underscores.",
            name.escape_debug()
        ));
    }
    if !crate::domains::names(&p.store.state, account).iter().any(|d| d == domain) {
        return reject(format!("The domain “{}” does not belong to this account.", domain.escape_debug()));
    }
    Ok(login)
}

fn main_login<S: system::System>(p: &Inner<S>, account: &str, name: &str) -> Result<String, Failure> {
    let domain = &p.account(account)?.domain;
    // Programs give the complete name too.
    let name = name.strip_suffix(&format!("@{domain}")).unwrap_or(name);
    Ok(format!("{name}@{domain}").to_ascii_lowercase())
}

fn random_password() -> Result<Secret, Failure> {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    random_text(40, letters).map(Secret).map_err(internal("generate a password"))
}

fn check_password<S: system::System>(p: &Inner<S>, password: &Secret) -> Result<(), Failure> {
    validate::password(&password.0).map_err(Failure::Rejected)?;
    strength::require(p, Use::Virtual, &password.0)
}

fn check_text(label: &str, text: &str) -> Result<(), Failure> {
    if text.chars().count() > LONGEST_NOTE || text.chars().any(char::is_control) {
        return reject(format!("The {label} can have {LONGEST_NOTE} characters at most, all on one line."));
    }
    Ok(())
}

fn check_address(text: &str) -> Result<(), Failure> {
    if text.is_empty() { Ok(()) } else { mail::rules::address(text).map(drop).map_err(Failure::Rejected) }
}

/// The logins of the services with this name, whomever they belong to.
fn logins_of(state: &store::State, account: &str, login: &str) -> Logins {
    let mailbox = state.mail.accounts.get(account).and_then(|m| m.boxes.get(login));
    let ftp = state.ftp.accounts.get(account).and_then(|a| a.get(login));
    Logins {
        email: mailbox.map(|b| Email { quota_mb: b.quota_mb }),
        ftp: ftp.map(|f| Ftp { dir: f.dir.clone(), quota_mb: f.quota_mb }),
        webdisk: webdisk::stored(state, account, login).map(|w| WebDisk {
            dir: w.dir.clone(),
            read_only: w.read_only,
            private: w.private,
            digest: w.digest.is_some(),
        }),
    }
}

fn hash_of<'a>(state: &'a store::State, account: &str, login: &str, service: Service) -> Option<&'a Secret> {
    match service {
        Service::Email => state.mail.accounts.get(account)?.boxes.get(login).map(|b| &b.hash),
        Service::Ftp => state.ftp.accounts.get(account)?.get(login).map(|f| &f.hash),
        Service::Webdisk => webdisk::stored(state, account, login).map(|w| &w.hash),
    }
}

fn only(all: &Logins, which: impl Fn(Service) -> bool) -> Logins {
    Logins {
        email: all.email.clone().filter(|_| which(Service::Email)),
        ftp: all.ftp.clone().filter(|_| which(Service::Ftp)),
        webdisk: all.webdisk.clone().filter(|_| which(Service::Webdisk)),
    }
}

/// A login of a service is gone. A later one with its name belongs to nobody.
pub(crate) fn service_gone<S: system::System>(p: &mut Inner<S>, account: &str, login: &str, service: Service) {
    let Some(mine) = p.store.state.people.accounts.get(account) else { return };
    let linked = mine.users.get(login).is_some_and(|u| u.linked.contains(&service));
    if !linked && !mine.dismissed.get(login).is_some_and(|d| d.contains(&service)) {
        return;
    }
    let saved = p.store.update(|s| {
        if let Some(person) = person_mut(s, account, login) {
            person.linked.remove(&service);
        }
        if let Some(mine) = s.people.accounts.get_mut(account) {
            if let Some(d) = mine.dismissed.get_mut(login) {
                d.remove(&service);
            }
            mine.dismissed.retain(|_, d| !d.is_empty());
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("could not unlink a login that is gone: {e}");
    }
}

/// Gives the user and all of their services one password, and ends what is open with the old one.
/// `digest` says for the web disk whether it also keeps the form for old clients.
pub(crate) fn set_password<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    login: &str,
    new: &Secret,
    services: &Services,
) -> Result<(), Failure> {
    let person = person(p, account, login)?;
    check_password(p, new)?;
    let hash = hash_password(&new.0)?;
    let mut failed = None;
    for service in &person.linked {
        if hash_of(&p.store.state, account, login, *service).is_none() {
            continue;
        }
        let done = match service {
            Service::Email => p.set_mail_hash(account, login, &hash),
            Service::Ftp => ftp::set_hash(p, account, login, &hash),
            Service::Webdisk => webdisk::set_password(p, account, login, new, &hash, services.webdisk_digest),
        };
        if let Err(e) = done {
            failed.get_or_insert(e);
        }
    }
    p.save(|s| {
        if let Some(person) = person_mut(s, account, login) {
            (person.hash, person.has_password, person.link) = (hash, true, None);
        }
    })?;
    p.live.end_member(login);
    match failed {
        None => Ok(()),
        // The user has the new password. Repeating it also reaches the rest.
        Some(e) => Err(e),
    }
}

fn need_feature<S>(p: &Inner<S>, account: &str, feature: &str) -> Result<(), Failure> {
    if features::has(&p.store.state, account, feature) {
        return Ok(());
    }
    reject(format!("The account does not have this feature: {}.", features::name(feature)))
}

/// Makes, changes and deletes the logins of a user's services. The logins that it made
/// are in `made` even after an error, so that the caller can take them back.
fn change_services<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    (account, login): (&str, &str),
    wanted: &Services,
    password: Option<&Secret>,
    welcome: bool,
    made: &mut Vec<Service>,
) -> Result<(), Failure> {
    let there = |p: &Inner<S>, service| -> Result<bool, Failure> {
        let exists = hash_of(&p.store.state, account, login, service).is_some();
        if exists && !person(p, account, login)?.linked.contains(&service) {
            return reject(format!(
                "There is already a login “{login}” for this service ({}) that does not belong to the user. Link it first.",
                service.name()
            ));
        }
        Ok(exists)
    };
    let own = |p: &mut Inner<S>, service, made: &mut Vec<Service>| {
        made.push(service);
        p.save(|s| {
            if let Some(person) = person_mut(s, account, login) {
                person.linked.insert(service);
            }
        })
        .map(drop)
    };
    let (user, name) = (|| account.to_owned(), || login.to_owned());
    let folder = || login.split('@').next().unwrap_or(login).to_owned();
    let hash = person(p, account, login)?.hash;

    match wanted.email {
        Some(true) if !there(p, Service::Email)? => {
            need_feature(p, account, "popaccts")?;
            let (password, quota) = (NewPassword::Hash(hash.clone()), wanted.email_quota.unwrap_or(Quota::Default));
            mail::run(p, caller, MailOp::AddMailbox { account: user(), address: name(), password, quota, welcome })?;
            own(p, Service::Email, made)?;
        }
        Some(false) if there(p, Service::Email)? => {
            // The messages stay. Deleting them is for the screen of mailboxes, which says what it does.
            mail::run(p, caller, MailOp::DeleteMailbox { account: user(), address: name(), keep_files: true })?;
        }
        Some(false) => {}
        _ => {
            if let Some(quota) = wanted.email_quota
                && there(p, Service::Email)?
            {
                let change = MailChange::Quota(quota);
                mail::run(p, caller, MailOp::ChangeMailbox { account: user(), address: name(), change })?;
            }
        }
    }
    match wanted.ftp {
        Some(true) if !there(p, Service::Ftp)? => {
            need_feature(p, account, "ftpaccts")?;
            let dir = wanted.ftp_dir.clone().unwrap_or_else(folder);
            let password = NewPassword::Hash(hash.clone());
            ftp::run(p, caller, ftp_ops::Op::Add { account: user(), login: name(), password, dir, quota_mb: 0 })?;
            own(p, Service::Ftp, made)?;
        }
        Some(false) if there(p, Service::Ftp)? => {
            ftp::run(p, caller, ftp_ops::Op::Delete { account: user(), login: name(), destroy: false })?;
        }
        Some(false) => {}
        _ => {
            if let Some(dir) = wanted.ftp_dir.clone()
                && there(p, Service::Ftp)?
            {
                ftp::run(p, caller, ftp_ops::Op::Dir { account: user(), login: name(), dir })?;
            }
        }
    }
    let digest = |p: &mut Inner<S>| match (wanted.webdisk_digest, password) {
        (None, _) => Ok(()),
        (Some(on), password) => {
            let op = disk_ops::Op::Digest { account: user(), login: name(), password: password.cloned(), on };
            webdisk::run(p, caller, op).map(drop)
        }
    };
    match wanted.webdisk {
        Some(true) if !there(p, Service::Webdisk)? => {
            need_feature(p, account, "webdisk")?;
            let op = disk_ops::Op::Add {
                account: user(),
                login: name(),
                password: NewPassword::Hash(hash),
                dir: wanted.webdisk_dir.clone().unwrap_or_else(folder),
                read_only: wanted.webdisk_read_only.unwrap_or(false),
                private: wanted.webdisk_private.unwrap_or(false),
                digest: false,
            };
            webdisk::run(p, caller, op)?;
            own(p, Service::Webdisk, made)?;
            digest(p)?;
        }
        Some(false) if there(p, Service::Webdisk)? => {
            let op = disk_ops::Op::Delete { account: user(), login: name(), destroy: false };
            webdisk::run(p, caller, op)?;
        }
        Some(false) => {}
        _ => {
            let new = (&wanted.webdisk_dir, wanted.webdisk_read_only, wanted.webdisk_private, wanted.webdisk_digest);
            if !matches!(new, (None, None, None, None)) && there(p, Service::Webdisk)? {
                let old = webdisk::stored(&p.store.state, account, login).map(|w| w.dir.clone()).unwrap_or_default();
                if wanted.webdisk_dir.is_some() || wanted.webdisk_private.is_some() {
                    let (dir, private) = (wanted.webdisk_dir.clone().unwrap_or(old), wanted.webdisk_private);
                    webdisk::run(p, caller, disk_ops::Op::Dir { account: user(), login: name(), dir, private })?;
                }
                if let Some(read_only) = wanted.webdisk_read_only {
                    let op = disk_ops::Op::Permissions { account: user(), login: name(), read_only };
                    webdisk::run(p, caller, op)?;
                }
                digest(p)?;
            }
        }
    }
    Ok(())
}

/// Takes the logins of these services away from everybody.
fn remove_services<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: &str,
    login: &str,
    services: impl IntoIterator<Item = Service>,
) -> Result<(), Failure> {
    let mut none = Services::default();
    for service in services {
        match service {
            Service::Email => none.email = Some(false),
            Service::Ftp => none.ftp = Some(false),
            Service::Webdisk => none.webdisk = Some(false),
        }
    }
    change_services(p, caller, (account, login), &none, None, false, &mut vec![])
}

struct New {
    real_name: String,
    alternate_email: String,
    password: Option<Secret>,
    team: Option<Team>,
}

fn add<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    (account, login): (&str, &str),
    new: New,
    services: &Services,
    welcome: bool,
) -> Result<(), Failure> {
    let mine = p.store.state.people.accounts.get(account);
    if mine.is_some_and(|m| m.users.contains_key(login)) {
        return reject(format!("There is already a user “{login}”."));
    }
    if mine.is_some_and(|m| m.users.len() >= MOST_USERS) {
        return reject(format!("An account can have at most {MOST_USERS} users."));
    }
    if new.password.is_none() && services.webdisk_digest == Some(true) {
        return reject(
            "Digest sign-in needs the password, so it cannot be switched on for somebody who sets it later.",
        );
    }
    let (name, domain) = login.split_once('@').unwrap_or((login, ""));
    if let Some(password) = &new.password {
        check_password(p, password)?;
    }
    let has_password = new.password.is_some();
    let password = new.password.map_or_else(random_password, Ok)?;
    let created_at = now();
    let unique = hash(&random_password()?.0).to_uppercase();
    let person = Person {
        real_name: new.real_name,
        alternate_email: new.alternate_email,
        guid: format!("{}:{}:{created_at:X}:{unique}", name.to_uppercase(), domain.to_uppercase()),
        created_at,
        hash: hash_password(&password.0)?,
        has_password,
        link: None,
        linked: BTreeSet::new(),
        team: new.team,
    };
    p.save(|s| {
        s.people.accounts.entry(account.to_owned()).or_default().users.insert(login.to_owned(), person);
    })?;
    let mut made = vec![];
    let password = has_password.then_some(&password);
    let done = change_services(p, caller, (account, login), services, password, welcome, &mut made);
    if let Err(e) = done {
        if let Err(e) = remove_services(p, caller, account, login, made) {
            panelkeel_log::error!("could not take back the services of a new user: {e:?}");
        }
        forget(p, account, login)?;
        return Err(e);
    }
    Ok(())
}

fn forget<S: system::System>(p: &mut Inner<S>, account: &str, login: &str) -> Result<(), Failure> {
    p.save(|s| {
        if let Some(mine) = s.people.accounts.get_mut(account) {
            mine.users.remove(login);
        }
        s.people.accounts.retain(|_, m| !m.users.is_empty() || !m.dismissed.is_empty());
    })?;
    session::member_removed(p, account, login).map_err(internal("end the user's sessions"))
}

fn remove<S: system::System>(p: &mut Inner<S>, caller: &Caller, account: &str, login: &str) -> Result<(), Failure> {
    let person = person(p, account, login)?;
    // First, so that nobody gets in while the rest goes.
    p.live.end_member(login);
    remove_services(p, caller, account, login, person.linked)?;
    forget(p, account, login)
}

/// Sends a link with which the user sets a password. The text says who sent it and what to do.
fn send_link<S: system::System>(p: &mut Inner<S>, account: &str, login: &str, new: bool) -> Result<(), Failure> {
    let person = person(p, account, login)?;
    let key = if new { &INVITE } else { &RESET };
    if !p.store.state.settings.flag(key) {
        return reject("The administrator of this server has switched off links that set a password.");
    }
    let to = person.alternate_email.clone();
    if to.is_empty() {
        return reject("The user has no contact address.");
    }
    if p.system.mail_host().is_none() {
        return reject("No mail server is set up on this server, so the link cannot be sent.");
    }
    let code = random_password()?.0;
    let link = Link { hash: hash(&code), until: now() + LINK_LIFETIME };
    p.save(|s| {
        if let Some(person) = person_mut(s, account, login) {
            person.link = Some(link);
        }
    })?;
    let host = p.system.hostname();
    let (subject, why) = match new {
        true => ("Your new user", format!("The owner of {account} on {host} made the user {login} for you.")),
        false => (
            "A new password",
            format!("The owner of {account} on {host} asks you to set a new password for the user {login}."),
        ),
    };
    let text = format!(
        "To: {to}\nSubject: {subject}: {login}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n\
         {why}\n\nOpen this page to choose a password:\n\n\
         https://{host}:2083/setpassword?user={login}&code={code}\n\n\
         It works once, within {} days. If you did not expect this message, delete it.\n",
        LINK_LIFETIME / 86400
    );
    let owner = p.mail_owner(account)?;
    p.system.send_mail(&owner, &to, &text).map_err(internal("send the message with the link"))
}

/// The user of a link that still works. The same answer for every other one.
fn by_link<S: system::System>(p: &Inner<S>, login: &str, code: &Secret) -> Result<(String, Person), Failure> {
    let wanted = hash(&code.0);
    let found = find(&p.store.state, login).filter(|(account, person)| {
        let open = p.account(account).is_ok_and(|a| a.suspension.is_none());
        let good = person.link.as_ref().is_some_and(|l| l.hash == wanted && l.until > now());
        good && open && person.team.as_ref().is_none_or(Team::is_open)
    });
    match found {
        Some((account, person)) => Ok((account.to_owned(), person.clone())),
        None => reject("This link does not work any more. Ask the owner of the account for a new one."),
    }
}

fn most_with_roles<S: system::System>(p: &Inner<S>, account: &str) -> Result<(u64, u64), Failure> {
    let most = p.account(account)?.limits.team_users;
    let mine = p.store.state.people.accounts.get(account);
    // Suspended ones count too, as documented.
    let with_role = |u: &&Person| u.team.as_ref().is_some_and(|t| !t.roles.is_empty());
    Ok((most, mine.map_or(0, |m| m.users.values().filter(with_role).count() as u64)))
}

/// Applies a change to the record of a team user, without the services and the password.
fn change_team<S: system::System>(
    p: &Inner<S>,
    account: &str,
    contact: &mut String,
    team: &mut Team,
    change: &Change,
) -> Result<(), Failure> {
    let had_role = !team.roles.is_empty();
    if let Some(roles) = &change.roles {
        team.roles = roles.clone();
    }
    team.roles.extend(&change.add_roles);
    team.roles.retain(|r| !change.remove_roles.contains(r));
    if !team.roles.is_empty() && !had_role {
        let (most, used) = most_with_roles(p, account)?;
        if used >= most {
            return reject(format!("Your package allows {most} team users with a role."));
        }
    }
    if let Some(text) = &change.contact {
        if text.is_empty() {
            return reject("A team user needs a contact address.");
        }
        check_address(text)?;
        *contact = text.clone();
    }
    if let Some(text) = &change.second_contact {
        check_address(text)?;
        team.second_contact = text.clone();
    }
    if let Some(text) = &change.notes {
        check_text("notes", text)?;
        team.notes = text.clone();
    }
    if let Some(locale) = &change.locale {
        if !LANGUAGES.contains(&locale.as_str()) {
            return reject(format!("The panel does not have the language “{}”.", locale.escape_debug()));
        }
        team.locale = locale.clone();
    }
    match change.expires {
        Some(Expiry::Never) => (team.expires_at, team.expire_reason) = (None, String::new()),
        Some(Expiry::At(at)) if at <= now() => return reject("The date is in the past. Suspend the user instead."),
        Some(Expiry::At(at)) => (team.expires_at, team.expire_reason) = (Some(at), String::new()),
        None => {}
    }
    if let Some(text) = &change.expire_reason {
        check_text("reason", text)?;
        if team.expires_at.is_none() {
            return reject("There is no date on which the user expires, so there is no reason for it either.");
        }
        team.expire_reason = text.clone();
    }
    Ok(())
}

/// Closes or opens the services of a team user, and ends what is open.
fn block<S: system::System>(p: &mut Inner<S>, account: &str, login: &str, on: bool) -> Result<(), Failure> {
    let person = person(p, account, login)?;
    p.live.end_member(login);
    let there = |p: &Inner<S>, s| person.linked.contains(&s) && hash_of(&p.store.state, account, login, s).is_some();
    // The FTP server and the web disk ask about each sign-in. Dovecot reads a file.
    if there(p, Service::Email) {
        p.suspend_mail_login(account, login, on)?;
    }
    if on && there(p, Service::Ftp) {
        ftp::end_login(p, account, login)?;
    }
    Ok(())
}

fn shown(
    state: &store::State,
    account: &str,
    login: &str,
    person: &Person,
    team: &Team,
) -> panelkeel_proto::people::Member {
    panelkeel_proto::people::Member {
        name: login.split('@').next().unwrap_or(login).into(),
        login: login.into(),
        contact: person.alternate_email.clone(),
        second_contact: team.second_contact.clone(),
        roles: team.roles.clone(),
        notes: team.notes.clone(),
        locale: team.locale.clone(),
        created_at: person.created_at,
        expires_at: team.expires_at,
        expire_reason: team.expire_reason.clone(),
        suspended_at: team.suspended_at,
        suspend_reason: team.suspend_reason.clone(),
        last_sign_in: team.last_sign_in,
        has_password: person.has_password,
        has_second_factor: state.security.two_factor.has(login),
        services: only(&logins_of(state, account, login), |s| person.linked.contains(&s)),
    }
}

fn users(state: &store::State, account: &str) -> Vec<User> {
    let none = People::default();
    let mine = state.people.accounts.get(account).unwrap_or(&none);
    let mut names: BTreeSet<&String> = mine.users.keys().collect();
    names.extend(state.mail.accounts.get(account).into_iter().flat_map(|m| m.boxes.keys()));
    names.extend(state.ftp.accounts.get(account).into_iter().flat_map(|a| a.keys()));
    names.extend(webdisk::logins(state, account));
    let user = |login: &String| {
        let all = logins_of(state, account, login);
        let person = mine.users.get(login);
        let linked = |s| person.is_some_and(|p| p.linked.contains(&s));
        let dismissed = |s| mine.dismissed.get(login).is_some_and(|d| d.contains(&s));
        let same = |p: &Person| {
            let hashes = p.linked.iter().filter_map(|s| hash_of(state, account, login, *s));
            hashes.into_iter().all(|h| h.0 == p.hash.0)
        };
        User {
            login: login.clone(),
            own: person.map(|p| Own {
                real_name: p.real_name.clone(),
                alternate_email: p.alternate_email.clone(),
                guid: p.guid.clone(),
                created_at: p.created_at,
                same_password: same(p),
                invited_until: p.link.as_ref().map(|l| l.until),
                team: p.team.is_some(),
            }),
            linked: only(&all, linked),
            free: only(&all, |s| !linked(s) && !dismissed(s)),
            dismissed: only(&all, |s| !linked(s) && dismissed(s)),
        }
    };
    names.into_iter().map(user).collect()
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let account = match &op {
        Op::Team { account }
        | Op::AddMember { account, .. }
        | Op::ChangeMember { account, .. }
        | Op::RemoveMember { account, .. }
        | Op::SuspendMember { account, .. }
        | Op::SendLink { account, .. }
        | Op::History { account }
        | Op::Users { account }
        | Op::AddUser { account, .. }
        | Op::ChangeUser { account, .. }
        | Op::RemoveUser { account, .. }
        | Op::Link { account, .. }
        | Op::Unlink { account, .. }
        | Op::Dismiss { account, .. } => account.clone(),
        Op::Me | Op::ChangeMe { .. } | Op::Roles | Op::WhoseLink { .. } | Op::UseLink { .. } => {
            return about_the_caller(p, caller, op);
        }
    };
    caller.may_use(&account)?;
    // `access` refuses this already. Nothing here is for a team user.
    if caller.member.is_some() {
        return Err(Failure::AccessDenied);
    }
    let suspended = p.account(&account)?.suspension.is_some();
    if suspended && !op.only_reads() {
        return reject("The account is suspended.");
    }
    let state = &p.store.state;
    match op {
        Op::Team { .. } => {
            let (most, used) = most_with_roles(p, &account)?;
            let mine = state.people.accounts.get(&account).into_iter().flat_map(|m| &m.users);
            let members = mine.filter_map(|(l, u)| Some(shown(state, &account, l, u, u.team.as_ref()?))).collect();
            return Ok(Reply::Team { most, used, members });
        }
        Op::AddMember { name, invite, change, .. } => {
            let login = good_login(p, &account, &main_login(p, &account, &name)?)?;
            if change.password.is_none() && !invite {
                return reject("Give a password, or let the user set one with a link.");
            }
            let mut contact = String::new();
            let mut team = Team { locale: LANGUAGES[0].into(), ..Team::default() };
            change_team(p, &account, &mut contact, &mut team, &change)?;
            if contact.is_empty() {
                return reject("A team user needs a contact address.");
            }
            let password = change.password.clone().filter(|_| !invite);
            let new = New { real_name: String::new(), alternate_email: contact, password, team: Some(team) };
            add(p, caller, (&account, &login), new, &change.services, false)?;
            if invite {
                return Ok(invited(send_link(p, &account, &login, true)));
            }
        }
        Op::ChangeMember { name, change, .. } => {
            let login = main_login(p, &account, &name)?;
            let (person, mut team) = member(p, &account, &login)?;
            let mut contact = person.alternate_email.clone();
            change_team(p, &account, &mut contact, &mut team, &change)?;
            if change.password.is_some() && !team.is_open() {
                return reject("The user is suspended, so the password cannot be changed.");
            }
            if let Some(password) = &change.password {
                check_password(p, password)?;
            }
            p.save(|s| {
                if let Some(person) = person_mut(s, &account, &login) {
                    (person.alternate_email, person.team) = (contact, Some(team));
                }
            })?;
            change_login(p, caller, &account, &login, change.password.as_ref(), &change.services)?;
        }
        Op::RemoveMember { name, .. } => {
            let login = main_login(p, &account, &name)?;
            member(p, &account, &login)?;
            remove(p, caller, &account, &login)?;
        }
        Op::SuspendMember { name, reason, .. } => {
            let login = main_login(p, &account, &name)?;
            let (_, mut team) = member(p, &account, &login)?;
            let on = reason.is_some();
            match reason {
                Some(reason) => {
                    check_text("reason", &reason)?;
                    (team.suspended_at, team.suspend_reason) = (Some(now()), reason);
                }
                None => {
                    (team.suspended_at, team.suspend_reason) = (None, String::new());
                    // Documented: also ends an expiry.
                    if team.expires_at.is_some_and(|at| at <= now()) {
                        (team.expires_at, team.expire_reason) = (None, String::new());
                    }
                }
            }
            p.save(|s| {
                if let Some(person) = person_mut(s, &account, &login) {
                    person.team = Some(team);
                }
            })?;
            block(p, &account, &login, on)?;
        }
        Op::SendLink { login, .. } => {
            let login = if login.contains('@') { login } else { main_login(p, &account, &login)? }.to_ascii_lowercase();
            let person = person(p, &account, &login)?;
            if person.team.as_ref().is_some_and(|t| !t.is_open()) {
                return reject("The user is suspended, so the password cannot be changed.");
            }
            send_link(p, &account, &login, false)?;
        }
        Op::History { .. } => {
            let events = history::read(p, &account).map_err(internal("read the history"))?;
            return Ok(Reply::History { on: state.settings.flag(&API_LOG), events });
        }
        Op::Users { .. } => return Ok(Reply::Users(users(state, &account))),
        Op::AddUser { login, password, real_name, alternate_email, invite, welcome, services, .. } => {
            let login = good_login(p, &account, &login)?;
            check_text("name", &real_name)?;
            check_address(&alternate_email)?;
            if invite && alternate_email.is_empty() {
                return reject("The link needs an address to go to: give the user another email address.");
            }
            let new = New { real_name, alternate_email, password: Some(password), team: None };
            add(p, caller, (&account, &login), new, &services, welcome)?;
            if invite {
                return Ok(invited(send_link(p, &account, &login, true)));
            }
        }
        Op::ChangeUser { login, password, real_name, alternate_email, services, .. } => {
            let login = login.to_ascii_lowercase();
            let old = person(p, &account, &login)?;
            if password.is_some() && old.team.as_ref().is_some_and(|t| !t.is_open()) {
                return reject("The user is suspended, so the password cannot be changed.");
            }
            real_name.as_ref().map_or(Ok(()), |n| check_text("name", n))?;
            alternate_email.as_ref().map_or(Ok(()), |a| check_address(a))?;
            if old.team.is_some() && alternate_email.as_ref().is_some_and(String::is_empty) {
                return reject("A team user needs a contact address.");
            }
            if let Some(password) = &password {
                check_password(p, password)?;
            }
            p.save(|s| {
                if let Some(person) = person_mut(s, &account, &login) {
                    person.real_name = real_name.unwrap_or(old.real_name);
                    person.alternate_email = alternate_email.unwrap_or(old.alternate_email);
                }
            })?;
            change_login(p, caller, &account, &login, password.as_ref(), &services)?;
        }
        Op::RemoveUser { login, .. } => {
            let login = login.to_ascii_lowercase();
            if person(p, &account, &login)?.team.is_some() {
                return reject("This is a team user. Remove them from the team instead.");
            }
            remove(p, caller, &account, &login)?;
        }
        Op::Link { login, services, .. } => {
            let login = good_login(p, &account, &login)?;
            let missing = services.iter().find(|s| hash_of(&p.store.state, &account, &login, **s).is_none());
            if let Some(missing) = missing {
                return reject(format!("There is no login “{login}” for this service: {}.", missing.name()));
            }
            let Some(first) = services.iter().find_map(|s| hash_of(&p.store.state, &account, &login, *s)).cloned()
            else {
                return reject("Name at least one service.");
            };
            if person(p, &account, &login).is_err() {
                let new = New { real_name: String::new(), alternate_email: String::new(), password: None, team: None };
                add(p, caller, (&account, &login), new, &Services::default(), false)?;
                // The password of the first service is that of the user, until there is a new one.
                p.save(|s| {
                    if let Some(person) = person_mut(s, &account, &login) {
                        (person.hash, person.has_password) = (first, true);
                    }
                })?;
            }
            p.save(|s| {
                let mine = s.people.accounts.entry(account.clone()).or_default();
                if let Some(person) = mine.users.get_mut(&login) {
                    person.linked.extend(&services);
                }
                mine.dismissed.remove(&login);
            })?;
        }
        Op::Unlink { login, service, dismiss, .. } => {
            let login = login.to_ascii_lowercase();
            if !person(p, &account, &login)?.linked.contains(&service) {
                return reject(format!("This service does not belong to the user: {}.", service.name()));
            }
            // It must not stay closed for a reason that is not its own.
            if service == Service::Email && is_blocked(&p.store.state, &login, service) {
                p.suspend_mail_login(&account, &login, false)?;
            }
            p.save(|s| {
                let mine = s.people.accounts.entry(account.clone()).or_default();
                if let Some(person) = mine.users.get_mut(&login) {
                    person.linked.remove(&service);
                }
                if dismiss {
                    mine.dismissed.entry(login.clone()).or_default().insert(service);
                }
            })?;
        }
        Op::Dismiss { login, services, .. } => {
            let login = login.to_ascii_lowercase();
            let state = &p.store.state;
            let missing = services.iter().find(|s| hash_of(state, &account, &login, **s).is_none());
            if services.is_empty() || missing.is_some() {
                return reject(format!("There is no login “{}” for this service.", login.escape_debug()));
            }
            p.save(|s| {
                let mine = s.people.accounts.entry(account.clone()).or_default();
                mine.dismissed.entry(login.clone()).or_default().extend(services);
            })?;
        }
        Op::Me | Op::ChangeMe { .. } | Op::Roles | Op::WhoseLink { .. } | Op::UseLink { .. } => {
            return Err(Failure::AccessDenied);
        }
    }
    Ok(Reply::Done)
}

/// The user exists, whatever happened to the message.
fn invited(sent: Result<(), Failure>) -> Reply {
    match sent {
        Ok(()) => Reply::Done,
        Err(Failure::Rejected(why)) => Reply::NotSent(why),
        Err(_) => Reply::NotSent("The message was not sent.".into()),
    }
}

/// The services first, because a new one gets the user's hash of that moment.
fn change_login<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: &str,
    login: &str,
    password: Option<&Secret>,
    services: &Services,
) -> Result<(), Failure> {
    let mut first = services.clone();
    if password.is_some() {
        // It needs the new password, which comes next.
        first.webdisk_digest = None;
    }
    change_services(p, caller, (account, login), &first, None, false, &mut vec![])?;
    match password {
        Some(password) => set_password(p, account, login, password, services),
        None => Ok(()),
    }
}

fn about_the_caller<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Me => {
            let Some(me) = &caller.member else { return Ok(Reply::Me(None)) };
            let (person, team) = member(p, &caller.user, &me.login)?;
            // The notes are the owner's.
            let team = Team { notes: String::new(), ..team };
            Ok(Reply::Me(Some(Box::new(shown(&p.store.state, &caller.user, &me.login, &person, &team)))))
        }
        Op::ChangeMe { locale, contact, second_contact } => {
            let Some(me) = &caller.member else { return reject("This is only for team users.") };
            let (person, mut team) = member(p, &caller.user, &me.login)?;
            let mut address = person.alternate_email;
            let change = Change { locale, contact, second_contact, ..Change::default() };
            change_team(p, &caller.user, &mut address, &mut team, &change)?;
            p.save(|s| {
                if let Some(person) = person_mut(s, &caller.user, &me.login) {
                    (person.alternate_email, person.team) = (address, Some(team));
                }
            })?;
            Ok(Reply::Done)
        }
        Op::Roles => {
            let all = features::ids(&p.store.state).collect::<Vec<_>>();
            let of = |r| access::opened_by(r, all.iter().map(String::as_str)).into_iter().map(Into::into).collect();
            Ok(Reply::Roles(Role::ALL.into_iter().map(|r| (r, of(r))).collect()))
        }
        Op::WhoseLink { login, code } => by_link(p, &login, &code).map(|(_, u)| Reply::Link { team: u.team.is_some() }),
        Op::UseLink { login, code, password } => {
            let (account, person) = by_link(p, &login, &code)?;
            let login = login.to_ascii_lowercase();
            set_password(p, &account, &login, &password, &Services::default())?;
            panelkeel_log::info!("{login} set a password with a link");
            Ok(Reply::Link { team: person.team.is_some() })
        }
        _ => Err(Failure::AccessDenied),
    }
}

impl<S: system::System> crate::Panel<S> {
    /// Closes the services of team users whose time is over. The panel itself looks at the date at every step.
    pub fn end_expired_users(&self) {
        let mut inner = self.lock();
        let state = &inner.store.state;
        let over = |u: &Person| u.team.as_ref().is_some_and(|t| t.suspended_at.is_none() && !t.is_open());
        let all = state.people.accounts.iter().flat_map(|(a, m)| m.users.iter().map(move |(l, u)| (a, l, u)));
        let ended: Vec<_> = all.filter(|(.., u)| over(u)).map(|(a, l, _)| (a.clone(), l.clone())).collect();
        for (account, login) in ended {
            panelkeel_log::info!("the time of the team user {login} is over");
            let done = block(&mut inner, &account, &login, true).and_then(|()| {
                inner.save(|s| {
                    // Documented: the end of the time is a suspension.
                    if let Some(team) = person_mut(s, &account, &login).and_then(|p| p.team.as_mut()) {
                        (team.suspended_at, team.suspend_reason) = (team.expires_at, team.expire_reason.clone());
                    }
                })
            });
            if let Err(e) = done {
                panelkeel_log::error!("could not close the services of {login}: {e:?}");
            }
        }
    }
}

/// The history of the team has the account's name.
pub(crate) fn rename<S>(p: &Inner<S>, from: &str, to: &str) -> io::Result<()> {
    if from == to { Ok(()) } else { history::rename(p, from, to) }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let logins: Vec<String> =
        p.store.state.people.accounts.get(user).map(|m| m.users.keys().cloned().collect()).unwrap_or_default();
    for login in &logins {
        session::member_removed(p, user, login)?;
    }
    history::forget(p, user)?;
    if p.store.state.people.accounts.contains_key(user) {
        p.store.update(|s| s.people.accounts.remove(user))?;
    }
    Ok(())
}

/// The users who go with a domain. Team users do not: they belong to the main domain.
pub(crate) fn of_domain(state: &store::State, account: &str, domain: &str) -> People {
    let mut all = state.people.accounts.get(account).cloned().unwrap_or_default();
    all.users.retain(|login, person| person.team.is_none() && crate::mail::copy::at(login, domain));
    all.dismissed.retain(|login, _| crate::mail::copy::at(login, domain));
    all
}

pub(crate) fn give_back<S>(p: &mut Inner<S>, account: &str, people: People) -> io::Result<()> {
    if people.users.is_empty() && people.dismissed.is_empty() {
        return Ok(());
    }
    p.store.update(|s| {
        let mine = s.people.accounts.entry(account.into()).or_default();
        mine.users.extend(people.users);
        mine.dismissed.extend(people.dismissed);
    })
}

/// Users of a domain that is gone go with it. Team users move to the main domain, where they always belong.
pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, user: &str) -> Vec<String> {
    let names = crate::domains::names(&p.store.state, user);
    let Ok(main) = p.account(user).map(|a| a.domain.clone()) else { return vec![] };
    let Some(mine) = p.store.state.people.accounts.get(user) else { return vec![] };
    let domain = |login: &str| login.rsplit_once('@').map(|(_, d)| d.to_owned()).unwrap_or_default();
    let left = |login: &&String| {
        let team = mine.users.get(*login).is_some_and(|u| u.team.is_some());
        if team { domain(login) != main } else { !names.contains(&domain(login)) }
    };
    let logins: Vec<String> = mine.users.keys().chain(mine.dismissed.keys()).filter(left).cloned().collect();
    let mut notes = vec![];
    for login in logins {
        let new = format!("{}@{main}", login.split('@').next().unwrap_or_default());
        let mut moved = false;
        // Sessions, tokens and the second factor carry the old name.
        let done = session::member_removed(p, user, &login).and_then(|()| {
            p.store.update(|s| {
                let Some(mine) = s.people.accounts.get_mut(user) else { return };
                mine.dismissed.remove(&login);
                if let Some(person) = mine.users.remove(&login)
                    && person.team.is_some()
                    && !mine.users.contains_key(&new)
                {
                    mine.users.insert(new.clone(), Person { linked: BTreeSet::new(), ..person });
                    moved = true;
                }
            })
        });
        match done {
            Ok(()) if moved => notes.push(format!("The team user {login} is now {new}.")),
            Ok(()) => notes.push(format!("The user {login} is gone with the domain.")),
            Err(e) => panelkeel_log::error!("could not change the users of a domain: {e}"),
        }
    }
    notes
}
