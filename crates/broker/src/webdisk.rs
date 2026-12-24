//! Logins of the web disk. The web server asks this program about every one,
//! so that no password is kept twice and a suspension works at once.

use crate::mail::{hash_password, rules};
use crate::security::strength;
use crate::session::password_fits;
use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, dav, files, ftp, hash, internal, people, reject, store, system};
use panelkeel_proto::files::dav::{Act, Work as DavWork};
use panelkeel_proto::files::{Reply as FilesReply, Work, dav as dav_work};
use panelkeel_proto::mail::NewPassword;
use panelkeel_proto::people::Service;
use panelkeel_proto::security::Use;
use panelkeel_proto::webdisk::{CIPHERS, Encryption, Login, Op, Reply, digest};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

/// Undocumented. More would make every change of the state file slow.
const MOST_LOGINS: usize = 1000;

/// Our own names: the documented screen has two text boxes and no function.
const TLS: Key = Key::main("webdisk_tls_protocol", KeyKind::Choice(&["TLSv1.2", "TLSv1.3"]), "TLSv1.2", "webdisk");
/// The documented default without the suites that are no longer thought safe (CBC).
const CIPHER_LIST: Key = Key::main(
    "webdisk_tls_ciphers",
    KeyKind::Text(ciphers),
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
    "webdisk",
);
pub const SETTINGS: &[Key] = &[TLS, CIPHER_LIST];

fn ciphers(list: &str) -> Result<String, String> {
    let mut seen = vec![];
    for name in list.split(':').map(str::trim) {
        if !CIPHERS.contains(&name) {
            let (name, all) = (name.escape_debug(), CIPHERS.join(", "));
            return Err(format!("The web disk has no cipher “{name}”. It has: {all}."));
        }
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    // The server's certificate decides which half is of use, and it can change.
    for kind in ["-RSA-", "-ECDSA-"] {
        if !seen.iter().any(|n| n.contains(kind)) {
            let kind = kind.trim_matches('-');
            return Err(format!("The list needs at least one cipher for certificates with an {kind} key."));
        }
    }
    Ok(seen.join(":"))
}

/// By account. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, BTreeMap<String, Stored>>,
    /// Digest sign-in of the accounts' own logins.
    own: BTreeMap<String, Own>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Stored {
    /// In the form of /etc/shadow.
    pub hash: Secret,
    pub dir: String,
    pub read_only: bool,
    pub private: bool,
    /// Good for this service like the password itself, so it is kept only for who needs it.
    pub digest: Option<Secret>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Own {
    digest: Secret,
    /// A hash of the password field that it belongs to. A change of the password by any means ends it.
    stamp: String,
}

pub(crate) fn stored<'a>(state: &'a store::State, account: &str, login: &str) -> Option<&'a Stored> {
    state.webdisk.accounts.get(account)?.get(login)
}

pub(crate) fn logins<'a>(state: &'a store::State, account: &str) -> impl Iterator<Item = &'a String> {
    state.webdisk.accounts.get(account).into_iter().flat_map(|a| a.keys())
}

/// The account and the record of a login that may be used now.
pub(crate) fn may_open<'a>(state: &'a store::State, login: &str) -> Option<(&'a str, &'a Stored)> {
    let (account, stored) = state.webdisk.accounts.iter().find_map(|(a, all)| Some((a.as_str(), all.get(login)?)))?;
    let open = !people::is_blocked(state, login, Service::Webdisk);
    open.then_some((account, stored))
}

/// The digest of an account's own login, if it still belongs to the password.
pub(crate) fn own_digest(state: &store::State, account: &str, field: &str) -> Option<Secret> {
    state.webdisk.own.get(account).filter(|o| o.stamp == hash(field)).map(|o| o.digest.clone())
}

/// What this part keeps about one account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Mine {
    logins: BTreeMap<String, Stored>,
    own: Option<Own>,
}

pub(crate) fn mine(state: &store::State, account: &str) -> Mine {
    let w = &state.webdisk;
    Mine { logins: w.accounts.get(account).cloned().unwrap_or_default(), own: w.own.get(account).cloned() }
}

pub(crate) fn put_back(state: &mut store::State, account: &str, before: Mine) {
    let w = &mut state.webdisk;
    if !before.logins.is_empty() {
        w.accounts.insert(account.into(), before.logins);
    }
    if let Some(own) = before.own {
        w.own.insert(account.into(), own);
    }
}

impl Mine {
    pub(crate) fn with_digest<'a>(&'a self, account: &'a str) -> impl Iterator<Item = &'a str> {
        let others = self.logins.iter().filter(|(_, s)| s.digest.is_some()).map(|(l, _)| l.as_str());
        self.own.iter().map(move |_| account).chain(others)
    }
}

/// A digest is made with the login, so it is of no use when that `changed`.
pub(crate) fn drop_digests(state: &mut store::State, account: &str, changed: impl Fn(&str) -> bool) {
    let w = &mut state.webdisk;
    if changed(account) {
        w.own.remove(account);
    }
    for (_, stored) in w.accounts.get_mut(account).into_iter().flatten().filter(|(l, _)| changed(l)) {
        stored.digest = None;
    }
}

/// Makes the folder if it is missing, as the account's user.
fn prepare<S: system::System>(p: &Inner<S>, account: &str, dir: &str, private: Option<bool>) -> Result<(), Failure> {
    let (worker, who) = files::who(p, account)?;
    let act = Act::Look { path: String::new(), children: false };
    let work = Work::Dav(DavWork { base: dir.into(), read_only: false, private, act });
    match worker.run(&who, work).map_err(internal("make the folder of a web disk"))? {
        Ok(FilesReply::Dav(dav_work::Reply::Items(_))) => Ok(()),
        Ok(_) => reject("The folder cannot be used. It must be inside the home folder, and not a file."),
        Err(why) => Err(Failure::Rejected(why)),
    }
}

/// A folder in the home. The answer of the documented function has no colon in it.
fn folder(dir: &str, home: &str) -> Result<String, Failure> {
    if dir.contains(':') {
        return reject("The folder cannot have a colon (:) in its name.");
    }
    // Documented: `../../etc` is `etc`. Nothing leads out of the home.
    let mut parts = vec![];
    for part in dir.strip_prefix(home).filter(|r| r.is_empty() || r.starts_with('/')).unwrap_or(dir).split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    ftp::clean(&parts.join("/"), home)
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let account = match &op {
        Op::List { account }
        | Op::Add { account, .. }
        | Op::Delete { account, .. }
        | Op::Password { account, .. }
        | Op::Digest { account, .. }
        | Op::Dir { account, .. }
        | Op::Permissions { account, .. } => account.clone(),
        Op::Encryption => {
            let settings = &p.store.state.settings;
            let ciphers = settings.text(&CIPHER_LIST).split(':').map(Into::into).collect();
            return Ok(Reply::Encryption(Encryption { only_newest: settings.text(&TLS) == "TLSv1.3", ciphers }));
        }
    };
    caller.may_use(&account)?;
    let owner = p.account(&account)?.clone();
    let mine = p.store.state.webdisk.accounts.get(&account).cloned().unwrap_or_default();
    let known = |login: &str| match mine.get(login) {
        Some(stored) => Ok(stored.clone()),
        None if login == account => {
            reject("This is the account's own login. It has the account's password and shows the whole home folder.")
        }
        None => reject(format!("There is no web disk login “{}”.", login.escape_debug())),
    };
    let save = |p: &mut Inner<S>, login: String, stored: Option<Stored>| {
        p.save(|s| {
            let all = s.webdisk.accounts.entry(account.clone()).or_default();
            match stored {
                Some(stored) => drop(all.insert(login, stored)),
                None => drop(all.remove(&login)),
            }
        })
        .map(drop)
    };
    match op {
        // Answered above.
        Op::Encryption => return Err(Failure::AccessDenied),
        Op::List { .. } => {
            let field = p.system.password_field(&account).map_err(internal("read the password file"))?;
            let digest = field.is_some_and(|f| own_digest(&p.store.state, &account, &f).is_some());
            let main = Login {
                login: account.clone(),
                dir: String::new(),
                read_only: false,
                private: true,
                digest,
                main: true,
            };
            let others = mine.into_iter().map(|(login, s)| Login {
                login,
                dir: s.dir,
                read_only: s.read_only,
                private: s.private,
                digest: s.digest.is_some(),
                main: false,
            });
            return Ok(Reply::Logins(std::iter::once(main).chain(others).collect()));
        }
        Op::Add { login, password, dir, read_only, private, digest: with_digest, .. } => {
            let login = people::good_login(p, &account, &login)?;
            if mine.contains_key(&login) {
                return reject(format!("The web disk login “{login}” already exists."));
            }
            if mine.len() >= MOST_LOGINS {
                return reject(format!("An account can have at most {MOST_LOGINS} web disk logins."));
            }
            let dir = folder(&dir, &owner.home)?;
            let (hash, digest) = match password {
                NewPassword::Plain(s) => {
                    strength::require(p, Use::Webdisk, &s.0)?;
                    (hash_password(&s.0)?, with_digest.then(|| digest(&login, &s.0)))
                }
                NewPassword::Hash(_) if with_digest => {
                    return reject("Digest sign-in needs the password itself, not its hash.");
                }
                NewPassword::Hash(s) => {
                    rules::password_hash(&s.0).map_err(Failure::Rejected)?;
                    (s, None)
                }
            };
            prepare(p, &account, &dir, Some(private))?;
            save(p, login, Some(Stored { hash, dir, read_only, private, digest }))?;
        }
        Op::Delete { login, destroy, .. } => {
            let old = known(&login)?;
            if destroy {
                let others = mine.iter().filter(|(l, _)| **l != login).map(|(_, s)| s.dir.clone());
                let ftp = p.store.state.ftp.accounts.get(&account).into_iter().flatten().map(|(_, s)| s.dir.clone());
                let websites = crate::domains::websites(p, &account)
                    .into_iter()
                    .map(|w| w.docroot.trim_start_matches(&owner.home).trim_start_matches('/').to_owned());
                let used = others.chain(ftp).chain(websites).any(|d| ftp::within(&d, &old.dir));
                if old.dir.is_empty() || used {
                    return reject(
                        "The folder was not deleted, and neither was the login: a website or another login uses it too.",
                    );
                }
            }
            save(p, login.clone(), None)?;
            people::service_gone(p, &account, &login, Service::Webdisk);
        }
        Op::Password { login, password, digest: with_digest, .. } => {
            let old = known(&login)?;
            strength::require(p, Use::Webdisk, &password.0)?;
            let digest = with_digest.unwrap_or(old.digest.is_some()).then(|| digest(&login, &password.0));
            save(p, login, Some(Stored { hash: hash_password(&password.0)?, digest, ..old }))?;
        }
        Op::Digest { login, password, on, .. } if login == account => {
            // `Panel::with_password` has compared it, because a session must not help to guess it.
            let field = p.system.password_field(&account).map_err(internal("read the password file"))?;
            let own = match (on, password, field) {
                (false, ..) => None,
                (true, Some(password), Some(field)) if password_fits(&password.0, &field) => {
                    Some(Own { digest: digest(&login, &password.0), stamp: hash(&field) })
                }
                _ => return reject("Digest sign-in needs the account's present password."),
            };
            p.save(|s| match own {
                Some(own) => drop(s.webdisk.own.insert(account.clone(), own)),
                None => drop(s.webdisk.own.remove(&account)),
            })?;
        }
        Op::Digest { login, password, on, .. } => {
            let old = known(&login)?;
            let digest = match (on, password) {
                (false, _) => None,
                (true, Some(password)) if password_fits(&password.0, &old.hash.0) => Some(digest(&login, &password.0)),
                (true, _) => return reject("Digest sign-in needs the present password of this login."),
            };
            save(p, login, Some(Stored { digest, ..old }))?;
        }
        Op::Dir { login, dir, private, .. } => {
            let old = known(&login)?;
            let dir = folder(&dir, &owner.home)?;
            prepare(p, &account, &dir, private)?;
            save(p, login, Some(Stored { dir, private: private.unwrap_or(old.private), ..old }))?;
        }
        Op::Permissions { login, read_only, .. } => {
            let old = known(&login)?;
            save(p, login, Some(Stored { read_only, ..old }))?;
        }
    }
    Ok(Reply::Done)
}

/// For the password that a user of the account has for several services.
pub(crate) fn set_password<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    login: &str,
    new: &Secret,
    hash: &Secret,
    with_digest: Option<bool>,
) -> Result<(), Failure> {
    p.save(|s| {
        if let Some(stored) = s.webdisk.accounts.get_mut(account).and_then(|a| a.get_mut(login)) {
            stored.hash = hash.clone();
            stored.digest = with_digest.unwrap_or(stored.digest.is_some()).then(|| digest(login, &new.0));
        }
    })
    .map(drop)
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.live.dav = dav::Live::default();
    p.store.update(|s| {
        s.webdisk.accounts.remove(user);
        s.webdisk.own.remove(user);
    })
}

pub(crate) fn of_domain(state: &store::State, account: &str, domain: &str) -> BTreeMap<String, Stored> {
    let mut all = state.webdisk.accounts.get(account).cloned().unwrap_or_default();
    all.retain(|login, _| crate::mail::copy::at(login, domain));
    all
}

pub(crate) fn give_back<S>(p: &mut Inner<S>, account: &str, logins: BTreeMap<String, Stored>) -> std::io::Result<()> {
    if logins.is_empty() {
        return Ok(());
    }
    p.store.update(|s| s.webdisk.accounts.entry(account.into()).or_default().extend(logins))
}

/// Logins of a domain that is gone could not be changed any more.
pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, user: &str) -> Vec<String> {
    let names = crate::domains::names(&p.store.state, user);
    let stays = |login: &str| login.rsplit_once('@').is_some_and(|(_, d)| names.iter().any(|n| n == d));
    let gone: Vec<String> = logins(&p.store.state, user).filter(|l| !stays(l)).cloned().collect();
    if gone.is_empty() {
        return vec![];
    }
    let saved = p.store.update(|s| {
        if let Some(all) = s.webdisk.accounts.get_mut(user) {
            all.retain(|l, _| stays(l));
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("could not remove web disk logins of a domain: {e}");
        return vec!["The web disk logins of the domain could not be removed.".into()];
    }
    for login in &gone {
        people::service_gone(p, user, login, Service::Webdisk);
    }
    vec![format!("These web disk logins are gone: {}. Their folders are still there.", gone.join(", "))]
}
