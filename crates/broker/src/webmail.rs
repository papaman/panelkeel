//! What the webmail program gets from the panel.
//!
//! The panel keeps no password that opens a mailbox. For a webmail session it
//! makes a secret that opens this one mailbox, from this machine only. Dovecot
//! gets its hash in a file, and the secret itself stays in memory.

use crate::mail::files;
use crate::store::State;
use crate::{FakeSystem, Inner, hash, internal, now, random_text, reject, system};
use panelkeel_proto::profile::Role;
use panelkeel_proto::{Failure, Secret, session::Webmail};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Longer than a session. Sessions that are open when a secret ends get the next one.
const LONGEST: i64 = 13 * 60 * 60;
/// Dovecot looks at its files once a second.
const NOTICED: Duration = Duration::from_millis(1100);

pub(crate) struct Key {
    secret: String,
    /// A hash of the mailbox's own password field: a new password ends the secret too.
    stamp: String,
    made: i64,
    written: Instant,
}

/// By the name that signs in.
pub(crate) type Keys = HashMap<String, Key>;

pub trait System {
    /// Whether the webmail program is installed and running.
    fn has_webmail(&self) -> bool;
    /// Deletes what the webmail program kept for these mailboxes, by the names of its files.
    fn forget_webmail(&mut self, stores: &[String]) -> io::Result<()>;
    /// Gives what webmail remembers to mailboxes with another name. Repeatable.
    fn rename_webmail(&mut self, stores: &[(String, String)]) -> io::Result<()>;
}

fn path(variable: &str, usual: &str) -> PathBuf {
    std::env::var_os(variable).map_or_else(|| usual.into(), PathBuf::from)
}

impl System for system::Linux {
    fn has_webmail(&self) -> bool {
        path("PANELKEEL_WEBMAIL_SOCKET", panelkeel_proto::session::WEBMAIL_SOCKET).exists()
    }

    fn forget_webmail(&mut self, stores: &[String]) -> io::Result<()> {
        let dir = path("PANELKEEL_WEBMAIL_DATA", "/var/lib/panelkeel-webmail/data");
        for store in stores {
            for end in ["", "-wal", "-shm", "-journal"] {
                // The folder is the webmail program's. A link in it would be deleted, not followed.
                match fs::remove_file(Path::new(&dir).join(format!("{store}.db{end}"))) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn rename_webmail(&mut self, stores: &[(String, String)]) -> io::Result<()> {
        let dir = path("PANELKEEL_WEBMAIL_DATA", "/var/lib/panelkeel-webmail/data");
        for (from, to) in stores {
            // The database itself last: without it, the rest would be a part of nothing.
            for end in ["-wal", "-shm", "-journal", ""] {
                let place = |store: &str| Path::new(&dir).join(format!("{store}.db{end}"));
                match fs::rename(place(from), place(to)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub missing: bool,
    pub forgotten: Vec<String>,
}

impl System for FakeSystem {
    fn has_webmail(&self) -> bool {
        !self.webmail.missing
    }

    fn forget_webmail(&mut self, stores: &[String]) -> io::Result<()> {
        self.webmail.forgotten.extend_from_slice(stores);
        Ok(())
    }

    fn rename_webmail(&mut self, _: &[(String, String)]) -> io::Result<()> {
        Ok(())
    }
}

/// With the account in it, so that a later owner of the same address finds nothing of the first.
pub(crate) fn store_name(account: &str, login: &str) -> String {
    hash(&format!("{account}:{login}"))
}

/// The account and the password field of a mailbox that may sign in now.
pub(crate) fn may_open(
    state: &State,
    login: &str,
    system: impl Fn(&str) -> Option<String>,
) -> Option<(String, String)> {
    if let Some(a) = state.accounts.get(login) {
        let demo = state.account_part.demos.contains(login);
        return (a.suspension.is_none() && !demo && !state.nodes.is_closed(login))
            .then(|| system(login))?
            .map(|field| (login.into(), field));
    }
    let (account, b) = state.mail.accounts.iter().find_map(|(user, m)| Some((user, m.boxes.get(login)?)))?;
    let open =
        !b.login_suspended && !state.nodes.is_closed(account) && state.accounts.get(account)?.suspension.is_none();
    open.then(|| (account.clone(), b.hash.0.clone()))
}

/// The file for Dovecot: only secrets of mailboxes that may still sign in with the same password.
pub(crate) fn file(keys: &Keys, state: &State, system: impl Fn(&str) -> Option<String>) -> String {
    let line = |(login, hash, _): (String, String, i64)| {
        let account = mailbox_owner(state, &login).unwrap_or_default();
        let proxy = state.nodes.keeper_of(&account).map(files::proxy).unwrap_or_default();
        // Useless from outside, even if somebody learned it.
        format!("{login}:{{SHA256.HEX}}{hash}::::::allow_nets=127.0.0.0/8,::1/128{proxy}\n")
    };
    let own: String = hashes(keys, state, system).into_iter().map(line).collect();
    own + &crate::nodes::webmail_keys(state)
}

fn mailbox_owner(state: &State, login: &str) -> Option<String> {
    if state.accounts.contains_key(login) {
        return Some(login.into());
    }
    state.mail.accounts.iter().find(|(_, m)| m.boxes.contains_key(login)).map(|(user, _)| user.clone())
}

/// The names that sign in, the hashes of their secrets, and when each ends.
pub(crate) fn hashes(
    keys: &Keys,
    state: &State,
    system: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String, i64)> {
    let good = |login: &&String| {
        let key = &keys[*login];
        now() < key.made + LONGEST && may_open(state, login, &system).is_some_and(|(_, f)| hash(&f) == key.stamp)
    };
    let mut logins: Vec<_> = keys.keys().filter(good).collect();
    logins.sort();
    logins.into_iter().map(|l| (l.clone(), hash(&keys[l].secret), keys[l].made + LONGEST)).collect()
}

impl<S: system::System> Inner<S> {
    /// Runs when mailboxes are deleted.
    pub(crate) fn forget_webmail(&mut self, account: &str, logins: &[String]) -> io::Result<()> {
        // A later mailbox with the same name belongs to somebody else.
        self.store.update(|s| s.external.forget_mailboxes(account, logins))?;
        let stores: Vec<_> = logins.iter().map(|login| store_name(account, login)).collect();
        self.system.forget_webmail(&stores)
    }

    pub(crate) fn webmail_works(&self) -> bool {
        let on =
            self.store.state.profile.on(Role::Webmail) && !self.store.state.settings.flag(&crate::mail::NO_WEBMAIL);
        on && self.system.mail_host().is_some() && self.system.has_webmail()
    }

    pub(crate) fn open_webmail(&mut self, login: &str) -> Result<Webmail, Failure> {
        if !self.webmail_works() {
            return reject("Webmail is not installed on this server.");
        }
        let system = |user: &str| self.system.password_field(user).ok().flatten();
        let Some((account, field)) = may_open(&self.store.state, login, system) else {
            return Err(Failure::AccessDenied);
        };
        let stamp = hash(&field);
        let old = self.live.webmail.get(login);
        if old.is_none_or(|k| k.stamp != stamp || now() >= k.made + LONGEST) {
            let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            let secret = random_text(48, letters).map_err(internal("generate a secret"))?;
            let key = Key { secret, stamp, made: now(), written: Instant::now() };
            let old = self.live.webmail.insert(login.into(), key);
            if let Err(e) = self.publish_mail() {
                match old {
                    Some(old) => self.live.webmail.insert(login.into(), old),
                    None => self.live.webmail.remove(login),
                };
                return Err(internal("open the mailbox")(e));
            }
        }
        let address =
            if login.contains('@') { login.into() } else { format!("{login}@{}", self.account(&account)?.domain) };
        let key = &self.live.webmail[login];
        // The other server gets the secret's hash after this, and has to notice it too.
        let away = self.store.state.nodes.keeper_of(&account).is_some();
        let noticed = if away { NOTICED * 2 } else { NOTICED };
        Ok(Webmail {
            login: login.into(),
            store: store_name(&account, login),
            account,
            address,
            secret: Secret(key.secret.clone()),
            ready_in_ms: noticed.saturating_sub(key.written.elapsed()).as_millis() as u64,
        })
    }
}
