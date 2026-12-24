//! Rules for certificates of websites, and for requesting them automatically.
//!
//! Certificates are public and live in the state file. Private keys live in
//! files that only root can read, one directory per account, and every lookup
//! stays inside one account's storage.

mod auto;
pub(crate) mod copy;
pub(crate) mod dcv;
mod disk;
mod names;
mod queue;
mod service;
mod stored;

pub(crate) use service::{mail_certificate, mail_names};
pub(crate) use stored::MAY_INSTALL;
pub use stored::SETTINGS;

use crate::certificates::{self, PrivateKey, covers, item_id, key_id};
use crate::sites::{self, Tls, Website};
use crate::store::Account;
use crate::{Caller, FakeSystem, Inner, Panel, domains, hooks, internal, now, reject, setup, system, validate};
use disk::Kept;
use panelkeel_proto::{Failure, Outcome, Secret, ssl::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{Duration, Instant};

/// Per account and kind, without those that the panel made. Keeps one customer from filling the state file.
pub(crate) const NO_SITE: &str = "There is no website with this domain.";
const MAX_ITEMS: usize = 100;
/// The agent says hello every minute.
const AGENT_LIFETIME: Duration = Duration::from_secs(600);
/// Work that was handed out comes back after this time if nobody finished it.
pub(crate) const LEASE: i64 = 1800;
const HOUR: i64 = 3600;
/// Documented: how long before its end a bought certificate may be replaced, if the administrator allows it.
const BOUGHT_ENDS: i64 = 3 * 24 * HOUR;
/// The limit of Let's Encrypt for one certificate.
const MAX_NAMES: usize = 100;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, Storage>,
    /// Choices for automatic certificates that differ from the defaults or were made on purpose.
    options: BTreeMap<String, bool>,
}

/// Gives the values from before an account could have several websites to its main one.
pub(crate) fn upgrade(state: &mut crate::store::State) {
    for (user, storage) in &mut state.ssl.accounts {
        if let (true, Some(a)) = (storage.sites.is_empty(), state.accounts.get(user)) {
            let (installed, check) = (storage.old_installed.take(), std::mem::take(&mut storage.old_check));
            storage.sites.insert(a.domain.clone(), SiteTls { installed, check });
        }
    }
}

/// What one account owns. The maps go by identifier.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Storage {
    certificates: BTreeMap<String, Certificate>,
    keys: BTreeMap<String, Key>,
    requests: BTreeMap<String, SigningRequest>,
    /// By the name of the website.
    sites: BTreeMap<String, SiteTls>,
    /// Domains that get no automatic certificate.
    excluded: BTreeSet<String>,
    /// When the customer last asked for a check.
    asked: i64,
    /// The kind that the customer wants for new keys.
    key_type: Option<KeyKind>,
    /// Only read, from older state files.
    #[serde(rename = "installed", skip_serializing)]
    old_installed: Option<String>,
    #[serde(rename = "check", skip_serializing)]
    old_check: Check,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct SiteTls {
    installed: Option<String>,
    check: Check,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Certificate {
    name: String,
    created: i64,
    text: String,
    chain: String,
    /// Made by the panel, so the panel may also delete it.
    automatic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Key {
    name: String,
    created: i64,
    public: PublicKey,
    automatic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SigningRequest {
    name: String,
    created: i64,
    domains: Vec<String>,
    key_id: String,
    public: PublicKey,
    text: String,
}

/// The state of automatic certificates for one website, or for the server itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Check {
    pub(crate) requested: bool,
    pub(crate) failures: u32,
    pub(crate) next: i64,
    pub(crate) problems: Vec<DatedProblem>,
    /// The names that the agent is working on.
    pub(crate) granted: Vec<String>,
    /// The key and names of its request to the authority.
    pub(crate) pending: Option<(String, Vec<String>)>,
    /// The text record that the authority looks for: its wildcard name and its value.
    pub(crate) record: Option<(String, String)>,
    /// The log of the try that is under way.
    pub(crate) log: String,
    /// The last kind of failure that somebody was told about.
    pub(crate) told: Option<String>,
}

impl Check {
    /// A name with a known problem waits for the next certificate or an administrator.
    fn waits(&self, name: &str) -> bool {
        !self.requested && self.problems.iter().any(|p| p.domain == name)
    }

    /// Ends one try. `result` is nothing if the authority issued no certificate.
    pub(crate) fn finish(&mut self, site: &str, result: Option<&Result<(), Failure>>, mut problems: Vec<Problem>) {
        let installed = matches!(result, Some(Ok(())));
        if let Some(Err(e)) = result {
            let text = match e {
                Failure::Rejected(m) => m.clone(),
                other => format!("{other:?}"),
            };
            problems.push(Problem { domain: site.into(), text });
        }
        let at = iso(now());
        let clean = |p: Problem| DatedProblem {
            domain: p.domain.chars().filter(|c| !c.is_control()).take(253).collect(),
            text: p.text.chars().filter(|c| !c.is_control()).take(500).collect(),
            at: at.clone(),
            log: self.log.clone(),
        };
        self.problems = problems.into_iter().take(MAX_NAMES).map(clean).collect();
        self.granted.clear();
        self.failures = if installed { 0 } else { self.failures.saturating_add(1) };
        // Authorities limit failures per hour, so wait 1, 2, 4, ... 24 hours.
        let wait = (HOUR << self.failures.clamp(1, 6).saturating_sub(1)).min(24 * HOUR);
        self.next = if installed { 0 } else { now() + wait };
    }
}

/// The program that requests certificates, as it last described itself.
pub(crate) struct Agent {
    seen: Instant,
    pid: u32,
    provider: Provider,
    /// It has to register at the authority again.
    register: bool,
}

/// What this part does to the operating system.
pub trait System {
    fn https_ready(&self) -> bool;
    fn store_key(&mut self, user: &str, id: &str, text: &str) -> io::Result<()>;
    fn read_key(&self, user: &str, id: &str) -> io::Result<String>;
    /// A missing key is fine.
    fn remove_key(&mut self, user: &str, id: &str) -> io::Result<()>;
    /// Stores a file that belongs to no account, and returns its path.
    fn store_generated(&mut self, name: &str, text: &str) -> io::Result<String>;
    /// The files in one of the panel's own folders.
    fn kept(&self, folder: &str) -> io::Result<Vec<Kept>>;
    /// Writes or removes one of them. A missing one is fine.
    fn keep(&mut self, folder: &str, name: &str, text: Option<&str>) -> io::Result<()>;
    /// What OpenSSL says about a key, a request or a certificate.
    fn explain(&self, item: Item, text: &str) -> io::Result<String>;
    /// The key in a form that needs the passphrase.
    fn lock_key(&mut self, key: &str, passphrase: &str) -> io::Result<String>;
    /// Certificates of the authorities that this system trusts.
    fn authorities(&self) -> Vec<Vec<u8>>;
    fn publish_challenge(&mut self, token: &str, response: &str) -> io::Result<()>;
    fn remove_challenge(&mut self, token: &str) -> io::Result<()>;
}

fn gone_is_fine(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

impl System for system::Linux {
    fn https_ready(&self) -> bool {
        sites::https_ready()
    }
    fn store_key(&mut self, user: &str, id: &str, text: &str) -> io::Result<()> {
        sites::put_private(&sites::key_path(user, id), text)
    }
    fn read_key(&self, user: &str, id: &str) -> io::Result<String> {
        std::fs::read_to_string(sites::key_path(user, id))
    }
    fn remove_key(&mut self, user: &str, id: &str) -> io::Result<()> {
        gone_is_fine(std::fs::remove_file(sites::key_path(user, id)))
    }
    fn store_generated(&mut self, name: &str, text: &str) -> io::Result<String> {
        let path = sites::system_path(name);
        sites::put_private(&path, text)?;
        Ok(path.display().to_string())
    }
    fn kept(&self, folder: &str) -> io::Result<Vec<Kept>> {
        disk::list(folder)
    }
    fn keep(&mut self, folder: &str, name: &str, text: Option<&str>) -> io::Result<()> {
        let path = disk::path(folder, name)?;
        match text {
            Some(text) => sites::put_private(&path, text),
            None => gone_is_fine(std::fs::remove_file(path)),
        }
    }
    fn explain(&self, item: Item, text: &str) -> io::Result<String> {
        disk::explain(item, text)
    }
    fn lock_key(&mut self, key: &str, passphrase: &str) -> io::Result<String> {
        disk::lock_key(key, passphrase)
    }
    fn authorities(&self) -> Vec<Vec<u8>> {
        disk::authorities()
    }
    fn publish_challenge(&mut self, token: &str, response: &str) -> io::Result<()> {
        let dir = std::path::Path::new(sites::CHALLENGES);
        std::fs::create_dir_all(dir)?;
        // Left behind by an agent that stopped half way.
        for old in std::fs::read_dir(dir)?.flatten() {
            let age = old.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > Duration::from_secs(LEASE as u64)) {
                let _ = std::fs::remove_file(old.path());
            }
        }
        std::fs::write(dir.join(token), response)
    }
    fn remove_challenge(&mut self, token: &str) -> io::Result<()> {
        gone_is_fine(std::fs::remove_file(std::path::Path::new(sites::CHALLENGES).join(token)))
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// User and key identifier, then the key.
    pub keys: BTreeMap<(String, String), String>,
    pub challenges: BTreeMap<String, String>,
    pub no_https: bool,
    /// Folder and name, then the time and the text.
    pub kept: BTreeMap<(String, String), (i64, String)>,
    pub authorities: Vec<Vec<u8>>,
}

impl System for FakeSystem {
    fn https_ready(&self) -> bool {
        !self.ssl.no_https
    }
    fn store_key(&mut self, user: &str, id: &str, text: &str) -> io::Result<()> {
        self.ssl.keys.insert((user.into(), id.into()), text.into());
        Ok(())
    }
    fn read_key(&self, user: &str, id: &str) -> io::Result<String> {
        self.ssl.keys.get(&(user.into(), id.into())).cloned().ok_or(io::ErrorKind::NotFound.into())
    }
    fn remove_key(&mut self, user: &str, id: &str) -> io::Result<()> {
        self.ssl.keys.remove(&(user.into(), id.into()));
        Ok(())
    }
    fn store_generated(&mut self, name: &str, text: &str) -> io::Result<String> {
        let (folder, file) = name.split_once('/').unwrap_or(("", name));
        self.keep(folder, file, Some(text))?;
        Ok(format!("/fake/{name}"))
    }
    fn kept(&self, folder: &str) -> io::Result<Vec<Kept>> {
        let all = self.ssl.kept.iter().filter(|((f, _), _)| f == folder);
        Ok(all.map(|((_, name), (at, text))| Kept { name: name.clone(), changed: *at, text: text.clone() }).collect())
    }
    fn keep(&mut self, folder: &str, name: &str, text: Option<&str>) -> io::Result<()> {
        let key = (folder.to_owned(), name.to_owned());
        match text {
            Some(text) => drop(self.ssl.kept.insert(key, (now(), text.into()))),
            None => drop(self.ssl.kept.remove(&key)),
        }
        Ok(())
    }
    fn explain(&self, item: Item, _: &str) -> io::Result<String> {
        Ok(disk::fake_explain(item))
    }
    fn lock_key(&mut self, _: &str, _: &str) -> io::Result<String> {
        Ok("-----BEGIN ENCRYPTED PRIVATE KEY-----\n".into())
    }
    fn authorities(&self) -> Vec<Vec<u8>> {
        self.ssl.authorities.clone()
    }
    fn publish_challenge(&mut self, token: &str, response: &str) -> io::Result<()> {
        self.ssl.challenges.insert(token.into(), response.into());
        Ok(())
    }
    fn remove_challenge(&mut self, token: &str) -> io::Result<()> {
        self.ssl.challenges.remove(token);
        Ok(())
    }
}

impl Certificate {
    fn der(&self) -> Result<Vec<u8>, String> {
        certificates::split(&self.text)?.pop().ok_or("The stored certificate is empty.".into())
    }

    fn info(&self, user: &str, installed: bool) -> Option<CertificateInfo> {
        let mut info = certificates::describe(&self.der().ok()?).ok()?;
        info.user = user.into();
        info.name = self.name.clone();
        info.created = self.created;
        info.automatic = self.automatic && !info.self_signed;
        info.installed = installed;
        Some(info)
    }
}

impl Storage {
    fn infos(&self, user: &str) -> Vec<CertificateInfo> {
        self.certificates.iter().filter_map(|(id, c)| c.info(user, self.in_use(id))).collect()
    }

    fn in_use(&self, certificate: &String) -> bool {
        self.sites.values().any(|s| s.installed.as_ref() == Some(certificate))
    }

    fn installed(&self, site: &str) -> Option<(&String, &Certificate)> {
        self.certificates.get_key_value(self.sites.get(site)?.installed.as_ref()?)
    }

    fn check(&self, site: &str) -> Check {
        self.sites.get(site).map(|s| s.check.clone()).unwrap_or_default()
    }

    fn add_key(&mut self, id: String, key: &PublicKey, created: i64, automatic: bool) {
        self.keys.insert(id, Key { name: key_label(key, created), created, public: key.clone(), automatic });
    }

    /// Forgets what the panel made itself and no longer uses. Returns the keys to delete.
    fn prune(&mut self) -> Vec<String> {
        let used: BTreeSet<String> = self.sites.values().filter_map(|s| s.installed.clone()).collect();
        let without: Vec<&String> = self.sites.iter().filter(|(_, s)| s.installed.is_none()).map(|(n, _)| n).collect();
        let now = now();
        // A valid issued certificate stays while its website has none: it can be
        // installed again without asking for a new one.
        self.certificates.retain(|id, c| {
            !c.automatic
                || used.contains(id)
                || !without.is_empty()
                    && c.info("", false).is_some_and(|i| {
                        let fits = |site: &&String| i.domains.iter().any(|d| covers(d, site));
                        !i.self_signed && i.not_after > now && without.iter().any(fits)
                    })
        });
        let used: BTreeSet<String> =
            self.certificates.values().filter_map(|c| c.info("", false)).map(|i| key_id(&i.key)).collect();
        let old: Vec<String> =
            self.keys.iter().filter(|(id, k)| k.automatic && !used.contains(*id)).map(|(id, _)| id.clone()).collect();
        self.keys.retain(|id, _| !old.contains(id));
        old
    }
}

fn find<T>(items: &BTreeMap<String, T>, which: &Which, name: impl Fn(&T) -> &str) -> Result<String, Failure> {
    let missing = || Failure::Rejected("There is no stored item with this identifier or name.".into());
    match which {
        Which::Id(id) => items.contains_key(id).then(|| id.clone()).ok_or_else(missing),
        Which::Name(wanted) => {
            let mut found = items.iter().filter(|(_, i)| name(i) == wanted).map(|(id, _)| id);
            match (found.next(), found.next()) {
                (Some(id), None) => Ok(id.clone()),
                (None, _) => Err(missing()),
                _ => reject("More than one stored item has this name. Use its identifier."),
            }
        }
    }
}

fn room<T>(items: &BTreeMap<String, T>, id: &str, automatic: impl Fn(&T) -> bool) -> Result<(), Failure> {
    if items.values().filter(|i| !automatic(i)).count() < MAX_ITEMS || items.contains_key(id) {
        Ok(())
    } else {
        reject("The account's certificate storage is full. Delete something first.")
    }
}

/// The name for a new item: the given one, or a default.
fn label(given: &str, default: impl FnOnce() -> String) -> Result<String, Failure> {
    validate::line("friendly name", given, 200).map_err(Failure::Rejected)?;
    Ok(if given.is_empty() { default() } else { given.into() })
}

fn key_label(key: &PublicKey, at: i64) -> String {
    let kind = match key {
        PublicKey::Rsa { bits, .. } => format!("RSA {bits}"),
        PublicKey::Ec { curve, .. } => format!("ECDSA {curve}"),
    };
    let at = chrono::DateTime::from_timestamp(at, 0).unwrap_or_default();
    format!("{kind}, {}", at.format("%Y-%m-%d %H:%M:%S"))
}

fn iso(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S.000Z").to_string()
}

fn check_subject(subject: &mut Subject) -> Result<(), Failure> {
    if subject.domains.is_empty() || subject.domains.len() > 100 {
        return reject("Give 1 to 100 domains.");
    }
    for d in &mut subject.domains {
        let (star, bare) = d.strip_prefix("*.").map_or(("", d.as_str()), |b| ("*.", b));
        *d = format!("{star}{}", validate::domain(bare).map_err(Failure::Rejected)?);
    }
    let country = subject.country.as_bytes();
    if !country.is_empty() && !(country.len() == 2 && country.iter().all(u8::is_ascii_uppercase)) {
        return reject("The country must be a code of two capital letters.");
    }
    // The limits of the X.509 standard.
    for (name, text, max) in [
        ("state", &subject.state, 128),
        ("locality", &subject.locality, 128),
        ("organization", &subject.organization, 64),
        ("organizational unit", &subject.unit, 64),
    ] {
        validate::line(name, text, max).map_err(Failure::Rejected)?;
    }
    validate::email(&subject.email).map_err(Failure::Rejected)
}

/// The certificate that a website uses.
pub(crate) fn tls<S: system::System>(inner: &Inner<S>, user: &str, site: &str) -> Option<Tls> {
    let (_, c) = inner.store.state.ssl.accounts.get(user)?.installed(site)?;
    Some(Tls { key_id: key_id(&c.info(user, true)?.key), certificates: format!("{}{}", c.text, c.chain) })
}

/// Whether browsers accept the website's certificate for all these names.
pub(crate) fn trusted<S: system::System>(inner: &Inner<S>, user: &str, w: &Website) -> bool {
    let installed = inner.store.state.ssl.accounts.get(user).and_then(|s| s.installed(&w.name));
    installed.and_then(|(_, c)| c.info(user, true)).is_some_and(|i| {
        let covered = |n: &String| i.domains.iter().any(|d| covers(d, n));
        !i.self_signed && i.not_after > now() && w.names().iter().all(covered)
    })
}

/// Follows a change of the account's websites, before it is published: a
/// certificate for each new one, and nothing left for those that are gone.
pub(crate) fn websites_changed<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    let websites = domains::websites(inner, user);
    let old = inner.storage(user);
    let mut new = old.clone();
    new.sites.retain(|name, _| websites.iter().any(|w| w.name == *name));
    let mut changed = new.sites.len() != old.sites.len();
    for w in &websites {
        let names: Vec<String> = w.names().into_iter().take(MAX_NAMES).collect();
        let good = match old.installed(&w.name).and_then(|(_, c)| c.info(user, true)) {
            // An issued one stays, and automatic certificates add the new names.
            Some(i) => {
                !i.self_signed || !old.certificates[&i.id].automatic || names.iter().all(|n| i.domains.contains(n))
            }
            // Without a certificate because its owner removed it.
            None => old.sites.contains_key(&w.name),
        };
        if good {
            continue;
        }
        let key = certificates::generate_key(KeyKind::P256).map_err(io::Error::other)?;
        let subject = Subject { domains: names, ..Subject::default() };
        let der = certificates::self_signed(&subject, &key).map_err(io::Error::other)?;
        let info = certificates::describe(&der).map_err(io::Error::other)?;
        let (id, created) = (key_id(&key.public), now());
        inner.system.store_key(user, &id, &key.text)?;
        changed = true;
        new.add_key(id, &key.public, created, true);
        let text = certificates::join(&[der]);
        let entry = Certificate { name: info.name, created, text, chain: String::new(), automatic: true };
        new.certificates.insert(info.id.clone(), entry);
        new.sites.entry(w.name.clone()).or_default().installed = Some(info.id);
    }
    if changed { inner.change_storage(user, |s| *s = new) } else { Ok(()) }
}

impl State {
    /// A website keeps its certificate under its new name only if that is valid for it.
    pub(crate) fn rename_websites(&mut self, user: &str, domains: &BTreeMap<String, String>) {
        let Some(s) = self.accounts.get_mut(user) else { return };
        for (from, to) in domains {
            for below in ["", "mail."] {
                if s.excluded.remove(&format!("{below}{from}")) {
                    s.excluded.insert(format!("{below}{to}"));
                }
            }
            if let Some(old) = s.sites.remove(from) {
                let good = match s.certificates.get(old.installed.as_deref().unwrap_or_default()) {
                    Some(c) => c.info(user, true).is_some_and(|i| i.domains.iter().any(|d| covers(d, to))),
                    // Its owner removed it.
                    None => true,
                };
                if good {
                    s.sites.insert(to.clone(), SiteTls { installed: old.installed, check: Check::default() });
                }
            }
        }
    }
}

impl<S: system::System> Inner<S> {
    pub(crate) fn storage(&self, user: &str) -> Storage {
        self.store.state.ssl.accounts.get(user).cloned().unwrap_or_default()
    }

    fn change_storage(&mut self, user: &str, change: impl FnOnce(&mut Storage)) -> io::Result<()> {
        self.store.update(|s| change(s.ssl.accounts.entry(user.into()).or_default()))
    }

    /// Puts back what `storage` returned earlier. Returns the keys that were made since.
    pub(crate) fn restore_storage(&mut self, user: &str, before: Storage) -> io::Result<Vec<String>> {
        let new: Vec<String> = self.storage(user).keys.into_keys().filter(|id| !before.keys.contains_key(id)).collect();
        self.change_storage(user, |s| *s = before)?;
        Ok(new)
    }

    /// Forgets unused certificates and keys, after the websites were published without them.
    pub(crate) fn tidy_storage(&mut self, user: &str, before: &Storage) -> io::Result<()> {
        let mut unused = Vec::new();
        self.change_storage(user, |s| unused = s.prune())?;
        // Requests of websites that are gone left a key each.
        let sites = self.storage(user).sites;
        let gone = before.sites.iter().filter(|(name, _)| !sites.contains_key(*name));
        unused.extend(gone.filter_map(|(_, s)| s.check.pending.as_ref()).map(|(id, _)| id.clone()));
        self.remove_keys(user, &unused);
        Ok(())
    }

    fn change_check(&mut self, user: &str, site: &str, change: impl FnOnce(&mut Check)) -> Result<(), Failure> {
        self.save_ssl(user, |s| {
            if let Some(s) = s.sites.get_mut(site) {
                change(&mut s.check);
            }
        })
    }

    /// Every website of these accounts.
    fn all_websites(&self, accounts: &[(String, Account)]) -> Vec<(String, Account, Website)> {
        let of = |(u, a): &(String, Account)| {
            domains::websites(self, u).into_iter().map(|w| (u.clone(), a.clone(), w)).collect::<Vec<_>>()
        };
        accounts.iter().flat_map(of).collect()
    }

    /// Accounts that the caller may see.
    fn visible(&self, caller: &Caller) -> Vec<(String, Account)> {
        self.store
            .state
            .accounts
            .iter()
            .filter(|(u, _)| caller.reaches(u))
            .map(|(u, a)| (u.clone(), a.clone()))
            .collect()
    }

    /// The accounts that an operation covers: the one it names, or all that an administrator may see.
    pub(crate) fn scope(
        &self,
        caller: &Caller,
        account: &Option<String>,
        acl: &str,
    ) -> Result<Vec<(String, Account)>, Failure> {
        match account {
            Some(user) => {
                caller.may_use(user)?;
                Ok(vec![(user.clone(), self.account(user)?.clone())])
            }
            None => {
                caller.need(acl)?;
                Ok(self.visible(caller))
            }
        }
    }

    /// The account whose site answers to this name, and the name in its usual form.
    pub(crate) fn site_owner(
        &self,
        caller: &Caller,
        account: &Option<String>,
        domain: &str,
    ) -> Result<(String, Account, Website, String), Failure> {
        let domain = domains::name(domain)?;
        let websites = self.all_websites(&self.scope(caller, account, "ssl")?);
        match websites.into_iter().find(|(_, _, w)| w.names().contains(&domain)) {
            Some((user, a, w)) => Ok((user, a, w, domain)),
            None => reject(NO_SITE),
        }
    }

    fn key_text(&self, user: &str, id: &str) -> Result<Secret, Failure> {
        self.system.read_key(user, id).map(Secret).map_err(internal("read the private key"))
    }

    pub(crate) fn remove_keys(&mut self, user: &str, ids: &[String]) {
        for id in ids {
            if let Err(e) = self.system.remove_key(user, id) {
                panelkeel_log::error!("could not delete an unused key of {user}: {e}");
            }
        }
    }

    /// Changes the storage and publishes the site with the result. Nothing changes if that fails.
    fn publish_storage(&mut self, user: &str, change: impl FnOnce(&mut Storage)) -> Result<(), Failure> {
        let before = self.storage(user);
        self.change_storage(user, change).map_err(internal("save the change"))?;
        let suspended = self.account(user)?.suspension.is_some();
        let site = self.site(user, suspended)?;
        let failed = match self.system.publish_site(&site) {
            Ok(true) => None,
            Ok(false) => Some(io::Error::other("there is no web server")),
            Err(e) => Some(e),
        };
        if let Some(e) = failed {
            if let Err(undo) = self.change_storage(user, |s| *s = before.clone()) {
                panelkeel_log::error!("could not undo a certificate change of {user}: {undo}");
            }
            return Err(internal("update the website")(e));
        }
        // A certificate that the mail servers do not get yet is no reason to take it from the website.
        if self.system.mail_host().is_some()
            && let Err(e) = self.publish_mail()
        {
            panelkeel_log::error!("mail: the certificates of {user} could not be updated: {e}");
        }
        self.tidy_storage(user, &before).map_err(internal("save the change"))
    }

    /// Checks a certificate, and installs it on a website.
    #[allow(clippy::too_many_arguments)]
    fn install(
        &mut self,
        user: &str,
        site: &Website,
        domain: &str,
        certificate: &str,
        key: Option<PrivateKey>,
        chain: &str,
        automatic: bool,
    ) -> Result<Installed, Failure> {
        if !self.system.https_ready() {
            return reject("The web server is not set up for HTTPS.");
        }
        let account = self.account(user)?.clone();
        let mut given = certificates::split(certificate).map_err(Failure::Rejected)?;
        if given.is_empty() {
            return reject("There is no certificate in the text.");
        }
        let leaf = given.remove(0);
        let mut bundle =
            if chain.trim().is_empty() { Vec::new() } else { certificates::split(chain).map_err(Failure::Rejected)? };
        bundle.extend(given);
        let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
        certificates::usable(&leaf, now()).map_err(Failure::Rejected)?;
        let id = key_id(&info.key);
        let before = self.storage(user);
        match &key {
            Some(k) if key_id(&k.public) != id => return reject("The private key does not belong to the certificate."),
            None if !before.keys.contains_key(&id) => {
                return reject("The account has no private key for this certificate. Give the key too.");
            }
            _ => {}
        }
        let is_covered = |name: &String| info.domains.iter().any(|d| covers(d, name));
        if !is_covered(&domain.to_owned()) {
            return reject(format!("The certificate is not valid for {domain}."));
        }
        let chain = certificates::chain(&leaf, &bundle, now()).map_err(Failure::Rejected)?;
        if !automatic {
            room(&before.certificates, &info.id, |c| c.automatic)?;
            room(&before.keys, &id, |k| k.automatic)?;
        }

        let new_key = key.filter(|_| !before.keys.contains_key(&id));
        if let Some(k) = &new_key {
            self.system.store_key(user, &id, &k.text).map_err(internal("store the private key"))?;
        }
        let names = site.names();
        let created = now();
        let entry = Certificate {
            name: before.certificates.get(&info.id).map_or_else(|| info.name.clone(), |c| c.name.clone()),
            created: before.certificates.get(&info.id).map_or(created, |c| c.created),
            text: certificates::join(&[leaf]),
            chain: certificates::join(&chain),
            automatic,
        };
        let published = self.publish_storage(user, |s| {
            if new_key.is_some() {
                s.add_key(id.clone(), &info.key, created, automatic);
            }
            s.certificates.insert(info.id.clone(), entry);
            s.sites.entry(site.name.clone()).or_default().installed = Some(info.id.clone());
        });
        if let Err(e) = published {
            if new_key.is_some() {
                self.remove_keys(user, &[id]);
            }
            return Err(e);
        }
        let mut notes = Vec::new();
        if info.self_signed {
            notes.push("The certificate is self-signed, so browsers warn about it.".to_owned());
        } else if chain.is_empty() {
            notes.push("No chain was given. Some browsers and programs may not trust the certificate.".to_owned());
        }
        let (covered, uncovered): (Vec<String>, Vec<String>) = names.iter().cloned().partition(is_covered);
        Ok(Installed {
            user: user.into(),
            ip: account.ip,
            aliases: names.iter().filter(|n| **n != site.name).cloned().collect(),
            domain: site.name.clone(),
            certificate_id: info.id,
            key_id: id,
            covered,
            uncovered,
            extra: info.domains.iter().filter(|d| !names.iter().any(|n| covers(d, n))).cloned().collect(),
            replaced: before.installed(&site.name).is_some(),
            notes,
        })
    }

    fn uninstall(&mut self, user: &str, w: &Website) -> Result<Reply, Failure> {
        let a = self.account(user)?.clone();
        let site = self.site(user, a.suspension.is_some())?;
        let Some(host) = self.host(user, &a, w) else { return reject("This website has no certificate.") };
        let published = site.websites.iter().find(|p| p.name == w.name).unwrap_or(w);
        let configuration = sites::secure_block(&site, published);
        self.publish_storage(user, |s| s.sites.entry(w.name.clone()).or_default().installed = None)?;
        Ok(Reply::Uninstalled { host: Box::new(host), configuration })
    }

    fn host(&self, user: &str, a: &Account, w: &Website) -> Option<Host> {
        let (_, c) = self.store.state.ssl.accounts.get(user)?.installed(&w.name)?;
        Some(Host {
            user: user.into(),
            domain: w.name.clone(),
            names: w.names(),
            docroot: w.docroot.clone(),
            ip: a.ip.clone(),
            ipv6: crate::ipv6::of(&self.store.state, user),
            certificate: c.info(user, true)?,
            certificate_text: c.text.clone(),
        })
    }

    /// A stored certificate with its key from the same account.
    fn bundle(&self, user: &str, a: &Account, id: &str) -> Result<Bundle, Failure> {
        let storage = self.storage(user);
        let found = storage.certificates.get(id).and_then(|c| Some((c, c.info(user, false)?)));
        let Some((c, info)) = found else { return reject("The certificate does not exist.") };
        let key_id = key_id(&info.key);
        let key = storage.keys.contains_key(&key_id).then(|| self.key_text(user, &key_id)).transpose()?;
        Ok(Bundle {
            user: user.into(),
            domain: info.domains.first().cloned().unwrap_or_default(),
            ip: a.ip.clone(),
            certificate_id: id.into(),
            certificate: c.text.clone(),
            chain: c.chain.clone(),
            key_id,
            key,
        })
    }

    fn best(
        &self,
        caller: &Caller,
        account: Option<String>,
        domain: Option<String>,
        certificate: Option<String>,
    ) -> Result<Reply, Failure> {
        let mut accounts = self.scope(caller, &account, "ssl")?;
        let domain = domain.map(|d| domains::name(&d)).transpose()?;
        // An administrator asks about a website, so only its owner's storage counts.
        if let (None, Some(d)) = (&account, &domain) {
            accounts.retain(|(u, _)| domains::websites(self, u).iter().any(|w| w.names().contains(d)));
        }
        if let Some(text) = certificate {
            let leaf = certificates::split(&text).map_err(Failure::Rejected)?.into_iter().next();
            let Some(leaf) = leaf else { return reject("There is no certificate in the text.") };
            let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
            if domain.as_ref().is_some_and(|d| !info.domains.iter().any(|n| covers(n, d))) {
                return reject("The certificate is not valid for this domain.");
            }
            let id = key_id(&info.key);
            for (user, a) in &accounts {
                let storage = self.storage(user);
                if storage.keys.contains_key(&id) {
                    let chain = storage.certificates.get(&info.id).map(|c| c.chain.clone()).unwrap_or_default();
                    return Ok(Reply::Bundles(vec![Bundle {
                        user: user.clone(),
                        domain: info.domains.first().cloned().unwrap_or_default(),
                        ip: a.ip.clone(),
                        certificate_id: info.id,
                        certificate: certificates::join(&[leaf]),
                        chain,
                        key: Some(self.key_text(user, &id)?),
                        key_id: id,
                    }]));
                }
            }
            return reject("No account holds the private key of this certificate.");
        }
        let Some(domain) = domain else { return reject("Give a domain or a certificate.") };
        let now = now();
        for (user, a) in &accounts {
            let storage = self.storage(user);
            let best = storage
                .infos(user)
                .into_iter()
                .filter(|i| i.not_after > now && i.not_before <= now && i.domains.iter().any(|d| covers(d, &domain)))
                .max_by_key(|i| (storage.keys.contains_key(&key_id(&i.key)), !i.self_signed, i.not_after));
            if let Some(best) = best {
                return self.bundle(user, a, &best.id).map(|b| Reply::Bundles(vec![b]));
            }
        }
        reject("There is no valid certificate for this domain.")
    }

    fn save_ssl(&mut self, user: &str, change: impl FnOnce(&mut Storage)) -> Result<(), Failure> {
        self.change_storage(user, change).map_err(internal("save the change"))
    }

    fn add_key(&mut self, user: &str, name: &str, key: PrivateKey) -> Result<Reply, Failure> {
        let (id, created) = (key_id(&key.public), now());
        let storage = self.storage(user);
        room(&storage.keys, &id, |k| k.automatic)?;
        if storage.keys.contains_key(&id) {
            return reject("The account already has this key.");
        }
        let name = label(name, || key_label(&key.public, created))?;
        self.system.store_key(user, &id, &key.text).map_err(internal("store the private key"))?;
        let entry = Key { name: name.clone(), created, public: key.public.clone(), automatic: false };
        self.save_ssl(user, |s| {
            s.keys.insert(id.clone(), entry);
        })?;
        Ok(Reply::KeyCreated { info: KeyInfo { id, name, created, key: key.public }, text: Secret(key.text) })
    }

    fn generate(
        &mut self,
        subject: Subject,
        kind: KeyKind,
        certificate: bool,
        passphrase: Option<Secret>,
    ) -> Result<Reply, Failure> {
        let mut key = certificates::generate_key(kind).map_err(Failure::Rejected)?;
        let request = certificates::request(&subject, &key).map_err(Failure::Rejected)?;
        let made = if certificate {
            Some(certificates::self_signed(&subject, &key).map_err(Failure::Rejected)?)
        } else {
            None
        };
        if let Some(Secret(p)) = passphrase {
            // OpenSSL takes the first line of the file, and at most 1023 characters of it.
            if !(4..=1000).contains(&p.len()) || p.chars().any(char::is_control) {
                return reject("The passphrase must have 4 to 1000 characters and no line breaks.");
            }
            key.text = self.system.lock_key(&key.text, &p).map_err(internal("lock the private key"))?;
        }
        let first = subject.domains.first().cloned().unwrap_or_default();
        let mut store = |id: String, kind: &str, text: String| {
            let path = self.system.store_generated(&format!("{kind}s/{id}.{kind}"), &text);
            path.map(|path| Generated { id, path, text: Secret(text) }).map_err(internal("store the generated files"))
        };
        Ok(Reply::Generated {
            request: store(item_id(&first, &key.public, None, &request), "csr", certificates::request_text(&request))?,
            certificate: made
                .map(|der| {
                    let id = certificates::describe(&der).map_err(Failure::Rejected)?.id;
                    store(id, "crt", certificates::join(&[der]))
                })
                .transpose()?,
            key: store(key_id(&key.public), "key", key.text)?,
            hostname: self.system.hostname(),
        })
    }

    fn agent(&self) -> Result<&Agent, Failure> {
        match &self.autossl {
            Some(a) if a.seen.elapsed() < AGENT_LIFETIME => Ok(a),
            _ => reject("Automatic certificates are not running on this server."),
        }
    }

    /// Whether automatic certificates may replace the current one. One that the
    /// customer installed is replaced only when browsers refuse it anyway.
    /// An authority checks a wildcard only over the DNS, so its zone must be here.
    fn replaceable(&self, user: &str, site: &str) -> bool {
        let active = self.store.state.accounts.get(user).is_some_and(|a| a.suspension.is_none());
        let Some(storage) = self.store.state.ssl.accounts.get(user).filter(|s| active && s.sites.contains_key(site))
        else {
            return false;
        };
        let current = storage.installed(site).and_then(|(_, c)| c.info(user, true));
        site.strip_prefix("*.").is_none_or(|d| crate::dns::zone_of(self, user, d).is_some())
            && current.is_none_or(|c| {
                let soon = if self.store.state.ssl.may_replace_bought() { BOUGHT_ENDS } else { 0 };
                c.self_signed || c.automatic || c.not_after <= now() + soon
            })
    }

    /// The names of a website that need an automatic certificate now.
    fn wanted(&self, user: &str, site: &str) -> Option<Work> {
        if !self.replaceable(user, site) {
            return None;
        }
        let website = domains::websites(self, user).into_iter().find(|w| w.name == site)?;
        let storage = self.store.state.ssl.accounts.get(user)?;
        let names = website.names().into_iter().chain(self.mail_names(user, &website));
        let names = names.filter(|n| !storage.excluded.contains(n));
        let names: Vec<String> = names.take(MAX_NAMES).collect();
        let current = storage.installed(site).and_then(|(_, c)| c.info(user, true));
        let check = &storage.sites.get(site)?.check;
        let good = current
            .filter(|c| !c.self_signed && c.automatic && c.not_after - now() >= (c.not_after - c.not_before) / 3);
        let (covered, missing): (Vec<String>, Vec<String>) =
            names.iter().cloned().partition(|n| good.as_ref().is_some_and(|c| c.domains.iter().any(|d| covers(d, n))));
        let needed = good.is_none() || missing.iter().any(|n| !check.waits(n));
        let work = Work { user: user.into(), site: site.into(), names, covered };
        (needed && !work.names.is_empty()).then_some(work)
    }

    /// Puts back an issued certificate that is still good, instead of asking for a new one.
    fn reuse(&mut self, user: &str, site: &str, names: &[String]) -> bool {
        let storage = self.storage(user);
        let check = storage.check(site);
        let names: Vec<&String> = names.iter().filter(|n| !check.waits(n)).collect();
        if names.is_empty() {
            return false;
        }
        let good = storage.infos(user).into_iter().find(|i| {
            i.automatic
                && !i.installed
                && i.not_after - now() > (i.not_after - i.not_before) / 3
                && names.iter().all(|n| i.domains.iter().any(|d| covers(d, n)))
        });
        let website = domains::websites(self, user).into_iter().find(|w| w.name == site);
        let (Some(i), Some(website)) = (good, website) else { return false };
        let (c, domain) = (storage.certificates[&i.id].clone(), names[0].clone());
        match self.install(user, &website, &domain, &c.text, None, &c.chain, true) {
            Ok(_) => true,
            Err(e) => {
                panelkeel_log::error!("could not install the stored certificate of {user} again: {e:?}");
                false
            }
        }
    }

    fn next_work(&mut self) -> Result<Reply, Failure> {
        if let Some(work) = setup::next_work(self)? {
            return Ok(Reply::Work(Some(work)));
        }
        let all = self.store.state.ssl.accounts.iter().flat_map(|(u, s)| s.sites.iter().map(move |(n, s)| (u, n, s)));
        let mut due: Vec<(bool, i64, String, String)> = all
            .map(|(user, site, s)| (!s.check.requested, s.check.next, user.clone(), site.clone()))
            .filter(|(later, next, ..)| !later || *next <= now())
            .collect();
        due.sort();
        for (later, _, user, site) in due {
            match self.wanted(&user, &site) {
                Some(work) if !self.reuse(&user, &site, &work.names) => {
                    self.remove_record(&user, &site)?;
                    let log = self.begin_log(&work);
                    self.change_check(&work.user, &work.site, |c| {
                        (c.requested, c.next) = (false, now() + LEASE);
                        c.granted = work.names.clone();
                        c.log = log;
                    })?;
                    return Ok(Reply::Work(Some(work)));
                }
                _ if !later => self.change_check(&user, &site, |c| c.requested = false)?,
                _ => {}
            }
        }
        Ok(Reply::Work(None))
    }

    fn agent_request(&mut self, user: &str, site: &str, names: Vec<String>) -> Result<Reply, Failure> {
        let granted = self.storage(user).check(site).granted;
        if names.is_empty() || names.iter().any(|n| !granted.contains(n)) || !self.replaceable(user, site) {
            return reject("The website needs no certificate for these names.");
        }
        let key = certificates::generate_key(self.key_type(Some(user))).map_err(Failure::Rejected)?;
        let subject = Subject { domains: names.clone(), ..Subject::default() };
        let request = certificates::request(&subject, &key).map_err(Failure::Rejected)?;
        let id = key_id(&key.public);
        self.drop_pending(user, site)?;
        self.system.store_key(user, &id, &key.text).map_err(internal("store the private key"))?;
        self.change_check(user, site, |c| c.pending = Some((id, names)))?;
        Ok(Reply::Request(certificates::request_text(&request)))
    }

    /// Forgets a request that was under way, with its key.
    fn drop_pending(&mut self, user: &str, site: &str) -> Result<(), Failure> {
        if let Some((id, _)) = self.storage(user).check(site).pending {
            self.change_check(user, site, |c| c.pending = None)?;
            self.remove_keys(user, &[id]);
        }
        Ok(())
    }

    /// The key that waits for the certificate of this website, for the hooks that are told about it.
    pub(crate) fn pending_key(&self, user: &str, site: &str) -> Option<Secret> {
        let (id, _) = self.storage(user).check(site).pending?;
        self.key_text(user, &id).ok()
    }

    /// Installs an issued certificate with the key that was made for it.
    fn agent_install(&mut self, user: &str, site: &str, text: &str) -> Result<(), Failure> {
        let Some((id, names)) = self.storage(user).check(site).pending else {
            return reject("There is no request for this website.");
        };
        let website = domains::websites(self, user).into_iter().find(|w| w.name == site);
        let Some(website) = website.filter(|_| self.replaceable(user, site)) else {
            return reject("The website no longer needs a certificate.");
        };
        let leaf = certificates::split(text).map_err(Failure::Rejected)?.into_iter().next().unwrap_or_default();
        let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
        if info.self_signed || info.domains.iter().any(|d| !names.contains(d)) {
            return reject("The certificate is not the one that was requested.");
        }
        let key = self.key_text(user, &id)?;
        let key = certificates::read_key(&key.0).map_err(Failure::Rejected)?;
        self.install(user, &website, &names[0], text, Some(key), "", true).map(|_| ())
    }

    fn agent_finished(
        &mut self,
        user: &str,
        site: &str,
        certificate: Option<String>,
        problems: Vec<Problem>,
    ) -> Result<(Result<Reply, Failure>, Vec<auto::Mail>), Failure> {
        self.account(user)?;
        self.remove_record(user, site)?;
        let before = self.before_try(user, site);
        let result = certificate.map(|text| self.agent_install(user, site, &text));
        let installed = matches!(result, Some(Ok(())));
        if installed {
            // The key now belongs to the installed certificate.
            self.change_check(user, site, |c| c.pending = None)?;
        } else {
            self.drop_pending(user, site)?;
        }
        self.change_check(user, site, |c| c.finish(site, result.as_ref(), problems))?;
        let check = self.storage(user).check(site);
        self.end_log(&check.log, &check.problems, installed);
        let notices = self.certificate_notices(user, site, before, installed);
        let reply = match result {
            Some(Err(e)) => Err(e),
            _ => Ok(Reply::Done),
        };
        Ok((reply, notices))
    }
}

pub(crate) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let known = |caller: &Caller, inner: &Inner<S>, user: &str| {
        caller.may_use(user)?;
        inner.account(user).map(|_| ())
    };
    // The public privilege chart does not list the AutoSSL functions, so only full administrators may use them.
    let administrator = |caller: &Caller| caller.need("all");
    match op {
        Op::Install { account, domain, ip, certificate, key, chain } => {
            let (user, a, site, domain) = inner.site_owner(caller, &account, &domain)?;
            if ip.is_some_and(|ip| ip != a.ip) {
                return reject("The website does not use this IP address.");
            }
            let key = key.map(|k| certificates::read_key(&k.0)).transpose().map_err(Failure::Rejected)?;
            let done = inner.install(&user, &site, &domain, &certificate, key, &chain, false)?;
            Ok(Reply::Installed(Box::new(done)))
        }
        Op::Uninstall { account, domain } => {
            let (user, _, site, _) = inner.site_owner(caller, &account, &domain)?;
            inner.uninstall(&user, &site)
        }
        Op::Hosts { account } => {
            let accounts = inner.scope(caller, &account, "ssl-info")?;
            let all = inner.all_websites(&accounts);
            Ok(Reply::Hosts(all.iter().filter_map(|(u, a, w)| inner.host(u, a, w)).collect()))
        }
        Op::HostParts => {
            let accounts = inner.scope(caller, &None, "ssl-info")?;
            let all = inner.all_websites(&accounts);
            let parts = all.iter().filter_map(|(u, a, w)| {
                let id = inner.store.state.ssl.accounts.get(u)?.installed(&w.name)?.0.clone();
                // Here the domain is the website's, not the certificate's.
                Some(inner.bundle(u, a, &id).map(|b| Bundle { domain: w.name.clone(), ..b }))
            });
            Ok(Reply::Bundles(parts.collect::<Result<_, _>>()?))
        }
        Op::Best { account, domain, certificate } => inner.best(caller, account, domain, certificate),
        Op::Certificates { account, user } => {
            let mut accounts = inner.scope(caller, &account, "ssl-info")?;
            if let Some(user) = user {
                accounts.retain(|(u, _)| *u == user);
                if accounts.is_empty() {
                    return reject("The account does not exist.");
                }
            }
            Ok(Reply::Certificates(accounts.iter().flat_map(|(u, _)| inner.storage(u).infos(u)).collect()))
        }
        Op::AddCertificate { account: user, name, certificate } => {
            known(caller, inner, &user)?;
            let mut all = certificates::split(&certificate).map_err(Failure::Rejected)?;
            if all.is_empty() {
                return reject("There is no certificate in the text.");
            }
            let leaf = all.remove(0);
            let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
            let chain = certificates::chain(&leaf, &all, now()).map_err(Failure::Rejected)?;
            let storage = inner.storage(&user);
            room(&storage.certificates, &info.id, |c| c.automatic)?;
            if storage.certificates.contains_key(&info.id) {
                return reject("The account already has this certificate.");
            }
            let entry = Certificate {
                name: label(&name, || info.name.clone())?,
                created: now(),
                text: certificates::join(&[leaf]),
                chain: certificates::join(&chain),
                automatic: false,
            };
            let shown = entry.info(&user, false).into_iter().collect();
            inner.save_ssl(&user, |s| {
                s.certificates.insert(info.id, entry);
            })?;
            Ok(Reply::Certificates(shown))
        }
        Op::RemoveCertificate { account: user, which } => {
            known(caller, inner, &user)?;
            let storage = inner.storage(&user);
            let id = find(&storage.certificates, &which, |c| &c.name)?;
            if storage.in_use(&id) {
                return reject("The certificate is in use by a website. Remove it from the website first.");
            }
            inner.save_ssl(&user, |s| {
                s.certificates.remove(&id);
            })?;
            Ok(Reply::Certificates(storage.certificates[&id].info(&user, false).into_iter().collect()))
        }
        Op::Keys { account: user } => {
            known(caller, inner, &user)?;
            Ok(Reply::Keys(inner.storage(&user).keys.into_iter().map(|(id, k)| k.info(id)).collect()))
        }
        Op::CreateKey { account: user, name, kind } => {
            known(caller, inner, &user)?;
            room(&inner.storage(&user).keys, "", |k| k.automatic)?;
            let key = certificates::generate_key(kind.unwrap_or_else(|| inner.key_type(Some(&user))))
                .map_err(Failure::Rejected)?;
            inner.add_key(&user, &name, key)
        }
        Op::AddKey { account: user, name, key } => {
            known(caller, inner, &user)?;
            let key = certificates::read_key(&key.0).map_err(Failure::Rejected)?;
            inner.add_key(&user, &name, key)
        }
        Op::RemoveKey { account: user, which } => {
            known(caller, inner, &user)?;
            let mut storage = inner.storage(&user);
            let id = find(&storage.keys, &which, |k| &k.name)?;
            if storage.infos(&user).iter().any(|i| i.installed && key_id(&i.key) == id) {
                return reject("The key is in use by a website.");
            }
            inner.save_ssl(&user, |s| {
                s.keys.remove(&id);
            })?;
            inner.system.remove_key(&user, &id).map_err(internal("delete the private key"))?;
            Ok(Reply::Keys(storage.keys.remove(&id).map(|k| k.info(id)).into_iter().collect()))
        }
        Op::Requests { account: user } => {
            known(caller, inner, &user)?;
            Ok(Reply::Requests(inner.storage(&user).requests.into_iter().map(|(id, r)| r.info(id)).collect()))
        }
        Op::CreateRequest { account: user, name, key_id, mut subject } => {
            known(caller, inner, &user)?;
            check_subject(&mut subject)?;
            let storage = inner.storage(&user);
            if !storage.keys.contains_key(&key_id) {
                return reject("The account has no private key with this identifier.");
            }
            let key = certificates::read_key(&inner.key_text(&user, &key_id)?.0).map_err(Failure::Rejected)?;
            let der = certificates::request(&subject, &key).map_err(Failure::Rejected)?;
            let first = subject.domains[0].clone();
            let id = item_id(&first, &key.public, None, &der);
            room(&storage.requests, &id, |_| false)?;
            let entry = SigningRequest {
                name: label(&name, || first)?,
                created: now(),
                domains: subject.domains,
                key_id,
                public: key.public,
                text: certificates::request_text(&der),
            };
            let info = entry.clone().info(id.clone());
            inner.save_ssl(&user, |s| {
                s.requests.insert(id, entry);
            })?;
            Ok(Reply::Requests(vec![info]))
        }
        Op::RemoveRequest { account: user, which } => {
            known(caller, inner, &user)?;
            let mut storage = inner.storage(&user);
            let id = find(&storage.requests, &which, |r| &r.name)?;
            inner.save_ssl(&user, |s| {
                s.requests.remove(&id);
            })?;
            Ok(Reply::Requests(storage.requests.remove(&id).map(|r| r.info(id)).into_iter().collect()))
        }
        Op::Generate { mut subject, kind, certificate, passphrase } => {
            if !caller.has("ssl") {
                caller.need("ssl-gencrt")?;
            }
            check_subject(&mut subject)?;
            let kind = kind.unwrap_or_else(|| inner.key_type(None));
            inner.generate(subject, kind, certificate, passphrase)
        }
        Op::AutoProvider => {
            administrator(caller)?;
            Ok(Reply::Provider(inner.agent().ok().map(|a| a.provider.clone())))
        }
        Op::AutoCheck { user } => {
            let own = user.as_ref().filter(|u| **u == caller.user).cloned();
            if own.is_none() {
                administrator(caller)?;
            }
            let pid = inner.agent()?.pid;
            // A check ignores the wait after failures, and authorities limit the whole server.
            if let Some(u) = own {
                if now() < inner.storage(&u).asked + HOUR {
                    return reject("You already asked for a check within the last hour. Try again later.");
                }
                inner.save_ssl(&u, |s| s.asked = now())?;
            }
            let everything = user.is_none();
            let users: Vec<String> = match user {
                Some(u) => inner.account(&u).map(|_| vec![u])?,
                None => inner.store.state.whole_accounts(),
            };
            let save = inner.store.update(|s| {
                if everything {
                    setup::ask_again(s);
                }
                for (_, storage) in s.ssl.accounts.iter_mut().filter(|(u, _)| users.contains(u)) {
                    storage.sites.values_mut().for_each(|s| s.check.requested = true);
                }
            });
            save.map_err(internal("save the change"))?;
            Ok(Reply::Started { pid })
        }
        Op::AutoProblems { user, domain } => {
            match &user {
                Some(u) => known(caller, inner, u)?,
                None => administrator(caller)?,
            }
            let domain = domain.map(|d| validate::domain(&d)).transpose().map_err(Failure::Rejected)?;
            let all = inner.store.state.ssl.accounts.iter().filter(|(u, _)| user.as_ref().is_none_or(|w| w == *u));
            let own = if user.is_none() { setup::problems(&inner.store.state) } else { &[] };
            let problems = all.flat_map(|(_, s)| s.sites.values()).flat_map(|s| &s.check.problems).chain(own);
            Ok(Reply::Problems(problems.filter(|p| domain.as_ref().is_none_or(|d| *d == p.domain)).cloned().collect()))
        }
        Op::AutoExcluded { user } => {
            known(caller, inner, &user)?;
            Ok(Reply::Domains(inner.storage(&user).excluded))
        }
        Op::AutoStatus { user, domain } => {
            known(caller, inner, &user)?;
            let domain = domains::name(&domain)?;
            let websites = domains::websites(inner, &user);
            let Some(website) = websites.iter().find(|w| names::may_exclude(w).contains(&domain)) else {
                return reject(format!("{domain} does not belong to the account."));
            };
            let storage = inner.storage(&user);
            let active = inner.agent().is_ok();
            let excluded = storage.excluded.contains(&domain);
            let problems = storage.check(&website.name).problems.iter().any(|p| p.domain == domain);
            // As documented: only a certificate that came from the authority renews.
            let automatic = storage
                .installed(&website.name)
                .and_then(|(_, c)| c.info(&user, true))
                .is_some_and(|c| c.automatic && !c.self_signed && c.domains.iter().any(|d| covers(d, &domain)));
            let will_renew = active && !excluded && !problems && automatic;
            Ok(Reply::Status(AutoStatus { active, excluded, problems, will_renew }))
        }
        Op::AutoExclude { user, change, domains } => {
            known(caller, inner, &user)?;
            let names: Vec<String> = domains::websites(inner, &user).iter().flat_map(names::may_exclude).collect();
            let domains = domains.iter().map(|d| domains::name(d)).collect::<Result<BTreeSet<_>, _>>()?;
            if let Some(other) = domains.iter().find(|d| !names.contains(d)) {
                return reject(format!("{other} does not belong to the account."));
            }
            inner.save_ssl(&user, |s| match change {
                Change::Add => s.excluded.extend(domains),
                Change::Remove => s.excluded.retain(|d| !domains.contains(d)),
                Change::Replace => s.excluded = domains,
            })?;
            Ok(Reply::Done)
        }
        Op::ServiceName { account, service, domain } => service::best_name(inner, caller, account, service, domain),
        Op::RebuildMail { account, reload } => {
            inner.scope(caller, &account, "ssl")?;
            if inner.system.mail_host().is_none() {
                return reject("This server has no mail service.");
            }
            inner.publish_mail().map_err(internal("write the certificates of the mail servers"))?;
            if reload {
                inner.system.reload_mail().map_err(internal("reload the mail server"))?;
            }
            let shown = if caller.is_administrator() { crate::mail::sni::paths() } else { vec![] };
            Ok(Reply::Files(shown))
        }
        Op::Enqueue(all) => {
            administrator(caller)?;
            queue::enqueue(inner, all)
        }
        op @ (Op::AutoProgress { .. }
        | Op::AutoSchedule
        | Op::AutoLogs
        | Op::AutoLog { .. }
        | Op::AutoOptions
        | Op::SetAutoOptions { .. }
        | Op::AutoRegister { .. }) => auto::run(inner, caller, op),
        op @ (Op::Show { .. }
        | Op::ShowKey { .. }
        | Op::ShowRequest { .. }
        | Op::Rename { .. }
        | Op::SelfSign { .. }
        | Op::Chain { .. }
        | Op::KeyType { .. }
        | Op::SetKeyType { .. }
        | Op::Items
        | Op::ShowGenerated { .. }
        | Op::RemoveGenerated { .. }
        | Op::Foreign { .. }) => stored::run(inner, caller, op),
        // Handled in `Panel::check_domains`, without the lock.
        Op::CheckHttp { .. } | Op::CheckDns { .. } | Op::Agent(_) => Err(Failure::AccessDenied),
    }
}

impl Key {
    fn info(self, id: String) -> KeyInfo {
        KeyInfo { id, name: self.name, created: self.created, key: self.public }
    }
}

impl SigningRequest {
    fn info(self, id: String) -> RequestInfo {
        RequestInfo {
            id,
            name: self.name,
            created: self.created,
            domains: self.domains,
            key: self.public,
            text: self.text,
        }
    }
}

impl<S: system::System> Panel<S> {
    /// Handles a request from the program that asks an authority for
    /// certificates. The caller must have checked with the kernel that the
    /// peer runs as that program's user. Nothing else is accepted from it.
    pub fn handle_agent(&self, request: panelkeel_proto::Request) -> Outcome {
        let panelkeel_proto::Request {
            auth: panelkeel_proto::Auth::AutoSsl,
            op: panelkeel_proto::Op::Ssl(Op::Agent(op)),
        } = request
        else {
            return Err(Failure::AccessDenied);
        };
        let hooked = hooks::of_agent(&self.lock(), &op);
        if let Err(e) = hooked.before(&*self.runner) {
            let (AgentOp::Finished { user, site, mut problems, .. }, Failure::Rejected(text)) = (op, &e) else {
                return Err(e);
            };
            // The website waits for its next try, as after every other problem.
            problems.push(Problem { domain: site.clone(), text: text.clone() });
            self.run_agent(AgentOp::Finished { user, site, certificate: None, problems })?;
            return Err(e);
        }
        let outcome = self.run_agent(op).map(panelkeel_proto::Reply::Ssl);
        hooked.after(&*self.runner, &outcome);
        outcome
    }

    fn run_agent(&self, op: AgentOp) -> Result<Reply, Failure> {
        let (user, site, certificate, problems) = match op {
            AgentOp::Finished { user, site, certificate, problems } => (user, site, certificate, problems),
            AgentOp::PublishRecord { user, site, name, value } => {
                return self.publish_record(&user, &site, name, value).map(|()| Reply::Done);
            }
            op => return run_agent(&mut self.lock(), op),
        };
        if user == setup::OWNER {
            return setup::finished(&mut self.lock(), certificate, problems).map(|()| Reply::Done);
        }
        let (reply, notices) = self.lock().agent_finished(&user, &site, certificate, problems)?;
        self.send_notices(notices);
        reply
    }

    /// Brings every website up to this version: its configuration, and a
    /// certificate of its own. Without changes nothing is reloaded.
    pub fn refresh_websites(&self) {
        let users = self.lock().store.state.whole_accounts();
        for user in users {
            let mut inner = self.lock();
            // Removed in the meantime.
            let Ok(suspended) = inner.account(&user).map(|a| a.suspension.is_some()) else { continue };
            let done = websites_changed(&mut inner, &user).map_err(internal("make a certificate"));
            let done = done.and_then(|()| {
                let site = inner.site(&user, suspended)?;
                inner.system.publish_site(&site).map_err(internal("update the website"))
            });
            if let Err(e) = done {
                panelkeel_log::error!("the website of {user} could not be updated: {e:?}");
            }
        }
    }
}

fn run_agent<S: system::System>(inner: &mut Inner<S>, op: AgentOp) -> Result<Reply, Failure> {
    let token_ok = |t: &str| {
        (1..=128).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    match op {
        AgentOp::Hello { directory, account, pid } => {
            for text in [&directory, &account] {
                validate::line("address", text, 500).map_err(Failure::Rejected)?;
            }
            let register = inner.autossl.as_ref().is_some_and(|a| a.register);
            let provider = Provider { directory, account };
            inner.autossl = Some(Agent { seen: Instant::now(), pid, provider, register: false });
            Ok(if register { Reply::Register } else { Reply::Done })
        }
        AgentOp::NextWork => inner.next_work(),
        AgentOp::CreateRequest { user, names, .. } if user == setup::OWNER => {
            setup::request(inner, names).map(Reply::Request)
        }
        AgentOp::CreateRequest { user, site, names } => inner.agent_request(&user, &site, names),
        AgentOp::PublishChallenge { token, response } => {
            // The file holds what the protocol defines and nothing else: the token, a dot, a thumbprint.
            let good = response.split_once('.').is_some_and(|(t, print)| t == token && token_ok(print));
            if !token_ok(&token) || !good {
                return reject("The challenge is not valid.");
            }
            inner.system.publish_challenge(&token, &response).map_err(internal("publish the challenge"))?;
            Ok(Reply::Done)
        }
        AgentOp::RemoveChallenge { token } => {
            if !token_ok(&token) {
                return reject("The challenge is not valid.");
            }
            inner.system.remove_challenge(&token).map_err(internal("remove the challenge"))?;
            Ok(Reply::Done)
        }
        AgentOp::RemoveRecord { user, site } => inner.remove_record(&user, &site).map(|()| Reply::Done),
        AgentOp::PublishRecord { .. } | AgentOp::Finished { .. } => Err(Failure::AccessDenied),
    }
}

/// Runs once the account exists. An error undoes the whole creation.
/// Makes a self-signed certificate; the site is published after this.
pub(crate) fn account_created<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    websites_changed(inner, user)
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
/// The key files go together with the website, which still needs them now.
pub(crate) fn account_removed<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    inner.store.update(|s| {
        s.ssl.accounts.remove(user);
    })
}

/// Runs after an account is suspended (`true`) or unsuspended. Must be repeatable.
/// The website shows the suspension on both ports, so there is nothing to do here.
pub(crate) fn account_suspended<S: system::System>(_: &mut Inner<S>, _user: &str, _suspended: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::tests::Authority;
    use crate::store::Store;
    use panelkeel_proto::{Auth, Op as Any, Reply as AnyReply, Request};

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        root(
            &p,
            Any::CreateAccount {
                user: "bob".into(),
                domain: "bob.example".into(),
                password: None,
                contact_email: String::new(),
                package: "default".into(),
            },
        )
        .unwrap();
        (p, dir)
    }

    #[test]
    fn values_of_older_state_files_go_to_the_main_website() {
        let (p, dir) = panel();
        let path = dir.path().join("state.json");
        drop(p);
        let mut old: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old["ssl"]["accounts"]["bob"] = serde_json::json!({ "installed": "some_id" });
        std::fs::write(&path, old.to_string()).unwrap();
        let store = Store::open(&path, "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        let p = p.inner.lock().unwrap();
        let storage = &p.store.state.ssl.accounts["bob"];
        assert_eq!(storage.sites["bob.example"].installed.as_deref(), Some("some_id"));
        assert_eq!(storage.old_installed, None);
    }

    fn root(p: &Panel<FakeSystem>, op: Any) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn agent(p: &Panel<FakeSystem>, op: AgentOp) -> Result<Reply, Failure> {
        match p.handle_agent(Request { auth: Auth::AutoSsl, op: Any::Ssl(Op::Agent(op)) })? {
            AnyReply::Ssl(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    fn work(p: &Panel<FakeSystem>) -> Option<Work> {
        match agent(p, AgentOp::NextWork).unwrap() {
            Reply::Work(w) => w,
            other => panic!("{other:?}"),
        }
    }

    /// Lets the test act as the authority: signs for the key that the broker made.
    fn issue(p: &Panel<FakeSystem>, ca: &Authority, names: &[&str], days: i64) -> String {
        let user = "bob".to_owned();
        let names_owned = names.iter().map(|n| n.to_string()).collect();
        agent(p, AgentOp::CreateRequest { user, site: "bob.example".into(), names: names_owned }).unwrap();
        let inner = p.inner.lock().unwrap();
        let (id, _) = inner.storage("bob").check("bob.example").pending.unwrap();
        let key = certificates::read_key(&inner.system.ssl.keys[&("bob".into(), id)]).unwrap();
        certificates::join(&[ca.issue(names, &key, days), ca.der.clone()])
    }

    fn finish(p: &Panel<FakeSystem>, certificate: Option<String>) -> Result<Reply, Failure> {
        agent(p, AgentOp::Finished { user: "bob".into(), site: "bob.example".into(), certificate, problems: vec![] })
    }

    fn edit(p: &Panel<FakeSystem>, change: impl FnOnce(&mut Storage)) {
        p.inner.lock().unwrap().change_storage("bob", change).unwrap();
    }

    /// The main website.
    fn main(s: &mut Storage) -> &mut SiteTls {
        s.sites.get_mut("bob.example").unwrap()
    }

    const NAMES: [&str; 2] = ["bob.example", "www.bob.example"];
    const ALL: [&str; 3] = ["bob.example", "www.bob.example", "mail.bob.example"];

    #[test]
    fn a_certificate_is_requested_installed_and_renewed() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        assert_eq!(work(&p).unwrap().names, ALL);
        assert!(work(&p).is_none(), "handed out once");
        let certificate = issue(&p, &ca, &ALL, 60);
        finish(&p, Some(certificate)).unwrap();
        {
            let inner = p.inner.lock().unwrap();
            let s = inner.storage("bob");
            assert!(s.installed("bob.example").unwrap().1.info("bob", true).unwrap().automatic);
            assert_eq!((s.certificates.len(), s.keys.len()), (1, 1), "the first, self-signed one is gone");
            assert_eq!(inner.system.ssl.keys.len(), 1);
            assert_eq!(inner.system.sites["bob"].websites[0].tls, tls(&inner, "bob", "bob.example"));
        }
        assert!(work(&p).is_none());

        // Removed by mistake: the same certificate comes back without a new request.
        let id = main(&mut p.inner.lock().unwrap().storage("bob")).installed.clone();
        let op = Op::Uninstall { account: None, domain: "bob.example".into() };
        root(&p, Any::Ssl(op)).unwrap();
        assert!(work(&p).is_none());
        assert_eq!(main(&mut p.inner.lock().unwrap().storage("bob")).installed.clone(), id);

        // Two thirds of its life are over (it began 60 days ago), so a new one is due.
        root(&p, Any::Ssl(Op::AutoCheck { user: None })).unwrap_err();
        let hello = AgentOp::Hello { directory: String::new(), account: String::new(), pid: 1 };
        agent(&p, hello).unwrap();
        edit(&p, |s| main(s).check.next = 0);
        let short = {
            edit(&p, |s| main(s).installed = None);
            edit(&p, |s| s.certificates.clear());
            work(&p).unwrap();
            issue(&p, &ca, &ALL, 20)
        };
        finish(&p, Some(short)).unwrap();
        assert!(work(&p).is_some());
    }

    #[test]
    fn a_customer_may_ask_for_a_check_once_an_hour() {
        let (p, _d) = panel();
        agent(&p, AgentOp::Hello { directory: String::new(), account: String::new(), pid: 1 }).unwrap();
        // The system's first user id.
        let ask = |user: &str| {
            let op = Any::Ssl(Op::AutoCheck { user: Some(user.into()) });
            p.handle_local_user(Request { auth: Auth::LocalUser, op }, 1001)
        };
        ask("bob").unwrap();
        assert!(p.inner.lock().unwrap().storage("bob").check("bob.example").requested);
        assert!(matches!(ask("bob"), Err(Failure::Rejected(m)) if m.contains("last hour")));
        root(&p, Any::Ssl(Op::AutoCheck { user: Some("bob".into()) })).unwrap();
        edit(&p, |s| s.asked -= HOUR);
        ask("bob").unwrap();
    }

    #[test]
    fn failures_wait_longer_each_time() {
        let (p, _d) = panel();
        for hours in [1, 2, 4, 8, 16, 24, 24] {
            work(&p).unwrap();
            finish(&p, None).unwrap();
            assert!(work(&p).is_none());
            let next = p.inner.lock().unwrap().storage("bob").check("bob.example").next;
            assert!((next - now() - hours * HOUR).abs() < 5, "{hours}");
            edit(&p, |s| main(s).check.next = 0);
        }
    }

    #[test]
    fn the_agent_can_only_do_its_work() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        let denied = |r: Outcome| assert_eq!(r.unwrap_err(), Failure::AccessDenied);
        let list = || Any::ListAccounts { search: None };
        denied(p.handle_agent(Request { auth: Auth::AutoSsl, op: list() }));
        denied(p.handle_agent(Request { auth: Auth::LocalRoot, op: list() }));
        denied(p.handle(Request { auth: Auth::AutoSsl, op: list() }, true));
        denied(root(&p, Any::Ssl(Op::Agent(AgentOp::NextWork))));

        // Without work there is nothing to request or install.
        let request = |names: &[&str]| {
            let names = names.iter().map(|n| n.to_string()).collect();
            agent(&p, AgentOp::CreateRequest { user: "bob".into(), site: "bob.example".into(), names })
        };
        assert!(request(&NAMES).is_err());
        work(&p).unwrap();
        assert!(request(&["other.example"]).is_err());
        let wide = {
            issue(&p, &ca, &NAMES, 60);
            let inner = p.inner.lock().unwrap();
            let (id, _) = inner.storage("bob").check("bob.example").pending.unwrap();
            let key = certificates::read_key(&inner.system.ssl.keys[&("bob".into(), id)]).unwrap();
            certificates::join(&[ca.issue(&["bob.example", "bank.example"], &key, 60)])
        };
        assert!(finish(&p, Some(wide)).is_err());
        let inner = p.inner.lock().unwrap();
        assert_eq!(inner.system.ssl.keys.len(), 1, "the unused key is gone");
        assert_eq!(inner.storage("bob").check("bob.example").problems.len(), 1);
        drop(inner);

        for (token, response) in [
            ("../../etc/passwd", "../../etc/passwd.x"),
            ("a", "b.c"),
            ("a", "a.<?php"),
            ("", ".x"),
            (".htaccess", ".htaccess.x"),
        ] {
            let op = AgentOp::PublishChallenge { token: token.into(), response: response.into() };
            assert!(agent(&p, op).is_err(), "{token}");
        }
        agent(&p, AgentOp::PublishChallenge { token: "a-B_1".into(), response: "a-B_1.x-y_Z".into() }).unwrap();
    }

    #[test]
    fn a_customers_own_certificate_is_left_alone() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        let install = |days: i64| {
            let op = Op::Install {
                account: None,
                domain: "bob.example".into(),
                ip: None,
                certificate: certificates::join(&[ca.issue(&NAMES, &key, days)]),
                key: Some(Secret(key.text.clone())),
                chain: String::new(),
            };
            root(&p, Any::Ssl(op))
        };
        work(&p).unwrap();
        install(1).unwrap();
        edit(&p, |s| (main(s).check.next, main(s).check.requested) = (0, true));
        assert!(work(&p).is_none(), "one day left, but not ours to replace");
        assert!(install(-1).is_err(), "expired");
        // An agent that began earlier may not replace it either.
        edit(&p, |s| main(s).check.granted = vec!["bob.example".into()]);
        let names = vec!["bob.example".into()];
        assert!(agent(&p, AgentOp::CreateRequest { user: "bob".into(), site: "bob.example".into(), names }).is_err());
    }

    #[test]
    fn excluded_and_suspended_accounts_get_no_request() {
        let (p, _d) = panel();
        let exclude = |change, domains: &[&str]| {
            let domains = domains.iter().map(|d| d.to_string()).collect();
            root(&p, Any::Ssl(Op::AutoExclude { user: "bob".into(), change, domains })).unwrap();
        };
        exclude(Change::Replace, &ALL);
        assert!(work(&p).is_none());
        exclude(Change::Remove, &["bob.example"]);
        root(&p, Any::SuspendAccount { user: "bob".into(), reason: String::new(), lock: false, leave_ftp: false })
            .unwrap();
        assert!(work(&p).is_none());
        root(&p, Any::UnsuspendAccount { user: "bob".into() }).unwrap();
        assert_eq!(work(&p).unwrap().names, ["bob.example"]);
    }

    #[test]
    fn a_failed_installation_changes_nothing() {
        let (p, _d) = panel();
        let mut before = p.inner.lock().unwrap().storage("bob");
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        let own = certificates::self_signed(&certificates::tests::subject(&NAMES), &key).unwrap();
        p.inner.lock().unwrap().system.fail_sites = true;
        let op = Op::Install {
            account: None,
            domain: "bob.example".into(),
            ip: None,
            certificate: certificates::join(&[own]),
            key: Some(Secret(key.text)),
            chain: String::new(),
        };
        assert!(root(&p, Any::Ssl(op)).is_err());
        let inner = p.inner.lock().unwrap();
        let mut after = inner.storage("bob");
        assert_eq!(before.keys.len(), after.keys.len());
        assert_eq!(main(&mut before).installed, main(&mut after).installed);
        assert_eq!(inner.system.ssl.keys.len(), 1);
    }

    #[test]
    fn accounts_from_older_versions_get_a_certificate() {
        let (p, _d) = panel();
        p.inner.lock().unwrap().store.update(|s| s.ssl = State::default()).unwrap();
        p.refresh_websites();
        assert!(p.inner.lock().unwrap().system.sites["bob"].websites[0].tls.is_some());
    }

    fn ssl(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, Failure> {
        match root(p, Any::Ssl(op))? {
            AnyReply::Ssl(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    fn hello(p: &Panel<FakeSystem>) -> Reply {
        let directory = "https://ca.example/dir".to_owned();
        agent(p, AgentOp::Hello { directory, account: String::new(), pid: 7 }).unwrap()
    }

    fn sent(p: &Panel<FakeSystem>) -> Vec<(String, String)> {
        std::mem::take(&mut p.inner.lock().unwrap().system.server.now.lock().unwrap().messages)
    }

    #[test]
    fn each_try_has_a_log_and_can_be_followed() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        let busy = || matches!(ssl(&p, Op::AutoProgress { user: "bob".into() }).unwrap(), Reply::Flag(true));
        let logs = || match ssl(&p, Op::AutoLogs).unwrap() {
            Reply::Logs(all) => all,
            other => panic!("{other:?}"),
        };
        ssl(&p, Op::AutoSchedule).unwrap_err();
        assert!(!busy());
        hello(&p);
        assert!(matches!(ssl(&p, Op::AutoSchedule).unwrap(), Reply::Next(at) if (1..=60).contains(&(at - now()))));
        work(&p).unwrap();
        assert!(busy());
        assert_eq!((logs().len(), logs()[0].in_progress, logs()[0].provider.as_str()), (1, true, "ACME"));
        let certificate = issue(&p, &ca, &NAMES, 60);
        finish(&p, Some(certificate)).unwrap();
        assert!(!busy());
        let log = logs().remove(0);
        assert!(!log.in_progress && log.user == "bob");
        let Reply::Log(lines) = ssl(&p, Op::AutoLog { start: log.start }).unwrap() else { panic!() };
        assert_eq!((lines[1].text.as_str(), lines[1].indent, lines[1].pid), ("bob.example", 1, 7));
        assert_eq!(lines.last().unwrap().tone, Tone::Success);
        ssl(&p, Op::AutoLog { start: "../secret".into() }).unwrap_err();
    }

    #[test]
    fn owners_and_administrators_hear_about_their_certificates_once() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        {
            let mut inner = p.inner.lock().unwrap();
            inner
                .store
                .update(|s| s.accounts.get_mut("bob").unwrap().contact_email = "bob@mail.example".into())
                .unwrap();
        }
        hello(&p);
        let renew = |names: &[&str], days| {
            edit(&p, |s| main(s).check = Check { requested: true, ..main(s).check.clone() });
            work(&p).unwrap();
            let c = issue(&p, &ca, names, days);
            finish(&p, Some(c)).unwrap();
        };
        renew(&NAMES, 20);
        assert_eq!(sent(&p).len(), 0, "the first one renews nothing");
        renew(&NAMES[..1], 20);
        let subjects = |all: Vec<(String, String)>| -> Vec<String> {
            assert!(all.iter().all(|(to, _)| to == "bob@mail.example"), "{all:?}");
            let line = |t: &str| t.lines().find(|l| l.starts_with("Subject")).unwrap().to_owned();
            all.iter().map(|(_, t)| line(t)).collect()
        };
        let told = subjects(sent(&p));
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].contains("was renewed") && told[1].contains("lacks names"));

        // The same failure again says nothing new.
        for expected in [1, 0] {
            edit(&p, |s| main(s).check.next = 0);
            work(&p).unwrap();
            let problems = vec![Problem { domain: "bob.example".into(), text: "No answer.".into() }];
            let end = AgentOp::Finished { user: "bob".into(), site: "bob.example".into(), certificate: None, problems };
            agent(&p, end).unwrap();
            assert_eq!(sent(&p).len(), expected);
        }
        let quiet = [("notify_autossl_renewal_user".to_owned(), false)].into();
        ssl(&p, Op::SetAutoOptions { values: quiet, reset: false }).unwrap();
        renew(&NAMES, 20);
        assert_eq!(sent(&p).len(), 0);
        let unknown = [("notify_everything".to_owned(), true)].into();
        ssl(&p, Op::SetAutoOptions { values: unknown, reset: true }).unwrap_err();
        let Reply::Options(all) = ssl(&p, Op::SetAutoOptions { values: BTreeMap::new(), reset: true }).unwrap() else {
            panic!()
        };
        assert!(all.len() == 13 && all["notify_autossl_renewal_user"] && !all["clobber_externally_signed"]);
        // The customer's own choice counts too.
        let changes = [("notify_autossl_renewal".to_owned(), false)].into();
        let choice = panelkeel_proto::personal::Op::SetNotices { account: "bob".into(), changes };
        root(&p, Any::Personal(choice)).unwrap();
        renew(&NAMES, 20);
        assert_eq!(sent(&p).len(), 0);
    }

    #[test]
    fn bought_certificates_are_replaced_only_when_allowed() {
        let (p, _d) = panel();
        let ca = Authority::new("Shop", None);
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        ssl(
            &p,
            Op::Install {
                account: None,
                domain: "bob.example".into(),
                ip: None,
                certificate: certificates::join(&[ca.issue(&NAMES, &key, 2)]),
                key: Some(Secret(key.text)),
                chain: String::new(),
            },
        )
        .unwrap();
        assert!(work(&p).is_none());
        let allow = [("clobber_externally_signed".to_owned(), true)].into();
        ssl(&p, Op::SetAutoOptions { values: allow, reset: false }).unwrap();
        assert!(work(&p).is_some());
    }

    #[test]
    fn the_provider_registers_again_once() {
        let (p, _d) = panel();
        let reset = |name: &str| ssl(&p, Op::AutoRegister { provider: name.into() });
        reset("ACME").unwrap_err();
        assert!(matches!(hello(&p), Reply::Done));
        assert!(matches!(reset("LetsEncrypt"), Err(Failure::Rejected(m)) if m.contains("is ACME")));
        reset("ACME").unwrap();
        assert!(matches!(hello(&p), Reply::Register));
        assert!(matches!(hello(&p), Reply::Done));
    }

    #[test]
    fn waiting_certificates_are_checked_first_and_installed_later() {
        let (p, _d) = panel();
        let (root_ca, key) = (Authority::new("Root", None), certificates::generate_key(KeyKind::P256).unwrap());
        let ca = Authority::new("Shop", Some(&root_ca));
        p.inner.lock().unwrap().system.ssl.authorities = vec![root_ca.der.clone(), ca.der.clone()];
        let good = Deferred {
            user: "bob".into(),
            site: "bob.example".into(),
            certificate: certificates::join(&[ca.issue(&NAMES, &key, 20)]),
            key: Secret(key.text.clone()),
            chain: String::new(),
        };
        let other = certificates::generate_key(KeyKind::P256).unwrap();
        let count = || p.inner.lock().unwrap().system.kept(disk::QUEUE).unwrap().len();
        for bad in [
            Deferred { user: "eve".into(), ..good.clone() },
            Deferred { site: "eve.example".into(), ..good.clone() },
            Deferred { key: Secret(other.text), ..good.clone() },
            Deferred { certificate: "x".into(), ..good.clone() },
        ] {
            let e = ssl(&p, Op::Enqueue(vec![good.clone(), bad])).unwrap_err();
            assert!(matches!(&e, Failure::Rejected(m) if m.starts_with("Certificate 2")), "{e:?}");
            assert_eq!(count(), 0);
        }
        ssl(&p, Op::Enqueue(vec![good])).unwrap();
        assert_eq!(count(), 1);
        p.install_waiting();
        assert_eq!(count(), 0);
        let inner = p.inner.lock().unwrap();
        let storage = inner.storage("bob");
        let (_, c) = storage.installed("bob.example").unwrap();
        // Documented: the server finds the missing chain.
        assert_eq!(c.chain, certificates::join(std::slice::from_ref(&ca.der)));
    }

    #[test]
    fn mail_servers_get_the_certificates_that_mail_programs_accept() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        let file = |name: &str| {
            let inner = p.inner.lock().unwrap();
            inner.system.mail.files.get(&std::path::Path::new("/etc/panelkeel-mail").join(name)).map(|f| f.text.clone())
        };
        ssl(&p, Op::RebuildMail { account: None, reload: true }).unwrap();
        assert_eq!(file("sni.list").unwrap(), "", "not the self-signed one");
        work(&p).unwrap();
        let c = issue(&p, &ca, &NAMES, 60);
        finish(&p, Some(c)).unwrap();
        let list = file("sni.list").unwrap();
        assert_eq!(list.lines().map(|l| l.split(": ").next().unwrap()).collect::<Vec<_>>(), NAMES);
        let place = list.lines().next().unwrap().split(": ").nth(1).unwrap().to_owned();
        assert!(file(&format!("{place}.key")).unwrap().contains("PRIVATE KEY"));
        assert!(file("dovecot-sni.conf").unwrap().contains("local_name www.bob.example {"));

        let name = |service, domain: &str| {
            let (account, domain) = (Some("bob".to_owned()), Some(domain.to_owned()));
            match ssl(&p, Op::ServiceName { account, service, domain }).unwrap() {
                Reply::Match(m) => (m.domain, m.method, m.valid),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(name(ServiceKind::Mail, "bob.example"), ("bob.example".into(), "exact".into(), true));
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        let host = p.inner.lock().unwrap().system.server.hostname();
        let own = certificates::join(&[ca.issue(&[&host], &key, 20)]);
        p.inner.lock().unwrap().system.setup.certificates =
            vec![(panelkeel_proto::setup::Daemon::Panel, (own, key.text.clone()))];
        assert_eq!(name(ServiceKind::Panel, "bob.example"), (host, "hostname".into(), true));

        let gone = Op::Uninstall { account: None, domain: "bob.example".into() };
        ssl(&p, gone).unwrap();
        assert_eq!(file("sni.list").unwrap(), "");
        assert_eq!(file(&format!("{place}.key")), None);
    }

    #[test]
    fn an_account_chooses_the_kind_of_its_keys() {
        let (p, _d) = panel();
        let make = || match ssl(&p, Op::CreateKey { account: "bob".into(), name: String::new(), kind: None }).unwrap() {
            Reply::KeyCreated { info, .. } => info.key,
            other => panic!("{other:?}"),
        };
        assert!(matches!(make(), PublicKey::Rsa { bits: 2048, .. }));
        ssl(&p, Op::SetKeyType { account: "bob".into(), kind: Some(KeyKind::P384) }).unwrap();
        assert!(matches!(make(), PublicKey::Ec { curve, .. } if curve == "secp384r1"));
        assert_eq!(p.inner.lock().unwrap().key_type(None), KeyKind::Rsa2048);
    }

    fn problem(domain: &str) -> Problem {
        Problem { domain: domain.into(), text: "It leads elsewhere.".into() }
    }

    #[test]
    fn mail_names_are_asked_for_where_they_are_used() {
        let (p, _d) = panel();
        let domains = |op| root(&p, Any::Domains(op)).unwrap();
        use panelkeel_proto::domains::Op as D;
        let docroot = Some("public_html/shop".to_owned());
        let shop = "shop.bob.example".to_owned();
        domains(D::AddSubdomain { account: Some("bob".into()), name: shop, parent: None, docroot, canonical: false });
        let more = panelkeel_proto::Limits { parked_domains: Some(1), ..Default::default() };
        root(&p, Any::AddPackage { name: "more".into(), limits: more }).unwrap();
        root(&p, Any::ChangePackage { user: "bob".into(), package: "more".into() }).unwrap();
        domains(D::AddAlias { account: "bob".into(), domain: "second.example".into(), on: None });
        let names = |site: &str| {
            let inner = p.lock();
            let w = domains::websites(&inner, "bob").into_iter().find(|w| w.name == site).unwrap();
            inner.mail_names("bob", &w)
        };
        assert_eq!(names("bob.example"), ["mail.bob.example", "mail.second.example"]);
        assert!(names("shop.bob.example").is_empty(), "its zone has no such name");
        p.lock().store.update(|s| s.dns.zones.clear()).unwrap();
        assert_eq!(names("bob.example").len(), 2, "without a zone here, the DNS decides");
        assert!(names("shop.bob.example").is_empty());
        p.lock().system.mail.host = None;
        assert!(names("bob.example").is_empty(), "no mail on this server");
    }

    #[test]
    fn a_mail_name_that_leads_elsewhere_costs_one_try() {
        let (p, _d) = panel();
        let ca = Authority::new("Issuer", None);
        assert!(work(&p).unwrap().covered.is_empty());
        let certificate = Some(issue(&p, &ca, &NAMES, 60));
        let problems = vec![problem("mail.bob.example")];
        let end = |certificate, problems| AgentOp::Finished {
            user: "bob".into(),
            site: "bob.example".into(),
            certificate,
            problems,
        };
        agent(&p, end(certificate, problems)).unwrap();
        assert!(work(&p).is_none(), "the problem is known");
        // A check that somebody asked for tries it again, but says what would be no gain.
        edit(&p, |s| main(s).check.requested = true);
        let again = work(&p).unwrap();
        assert_eq!(
            (again.names.as_slice(), again.covered.as_slice()),
            (&ALL.map(String::from)[..], &NAMES.map(String::from)[..])
        );
        agent(&p, end(None, vec![problem("mail.bob.example")])).unwrap();
        edit(&p, |s| main(s).check.next = 0);
        assert!(work(&p).is_none());
        // The same certificate comes back, although it lacks the name.
        ssl(&p, Op::Uninstall { account: None, domain: "bob.example".into() }).unwrap();
        assert!(work(&p).is_none());
        assert!(main(&mut p.lock().storage("bob")).installed.is_some());

        let excluded =
            Op::AutoExclude { user: "bob".into(), change: Change::Add, domains: vec!["mail.bob.example".into()] };
        ssl(&p, excluded).unwrap();
        edit(&p, |s| main(s).check.requested = true);
        assert!(work(&p).is_none());
    }

    #[test]
    fn a_wildcard_is_proved_with_a_record() {
        let (p, _d) = panel();
        let docroot = Some("public_html/all".to_owned());
        let add = panelkeel_proto::domains::Op::AddSubdomain {
            account: Some("bob".into()),
            name: "*.bob.example".into(),
            parent: None,
            docroot,
            canonical: false,
        };
        root(&p, Any::Domains(add)).unwrap();
        let zone = || p.lock().system.dns.zones["bob.example"].clone();
        crate::dns::set_texts(&mut p.lock(), "bob", "bob.example", &[("_acme-challenge", "own", Some("own".into()))])
            .unwrap();
        let value = "a-B_1".repeat(9)[..43].to_owned();
        let record = |name: &str, value: &str| {
            let (user, site) = ("bob".into(), "*.bob.example".into());
            agent(&p, AgentOp::PublishRecord { user, site, name: name.into(), value: value.into() })
        };
        assert!(record("*.bob.example", &value).is_err(), "there is no work yet");
        let all: Vec<Work> = std::iter::from_fn(|| work(&p)).collect();
        assert!(all.iter().any(|w| w.site == "*.bob.example" && w.names == ["*.bob.example"]), "{all:?}");
        for (name, value) in [
            ("bob.example", value.as_str()),
            ("*.other.example", &value),
            ("*.bob.example", ""),
            ("*.bob.example", &value[1..]),
            ("*.bob.example", &format!("{}\n", &value[1..])),
            ("*.bob.example", &format!("{}\"", &value[1..])),
        ] {
            assert!(record(name, value).is_err(), "{name} {value}");
        }
        assert!(!zone().contains(&value[1..]));

        record("*.bob.example", &value).unwrap();
        assert!(zone().contains(&value));
        let second = value.replace('a', "z");
        record("*.bob.example", &second).unwrap();
        assert!(zone().contains(&second) && !zone().contains(&value), "one at a time");
        let end = || AgentOp::Finished {
            user: "bob".into(),
            site: "*.bob.example".into(),
            certificate: None,
            problems: vec![],
        };
        agent(&p, end()).unwrap();
        assert!(!zone().contains(&second) && zone().contains("\"own\""), "{}", zone());

        // The name servers of the domain are others.
        edit(&p, |s| s.sites.get_mut("*.bob.example").unwrap().check.next = 0);
        work(&p).unwrap();
        p.lock().system.server.now.lock().unwrap().unreachable.push("bob.example".into());
        assert!(matches!(record("*.bob.example", &value), Err(Failure::Rejected(m)) if m.contains("name servers")));
        agent(&p, end()).unwrap();
        assert!(!zone().contains(&value));

        // Without the zone nobody can prove anything.
        edit(&p, |s| s.sites.get_mut("*.bob.example").unwrap().check.next = 0);
        p.lock().store.update(|s| s.dns.zones.clear()).unwrap();
        assert!(work(&p).is_none());
    }
}
