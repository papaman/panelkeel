//! The certificates and keys of one account, for its backups.

use super::{covers, key_id, run};
use crate::backup::{Move, Notes};
use crate::certificates::{self, PrivateKey};
use crate::{Caller, Inner, domains, now, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::ssl::{KeyKind, Op};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MODULE: &str = "SSL";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    certificates: Vec<Certificate>,
    keys: BTreeMap<String, Key>,
    /// Website, then the identifier of its key and the text of its certificate.
    installed: BTreeMap<String, usize>,
    excluded: BTreeSet<String>,
    key_type: Option<KeyKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Certificate {
    name: String,
    text: String,
    chain: String,
    automatic: bool,
    /// Identifier of its key.
    key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Key {
    name: String,
    text: Secret,
}

/// Without the temporary certificates that every website gets anyway.
pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let storage = p.storage(user);
    let mut copy = Copy { excluded: storage.excluded.clone(), key_type: storage.key_type, ..Copy::default() };
    for (id, c) in &storage.certificates {
        let Some(info) = c.info(user, false) else { continue };
        if c.automatic && info.self_signed {
            continue;
        }
        for (site, _) in storage.sites.iter().filter(|(_, s)| s.installed.as_ref() == Some(id)) {
            copy.installed.insert(site.clone(), copy.certificates.len());
        }
        copy.certificates.push(Certificate {
            name: c.name.clone(),
            text: c.text.clone(),
            chain: c.chain.clone(),
            automatic: c.automatic,
            key: key_id(&info.key),
        });
    }
    for (id, k) in &storage.keys {
        if k.automatic && !copy.certificates.iter().any(|c| c.key == *id) {
            continue;
        }
        if let Ok(text) = p.key_text(user, id) {
            copy.keys.insert(id.clone(), Key { name: k.name.clone(), text });
        }
    }
    copy
}

/// Key, certificate and chain of each website that has one, in this order in one file.
/// Undocumented: the order, and the names for websites with a wildcard.
pub(crate) fn combined(copy: &Copy) -> Vec<(String, Secret)> {
    let one = |(site, at): (&String, &usize)| {
        let c = copy.certificates.get(*at)?;
        let key = &copy.keys.get(&c.key)?.text.0;
        let text = [key, &c.text, &c.chain].map(|t| t.trim_end()).join("\n");
        Some((site.replace('*', "_wildcard_"), Secret(text.trim_end().to_owned() + "\n")))
    };
    copy.installed.iter().filter_map(one).collect()
}

pub(crate) fn import<S: system::System>(p: &mut Inner<S>, caller: &Caller, to: &Move, copy: Copy, notes: &mut Notes) {
    let user = &to.user;
    let read = |c: &Certificate| -> Result<PrivateKey, Failure> {
        let key = copy.keys.get(&c.key).ok_or(Failure::Rejected("its private key is missing".into()))?;
        certificates::read_key(&key.text.0).map_err(Failure::Rejected)
    };
    let mut used = BTreeSet::new();
    for (site, at) in &copy.installed {
        let Some(c) = copy.certificates.get(*at) else { continue };
        let what = format!("The certificate of {site}");
        let Some(website) = domains::websites(p, user).into_iter().find(|w| w.name == *site) else {
            notes.add(MODULE, Outcome::Skipped, format!("{what}: the account has no such website."));
            continue;
        };
        let names = certificates::split(&c.text).ok().and_then(|all| certificates::describe(all.first()?).ok());
        let Some(info) = names else {
            notes.add(MODULE, Outcome::Failed, format!("{what} cannot be read."));
            continue;
        };
        if info.not_after <= now() {
            notes.add(MODULE, Outcome::Skipped, format!("{what} has expired."));
            continue;
        }
        let domain = website.names().into_iter().find(|n| info.domains.iter().any(|d| covers(d, n)));
        let done = read(c).and_then(|key| {
            let domain = domain.unwrap_or_else(|| site.clone());
            p.install(user, &website, &domain, &c.text, Some(key), &c.chain, c.automatic)
        });
        if notes.failure(MODULE, &what, done).is_some() {
            used.insert(c.key.clone());
            notes.add(MODULE, Outcome::Restored, format!("{what} was restored."));
        }
    }
    let mut stored = 0;
    for (id, k) in &copy.keys {
        if used.contains(id) || p.storage(user).keys.contains_key(id) {
            continue;
        }
        let done =
            certificates::read_key(&k.text.0).map_err(Failure::Rejected).and_then(|key| p.add_key(user, &k.name, key));
        stored += usize::from(notes.failure(MODULE, "A stored key", done).is_some());
    }
    for c in &copy.certificates {
        let there =
            certificates::split(&c.text).ok().and_then(|all| Some(certificates::describe(all.first()?).ok()?.id));
        if there.is_none_or(|id| p.storage(user).certificates.contains_key(&id)) {
            continue;
        }
        let certificate = format!("{}\n{}", c.text.trim_end(), c.chain);
        let op = Op::AddCertificate { account: user.clone(), name: c.name.clone(), certificate };
        stored += usize::from(notes.failure(MODULE, "A stored certificate", run(p, caller, op)).is_some());
    }
    if stored > 0 {
        notes.add(MODULE, Outcome::Restored, format!("{stored} stored keys and certificates were restored."));
    }
    if copy.key_type.is_some() {
        notes.failure(MODULE, "The preferred kind of key", p.save_ssl(user, |s| s.key_type = copy.key_type));
    }
    let own: BTreeSet<String> = domains::websites(p, user).iter().flat_map(super::names::may_exclude).collect();
    let excluded: BTreeSet<String> = copy.excluded.intersection(&own).cloned().collect();
    if !excluded.is_empty() {
        notes.failure("AutoSSL", "The excluded domains", p.save_ssl(user, |s| s.excluded.extend(excluded)));
    }
}

/// The installed certificate of one website, if it is good for this domain.
pub(crate) fn of_website<S: system::System>(p: &Inner<S>, user: &str, site: &str, domain: &str) -> Copy {
    let mut all = export(p, user);
    let excluded = all.excluded.into_iter().filter(|d| d == domain || domains::below(d, domain)).collect();
    let mut copy = Copy { excluded, ..Copy::default() };
    let Some(at) = all.installed.get(site) else { return copy };
    let c = all.certificates.swap_remove(*at);
    let read = certificates::split(&c.text).ok().and_then(|t| certificates::describe(t.first()?).ok());
    if read.is_some_and(|i| i.domains.iter().any(|d| covers(d, domain))) {
        copy.keys = all.keys.remove_entry(&c.key).into_iter().collect();
        copy.installed.insert(site.into(), 0);
        copy.certificates.push(c);
    }
    copy
}

impl Copy {
    pub(crate) fn is_installed(&self) -> bool {
        !self.installed.is_empty()
    }

    /// For the website when it has another name.
    pub(crate) fn renamed(mut self, from: &str, to: &str) -> Self {
        if let Some(at) = self.installed.remove(from) {
            self.installed.insert(to.into(), at);
        }
        self
    }
}
