//! The mail settings of one account, for its backups. The messages are part of the home directory.

use super::{AccountMail, StoredBox, domains_of, files, records, rules, stops, text};
use crate::backup::{Move, Notes};
use crate::{Caller, Inner, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::mail::{Action, DomainAction, Filter, Outgoing, Quota, Routing, Target};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MODULE: &str = "Mail";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    account: AccountMail,
    /// Private keys, by domain.
    dkim: BTreeMap<String, Secret>,
}

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let domains = domains_of(&p.store.state, user);
    let keys = p.store.state.mail.dkim.iter().filter(|(d, _)| domains.contains(d));
    Copy { account: p.mail_of(user), dkim: keys.map(|(d, k)| (d.clone(), k.key.clone())).collect() }
}

/// For the server that has the messages: the settings, with everything that only this server knows written out.
pub(crate) fn for_keeper<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let Copy { account: mut m, dkim } = export(p, user);
    let state = &p.store.state;
    let host = p.system.mail_host().unwrap_or_default();
    for domain in domains_of(state, user) {
        if let Some(to) = state.mail.redirects.get(&domain) {
            m.redirects.insert(domain.clone(), to.clone());
        }
        let routing = super::routing(state, &host, user, &domain).0;
        m.routing.insert(domain, routing);
    }
    // What happens before a message goes there.
    m.forward.clear();
    m.archive_default.clear();
    Copy { account: m, dkim }
}

/// Makes these the settings of an account whose mail is here for another server, and leaves nothing of the old ones.
/// What does not pass the rules is an error, because the other server says that everything is as its customer wants it.
pub(crate) fn replace<S: system::System>(
    p: &mut Inner<S>,
    to: &Move,
    copy: Copy,
    signed: &BTreeSet<String>,
) -> Result<(), Failure> {
    let mut notes = Notes::default();
    let mut import = Import { p, to, notes: &mut notes, mail: AccountMail::default() };
    import.all(copy.account);
    let mail = import.mail;
    let bad = |n: &&panelkeel_proto::backup::Finding| !matches!(n.result, Outcome::Restored | Outcome::Altered);
    if let Some(bad) = notes.0.iter().find(bad) {
        return crate::reject(bad.text.clone());
    }
    let mut state = p.store.state.clone();
    state.mail.accounts.insert(to.user.clone(), mail);
    let domains = domains_of(&state, &to.user);
    state.mail.dkim.retain(|d, _| !domains.contains(d));
    for (domain, key) in copy.dkim {
        let domain = p.own_domain(&to.user, &domain)?;
        let key = records::usable_key(&key.0)?;
        let sign = signed.contains(&domain);
        state.mail.dkim.insert(domain, super::Dkim { key, sign });
    }
    super::note_domains(p).map_err(crate::internal("save the domains"))?;
    state.mail.domains_since = p.store.state.mail.domains_since.clone();
    p.record_mail(state)
}

/// The published files with these forwarders and filters, for other tools that read an archive.
/// Name inside the archive, then the text.
pub(crate) fn published<S: system::System>(p: &Inner<S>, user: &str) -> Vec<(String, String)> {
    let domains = domains_of(&p.store.state, user);
    let mut out = Vec::new();
    for (from, to) in [("/etc/valiases", "va"), ("/etc/vdomainaliases", "vad"), ("/etc/vfilters", "vf")] {
        for d in &domains {
            if let Some(f) = p.mail.get(&std::path::Path::new(from).join(d)) {
                out.push((format!("{to}/{d}"), f.text.clone()));
            }
        }
    }
    out
}

/// The destination of a forwarder, from its stored form.
fn target(stored: &str, to: &Move) -> Target {
    if let Some(message) = stored.strip_prefix(":fail:") {
        return Target::Fail(message.trim().into());
    }
    match stored.strip_prefix('|') {
        Some(program) => Target::Pipe(moved(program, to)),
        None if stored == ":blackhole:" => Target::Discard,
        None if stored == to.old_user => Target::User(to.user.clone()),
        None => Target::Address(stored.into()),
    }
}

/// A path in the old home directory, in the new one.
pub(crate) fn moved(path: &str, to: &Move) -> String {
    match path.strip_prefix(&to.old_home) {
        Some(rest) if rest.starts_with('/') && !to.old_home.is_empty() => format!("{}{rest}", to.home),
        _ => path.into(),
    }
}

/// Collects what can be kept, one entry at a time. Everything passes the rules for new settings.
struct Import<'a, S> {
    p: &'a mut Inner<S>,
    to: &'a Move,
    notes: &'a mut Notes,
    mail: AccountMail,
}

impl<S: system::System> Import<'_, S> {
    /// Notes why something is left out.
    fn keep<T>(&mut self, what: &str, value: Result<T, impl Into<Why>>) -> Option<T> {
        let value = value.map_err(|e| Failure::Rejected(e.into().0));
        self.notes.failure(MODULE, what, value)
    }

    fn address(&mut self, what: &str, address: &str) -> Option<String> {
        let found = self.p.own_address(&self.to.user, address).map_err(why);
        self.keep(&format!("{what} {address}"), found)
    }

    fn domain(&mut self, what: &str, domain: &str) -> Option<String> {
        let found = self.p.own_domain(&self.to.user, domain).map_err(why);
        self.keep(&format!("{what} {domain}"), found)
    }

    fn boxes(&mut self, boxes: BTreeMap<String, StoredBox>) {
        let Ok(a) = self.p.account(&self.to.user).cloned() else { return };
        for (address, b) in boxes {
            let what = format!("The mailbox {address}");
            let Some(address) = self.address("The mailbox", &address) else { continue };
            let new = !self.mail.boxes.contains_key(&address);
            if new && a.limits.email_accounts.is_some_and(|most| self.mail.boxes.len() as u64 >= most) {
                self.keep::<()>(&what, Err("the account has reached its limit of mailboxes"));
                continue;
            }
            if self.keep(&what, rules::password_hash(&b.hash.0)).is_none() {
                continue;
            }
            let wanted = b.quota_mb.map_or(Quota::Unlimited, Quota::Mb);
            let quota_mb = files::quota(&a, &self.p.store.state.settings, wanted).or_else(|_| {
                self.notes.add(
                    MODULE,
                    Outcome::Altered,
                    format!("{what} has the largest quota that is possible here."),
                );
                files::quota(&a, &self.p.store.state.settings, Quota::Unlimited)
            });
            let Some(quota_mb) = self.keep(&what, quota_mb) else { continue };
            let delete_spam_from = b.delete_spam_from.filter(|s| (1..=9990).contains(s));
            self.mail.boxes.insert(address, StoredBox { quota_mb, delete_spam_from, ..b });
        }
    }

    fn forwarders(&mut self, all: BTreeMap<String, Vec<String>>) {
        for (address, destinations) in all {
            let what = format!("The forwarder {address}");
            let Some(address) = self.address("The forwarder", &address) else { continue };
            let mut new: Vec<String> = Vec::new();
            for d in destinations.iter().take(100) {
                let ready = rules::target(&target(d, self.to), &self.to.user, &self.to.home);
                if let Some(d) = self.keep(&what, ready).filter(|d| !new.contains(d)) {
                    new.push(d);
                }
            }
            if new.iter().any(|t| stops(t)) && (new.len() > 1 || self.mail.boxes.contains_key(&address)) {
                self.keep::<()>(&what, Err("it refuses mail beside a mailbox or another forwarder"));
            } else if !new.is_empty() {
                self.mail.forwarders.insert(address, new);
            }
        }
    }

    fn filters(&mut self, what: &str, filters: Vec<Filter>) -> Vec<Filter> {
        let mut good: Vec<Filter> = Vec::new();
        for mut f in filters.into_iter().take(1000) {
            let what = format!("{what} “{}”", f.name.escape_debug());
            for a in &mut f.actions {
                match a {
                    Action::Deliver(d) if *d == self.to.old_user => *d = self.to.user.clone(),
                    Action::Save(path) | Action::Pipe(path) => *path = moved(path, self.to),
                    _ => {}
                }
            }
            if let Some(f) = self.keep(&what, rules::filter(f, &self.to.user, &self.to.home)) {
                good.retain(|g| g.name != f.name);
                good.push(f);
            }
        }
        // The text must work before it can hold up mail.
        let tried = self.p.try_filters(&good, &self.to.user).map_err(why);
        if self.keep(what, tried).is_some() { good } else { vec![] }
    }

    fn all(&mut self, from: AccountMail) {
        self.boxes(from.boxes);
        self.forwarders(from.forwarders);
        // What the record does not name went to the account, whatever this server does with new domains.
        if let Some(ours) = super::first_default(&self.p.store.state.settings) {
            self.mail.defaults.retain(|domain, d| *d != ours || from.defaults.contains_key(domain));
        }
        for (domain, d) in from.defaults {
            let what = format!("The default address of {domain}");
            let Some(domain) = self.domain("The default address of", &domain) else { continue };
            let ready = rules::target(&target(&d, self.to), &self.to.user, &self.to.home);
            if let Some(d) = self.keep(&what, ready) {
                self.mail.defaults.insert(domain, d);
            }
        }
        for (domain, d) in from.domain_forwards {
            let what = format!("The forwarding of {domain}");
            let Some(domain) = self.domain("The forwarding of", &domain) else { continue };
            if let Some(d) = self.keep(&what, crate::validate::domain(&d)).filter(|d| *d != domain) {
                self.mail.domain_forwards.insert(domain, d);
            }
        }
        for (domain, r) in from.routing.into_iter().filter(|(_, r)| *r != Routing::Auto) {
            if let Some(domain) = self.domain("The mail routing of", &domain) {
                self.mail.routing.insert(domain, r);
            }
        }
        for (domain, a) in from.archives {
            if let Some(domain) = self.domain("The mail archive of", &domain) {
                self.mail.archives.insert(domain, a);
            }
        }
        self.mail.archive_default = from.archive_default;
        for (domain, to) in from.redirects {
            let what = format!("The mail server for {domain}");
            let Some(domain) = self.domain("The mail server for", &domain) else { continue };
            if let Some(to) = self.keep(&what, rules::mail_server(&to, false)) {
                self.mail.redirects.insert(domain, to);
            }
        }
        for (address, r) in from.responders {
            let Some(address) = self.address("The automatic answer of", &address) else { continue };
            if let Some(r) = self.keep("An automatic answer", rules::responder(r, &address)) {
                self.mail.responders.insert(address, r);
            }
        }
        if !from.filters.is_empty() {
            self.mail.filters = self.filters("The filter", from.filters);
        }
        for (address, filters) in from.box_filters {
            let Some(address) = self.address("The filters of", &address) else { continue };
            if self.mail.boxes.contains_key(&address) {
                let filters = self.filters(&format!("The filter of {address}"), filters);
                self.mail.box_filters.insert(address, filters);
            }
        }
        for name in from.waiting {
            let name = if name == self.to.old_user { self.to.user.clone() } else { name };
            if name == self.to.user || self.mail.boxes.contains_key(&name) {
                self.mail.waiting.insert(name);
            }
        }
        for (name, owner) in from.owners {
            let name = if name == self.to.old_user { self.to.user.clone() } else { name };
            if name == self.to.user || self.mail.boxes.contains_key(&name) {
                self.mail.owners.insert(name, owner.checked());
            }
        }
        // The lists come back later. Until then nobody looks after them.
        for (list, all) in from.delegates {
            let Some(list) = self.address("Those who look after", &list) else { continue };
            let all: BTreeSet<_> = all.into_iter().filter(|a| self.mail.boxes.contains_key(a)).collect();
            if !all.is_empty() {
                self.mail.delegates.insert(list, all);
            }
        }
        self.mail.auto_create = from.auto_create;
        self.mail.spam.enabled = from.spam.enabled;
        self.mail.spam.folder = from.spam.folder;
        self.mail.spam.delete_from = from.spam.delete_from.filter(|s| (1..=9990).contains(s));
        for (name, values) in from.spam.preferences {
            if let Some(values) = self.keep("A spam setting", rules::preference(&name, &values)) {
                self.mail.spam.preferences.insert(name, values);
            }
        }
        // What an administrator decided stays decided, but an archive cannot loosen it here.
        if from.outgoing != Outgoing::Allowed {
            self.mail.outgoing = from.outgoing;
        }
        let forward: Vec<String> = from
            .forward
            .iter()
            .filter_map(|a| self.keep("The forwarding of the main mailbox", rules::address(a)))
            .collect();
        if !forward.is_empty() {
            self.mail.forward = forward;
        }
    }
}

struct Why(String);

impl From<String> for Why {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for Why {
    fn from(text: &str) -> Self {
        Self(text.into())
    }
}

fn why(f: Failure) -> String {
    match f {
        Failure::Rejected(m) => m,
        other => text(other).to_string(),
    }
}

pub(crate) fn import<S: system::System>(p: &mut Inner<S>, caller: &Caller, to: &Move, copy: Copy, notes: &mut Notes) {
    if p.system.mail_host().is_none() {
        return notes.add(MODULE, Outcome::Skipped, "No mail server is set up on this server.");
    }
    let mail = p.mail_of(&to.user);
    let boxes = copy.account.boxes.len();
    let mut import = Import { p, to, notes, mail };
    import.all(copy.account);
    let mail = import.mail;
    let kept = mail.boxes.len();
    let logins: Vec<String> = mail.boxes.keys().cloned().collect();
    let done = p.change_mail(&to.user, |m| {
        *m = mail;
        Ok(())
    });
    if notes.failure(MODULE, "The mail settings", done).is_some() {
        let text =
            format!("The mail settings were restored. The account has {kept} mailboxes, the archive has {boxes}.");
        notes.add(MODULE, Outcome::Restored, text);
        // The passwords may be older ones now.
        let _ = p.end_sessions(&logins);
    }
    for (domain, key) in copy.dkim {
        let ready = p
            .own_domain(&to.user, &domain)
            .and_then(|d| records::change(p, Some(&caller.user), vec![d], DomainAction::InstallKeys(vec![key])));
        let what = format!("The DKIM key of {domain}");
        if let Some(panelkeel_proto::mail::Reply::Domains(results)) = notes.failure("DKIM", &what, ready) {
            for r in results {
                let signs = p.store.state.mail.dkim.get(&r.domain).is_some_and(|k| k.sign);
                let (result, text) = match (r.done, signs) {
                    (true, true) => (Outcome::Restored, format!("{what} was restored.")),
                    (true, false) => (
                        Outcome::Altered,
                        format!("{what} was restored, but its record is not in the DNS zone, so mail is not signed."),
                    ),
                    (false, _) => (Outcome::Failed, format!("{what}: {}", r.message)),
                };
                notes.add("DKIM", result, text);
            }
        }
    }
}

/// Whether an address or a login belongs to this domain.
pub(crate) fn at(address: &str, domain: &str) -> bool {
    address.rsplit_once('@').is_some_and(|(_, d)| d == domain)
}

/// What belongs to one domain, with the account's filters and spam settings, which its mail went through too.
pub(crate) fn of_domain<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> Copy {
    let Copy { account: mut m, mut dkim } = export(p, user);
    m.boxes.retain(|a, _| at(a, domain));
    m.forwarders.retain(|a, _| at(a, domain));
    m.responders.retain(|a, _| at(a, domain));
    m.box_filters.retain(|a, _| at(a, domain));
    m.defaults.retain(|d, _| d == domain);
    m.domain_forwards.retain(|d, _| d == domain);
    m.routing.retain(|d, _| d == domain);
    m.redirects.retain(|d, _| d == domain);
    m.archives.retain(|d, _| d == domain);
    m.owners.retain(|a, _| at(a, domain));
    m.delegates.clear();
    m.lists.clear();
    // Of the account's own mailbox.
    m.forward.clear();
    dkim.retain(|d, _| d == domain);
    Copy { account: m, dkim }
}

pub(crate) struct Counts {
    pub boxes: u64,
    pub forwarders: u64,
    pub domain_forwarders: u64,
    pub responders: u64,
}

impl Copy {
    pub(crate) fn mailboxes(&self) -> impl Iterator<Item = &String> {
        self.account.boxes.keys()
    }

    pub(crate) fn counts(&self) -> Counts {
        let m = &self.account;
        Counts {
            boxes: m.boxes.len() as u64,
            forwarders: m.forwarders.values().map(|d| d.len() as u64).sum(),
            domain_forwarders: m.domain_forwards.len() as u64,
            responders: m.responders.len() as u64,
        }
    }
}

// ---- parts that customers save and restore themselves ----

/// One line for each destination, as in the published alias files.
pub(crate) fn forwarders_text<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> String {
    let all = p.mail_of(user).forwarders;
    let mine = all.iter().filter(|(a, _)| a.rsplit_once('@').is_some_and(|(_, d)| d == domain));
    mine.flat_map(|(a, to)| to.iter().map(move |t| format!("{a}: {t}\n"))).collect()
}

/// Undocumented: the published name says YAML, and JSON is a part of YAML.
pub(crate) fn filters_text<S: system::System>(p: &Inner<S>, user: &str) -> String {
    let m = p.mail_of(user);
    serde_json::to_string_pretty(&Filters { account: m.filters, mailboxes: m.box_filters }).unwrap_or_default()
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Filters {
    account: Vec<Filter>,
    mailboxes: BTreeMap<String, Vec<Filter>>,
}

fn read_forwarders(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (address, to) = line.split_once(':').unwrap_or((line, ""));
        let to = to.trim();
        // Only addresses are written as lists.
        let one = to.starts_with([':', '|', '"']);
        let all: Vec<&str> = if one { vec![to.trim_matches('"')] } else { to.split(',').map(str::trim).collect() };
        out.entry(address.trim().into()).or_default().extend(all.into_iter().map(Into::into));
    }
    out
}

/// Adds what a saved file has to the settings of the account. What is not in it stays.
pub(crate) fn import_text<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    forwarders: bool,
    text: &str,
    notes: &mut Notes,
) -> Result<(), Failure> {
    if p.system.mail_host().is_none() {
        return crate::reject("No mail server is set up on this server.");
    }
    let home = p.account(user)?.home.clone();
    let to = Move { old_user: user.into(), user: user.into(), old_home: home.clone(), home, ..Move::default() };
    let mail = p.mail_of(user);
    let mut import = Import { p, to: &to, notes, mail };
    if forwarders {
        import.forwarders(read_forwarders(text));
    } else {
        let saved: Filters = serde_json::from_str(text)
            .map_err(|_| Failure::Rejected("This is not a file with filters that this panel made.".into()))?;
        let merged = |mut now: Vec<Filter>, saved: Vec<Filter>| {
            now.retain(|f| saved.iter().all(|s| s.name != f.name));
            [now, saved].concat()
        };
        if !saved.account.is_empty() {
            let new = merged(import.mail.filters.clone(), saved.account);
            import.mail.filters = import.filters("The filter", new);
        }
        for (address, filters) in saved.mailboxes {
            let Some(address) = import.address("The filters of", &address) else { continue };
            if !import.mail.boxes.contains_key(&address) {
                import.keep::<()>(&format!("The filters of {address}"), Err("there is no such mailbox"));
                continue;
            }
            let now = import.mail.box_filters.get(&address).cloned().unwrap_or_default();
            let new = import.filters(&format!("The filter of {address}"), merged(now, filters));
            import.mail.box_filters.insert(address, new);
        }
    }
    let mail = import.mail;
    p.change_mail(user, |m| {
        *m = mail;
        Ok(())
    })
}
