//! Mail from unknown servers waits until they try again.
//!
//! Exim decides by a list of domains whether to ask the program that
//! remembers. That program follows a file with the settings and with the
//! servers that never wait.

use crate::security::addresses::{self, Range};
use crate::server::machine::replace;
use crate::{Inner, Panel, domains, internal, mail, now, reject, store, system, validate};
use ipnet::IpNet;
use panelkeel_proto::greylist::{Entries, Entry, Question, SETTINGS, SOCKET, Settings, Times};
use panelkeel_proto::protection::{Greylist, GreylistChange, MailDomain, Op, Provider, Reply, TrustedHost};
use panelkeel_proto::{Failure, read_message, watch, write_message};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Large providers, which send from many addresses, and the domain whose
/// public record lists them. The keys are documented only as examples.
const PROVIDERS: &[(&str, &str, &str)] = &[
    ("amazon", "Amazon SES", "amazonses.com"),
    ("apple", "Apple iCloud", "icloud.com"),
    ("facebook", "Facebook", "facebookmail.com"),
    ("fastmail", "Fastmail", "spf.messagingengine.com"),
    ("gmx", "GMX", "gmx.net"),
    ("google", "Google", "_spf.google.com"),
    ("linkedin", "LinkedIn", "linkedin.com"),
    ("mailchimp", "Mailchimp", "servers.mcsv.net"),
    ("mailgun", "Mailgun", "mailgun.org"),
    ("microsoft", "Microsoft", "spf.protection.outlook.com"),
    ("proton", "Proton", "_spf.protonmail.ch"),
    ("sendgrid", "SendGrid", "sendgrid.net"),
    ("yahoo", "Yahoo", "_spf.mail.yahoo.com"),
    ("zoho", "Zoho", "zoho.com"),
];
const MOST_TRUSTED: usize = 5000;
const MOST_ENTRIES: usize = 5000;
const LOOK_UP_EVERY: i64 = 24 * 3600;
const LOOK_UP_AGAIN: i64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    enabled: bool,
    spf: bool,
    times: Times,
    trusted: Vec<Host>,
    last_id: u64,
    providers: BTreeMap<String, Known>,
    trust_new: bool,
    /// Domains whose mail does not wait, by account.
    off: BTreeMap<String, BTreeSet<String>>,
    /// The last try to look up the providers.
    looked_up: i64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            // The administrator turns it on, because it delays mail.
            enabled: false,
            spf: true,
            times: Times::default(),
            trusted: vec![],
            last_id: 0,
            providers: BTreeMap::new(),
            trust_new: true,
            off: BTreeMap::new(),
            looked_up: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Host {
    id: u64,
    range: Range,
    comment: String,
    created: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Known {
    trusted: bool,
    update: bool,
    nets: Vec<IpNet>,
    updated: i64,
}

impl State {
    pub(super) fn forget(&mut self, user: &str) {
        self.off.remove(user);
    }

    fn provider(&self, key: &str) -> Known {
        let new = || Known { trusted: self.trust_new, update: true, ..Known::default() };
        self.providers.get(key).cloned().unwrap_or_else(new)
    }

    pub(super) fn settings(&self) -> Settings {
        let mut trusted: Vec<IpNet> = self.trusted.iter().flat_map(|h| h.range.nets()).collect();
        for (key, ..) in PROVIDERS {
            let known = self.provider(key);
            if known.trusted {
                trusted.extend(known.nets);
            }
        }
        Settings { times: self.times.clone(), trusted: IpNet::aggregate(&trusted) }
    }
}

/// For Exim: the domains whose mail may have to wait, and whether the sender's SPF record counts.
pub(crate) fn lines(state: &store::State) -> String {
    let s = &state.protection.greylist;
    if !s.enabled {
        return String::new();
    }
    let how = if s.spf { "spf" } else { "all" };
    let mut text = String::new();
    for user in state.accounts.keys() {
        let off = s.off.get(user);
        for domain in domains::names(state, user) {
            if !off.is_some_and(|o| o.contains(&domain)) {
                text += &format!("{domain}: {how}\n");
            }
        }
    }
    text
}

impl<S: system::System> Inner<S> {
    /// Changes the state, Exim's list and the program's settings, or nothing.
    fn change_greylist(&mut self, change: impl FnOnce(&mut State)) -> Result<(), Failure> {
        let before = self.store.state.protection.greylist.clone();
        let mut next = before.clone();
        change(&mut next);
        self.save(|s| s.protection.greylist = next)?;
        if let Err(e) = self.publish_greylist() {
            self.save(|s| s.protection.greylist = before)?;
            self.publish_greylist().map_err(internal("undo the change"))?;
            return Err(internal("change the rules for unknown mail servers")(e));
        }
        Ok(())
    }

    fn publish_greylist(&mut self) -> io::Result<()> {
        let settings = self.store.state.protection.greylist.settings();
        self.system.greylist_settings(&settings)?;
        mail::refresh(self)
    }

    fn greylist(&self) -> Greylist {
        let s = &self.store.state.protection.greylist;
        let provider = |(key, name, _): &(&str, &str, &str)| {
            let known = s.provider(key);
            Provider {
                key: (*key).into(),
                name: (*name).into(),
                trusted: known.trusted,
                update: known.update,
                hosts: known.nets.iter().map(ToString::to_string).collect(),
                updated: known.updated,
            }
        };
        let own = self.system.own_addresses().into_iter().filter(|ip| !ip.is_loopback());
        let around = |ip: IpAddr| {
            let net = IpNet::new(ip, if ip.is_ipv4() { 24 } else { 64 }).ok()?.trunc();
            let covered = |r: &Range| r.contains(net.network()) && r.contains(net.broadcast());
            let shown = addresses::parse(&net.to_string()).ok()?.to_string();
            Some((shown, s.trusted.iter().any(|h| covered(&h.range))))
        };
        Greylist {
            enabled: s.enabled,
            mail: self.system.mail_host().is_some(),
            spf: s.spf,
            times: s.times.clone(),
            trusted: s.trusted.iter().map(host).collect(),
            providers: PROVIDERS.iter().map(provider).collect(),
            trust_new: s.trust_new,
            neighbours: own.filter_map(around).collect(),
        }
    }

    fn mail_domains(&self, account: &str) -> Vec<MailDomain> {
        let s = &self.store.state.protection.greylist;
        let main = self.store.state.accounts.get(account).map(|a| a.domain.clone()).unwrap_or_default();
        let off = s.off.get(account);
        let row =
            |domain: String| MailDomain { main: domain == main, on: !off.is_some_and(|o| o.contains(&domain)), domain };
        domains::names(&self.store.state, account).into_iter().map(row).collect()
    }
}

fn host(h: &Host) -> TrustedHost {
    TrustedHost { id: h.id, host: h.range.to_string(), comment: h.comment.clone(), created: h.created }
}

fn check(times: &Times) -> Result<(), Failure> {
    // The documented limits. The last one is not documented.
    for (name, value, most) in [
        ("The first wait", times.initial, 240),
        ("The time to try again", times.must_try, 1440),
        ("The time to remember", times.remember, 43_200),
        ("The time between two purges", times.purge, 1440),
    ] {
        if !(1..=most).contains(&value) {
            return reject(format!("{name} must be from 1 to {most} minutes."));
        }
    }
    if times.must_try <= times.initial {
        return reject("The time to try again must be longer than the first wait, or no new mail server gets through.");
    }
    Ok(())
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, op: Op) -> Result<Reply, Failure> {
    let ready = |inner: &Inner<S>| {
        if inner.system.mail_host().is_none() {
            return reject("No mail server is set up on this server.");
        }
        if inner.system.greylist_ready() { Ok(()) } else { reject("Greylisting is not installed on this server.") }
    };
    match op {
        Op::Greylist => Ok(Reply::Greylist(Box::new(inner.greylist()))),
        Op::SetGreylist(GreylistChange { enabled, spf, initial, must_try, remember, purge }) => {
            ready(inner)?;
            let mut next = inner.store.state.protection.greylist.clone();
            next.enabled = enabled.unwrap_or(next.enabled);
            next.spf = spf.unwrap_or(next.spf);
            let t = &mut next.times;
            for (value, new) in [
                (&mut t.initial, initial),
                (&mut t.must_try, must_try),
                (&mut t.remember, remember),
                (&mut t.purge, purge),
            ] {
                *value = new.unwrap_or(*value);
            }
            check(&next.times)?;
            inner.change_greylist(|s| *s = next)?;
            Ok(Reply::Greylist(Box::new(inner.greylist())))
        }
        Op::GreylistEntries => {
            ready(inner)?;
            let entries = inner.system.greylist_entries(MOST_ENTRIES).map_err(internal("ask for the mail servers"))?;
            let local = chrono::Local::now();
            let offset = local.offset().local_minus_utc() / 60;
            Ok(Reply::Entries { entries, zone: local.format("%Z").to_string(), offset })
        }
        Op::TrustHosts { hosts } => {
            let mut failed = BTreeMap::new();
            let mut new: Vec<(Range, String)> = vec![];
            let all = &inner.store.state.protection.greylist.trusted;
            for (text, comment) in hosts {
                let checked = validate::line("comment", &comment, 255).and_then(|()| addresses::parse(&text));
                match checked {
                    Err(why) => _ = failed.insert(text, why),
                    Ok(range) if all.iter().any(|h| h.range == range) || new.iter().any(|(r, _)| *r == range) => {
                        failed.insert(text, "This address or range is already trusted.".into());
                    }
                    Ok(_) if all.len() + new.len() >= MOST_TRUSTED => {
                        failed.insert(text, format!("At most {MOST_TRUSTED} records are possible. Use larger ranges."));
                    }
                    Ok(range) => new.push((range, comment)),
                }
            }
            let mut done = vec![];
            if !new.is_empty() {
                inner.change_greylist(|s| {
                    for (range, comment) in new {
                        s.last_id += 1;
                        s.trusted.push(Host { id: s.last_id, range, comment, created: now() });
                        done.extend(s.trusted.last().map(host));
                    }
                })?;
            }
            Ok(Reply::Hosts { done, failed })
        }
        Op::DistrustHosts { hosts } => {
            let mut failed = BTreeMap::new();
            let mut gone: Vec<Host> = vec![];
            let all = &inner.store.state.protection.greylist.trusted;
            for text in hosts {
                match addresses::parse(&text).map(|range| all.iter().find(|h| h.range == range)) {
                    Err(why) => _ = failed.insert(text, why),
                    Ok(None) => _ = failed.insert(text, "This address or range is not in the list.".into()),
                    Ok(Some(h)) => gone.push(h.clone()),
                }
            }
            if !gone.is_empty() {
                inner.change_greylist(|s| s.trusted.retain(|h| !gone.iter().any(|g| g.id == h.id)))?;
            }
            Ok(Reply::Hosts { done: gone.iter().map(host).collect(), failed })
        }
        Op::SetProviders { trust, update, trust_new } => {
            if let Some(unknown) = trust.keys().chain(update.keys()).find(|k| !PROVIDERS.iter().any(|(p, ..)| p == k)) {
                return reject(format!("There is no mail provider “{}” in the list.", unknown.escape_debug()));
            }
            inner.change_greylist(|s| {
                // Before the new default, which is not for the providers of today.
                for (key, ..) in PROVIDERS {
                    s.providers.insert((*key).into(), s.provider(key));
                }
                s.trust_new = trust_new.unwrap_or(s.trust_new);
                for (key, on) in trust {
                    s.providers.entry(key).or_default().trusted = on;
                }
                for (key, on) in update {
                    s.providers.entry(key).or_default().update = on;
                }
            })?;
            Ok(Reply::Greylist(Box::new(inner.greylist())))
        }
        Op::GreylistDomains { account } => Ok(mail_domains(inner, &account)),
        Op::SetGreylistDomains { account, domains, on } => {
            let all: Vec<String> = inner.mail_domains(&account).into_iter().map(|d| d.domain).collect();
            let wanted = domains.unwrap_or_else(|| all.clone());
            if let Some(unknown) = wanted.iter().find(|d| !all.contains(d)) {
                return reject(format!("“{}” is not a domain of this account.", unknown.escape_debug()));
            }
            inner.change_greylist(|s| {
                let mut off = s.off.remove(&account).unwrap_or_default();
                off.retain(|d| all.contains(d) && !(on && wanted.contains(d)));
                if !on {
                    off.extend(wanted);
                }
                if !off.is_empty() {
                    s.off.insert(account.clone(), off);
                }
            })?;
            Ok(mail_domains(inner, &account))
        }
        other => Err(internal("answer")(io::Error::other(format!("{other:?} is not about greylisting")))),
    }
}

fn mail_domains<S: system::System>(inner: &Inner<S>, account: &str) -> Reply {
    Reply::MailDomains {
        server: inner.store.state.protection.greylist.enabled && inner.system.mail_host().is_some(),
        domains: inner.mail_domains(account),
    }
}

impl<S: system::System> Panel<S> {
    /// Asks DNS, once a day, for the networks of the large providers.
    pub(super) fn look_up_providers(&self) {
        let (machine, wanted) = {
            let inner = self.lock();
            let s = &inner.store.state.protection.greylist;
            let old = |k: &Known| k.nets.is_empty() || k.update && now() - k.updated >= LOOK_UP_EVERY;
            let due = |key: &str| Some(s.provider(key)).filter(|k| k.trusted && old(k)).is_some();
            let wanted: Vec<_> = PROVIDERS.iter().filter(|(key, ..)| due(key)).collect();
            if !s.enabled || wanted.is_empty() || now() - s.looked_up < LOOK_UP_AGAIN {
                return;
            }
            (inner.system.machine(), wanted)
        };
        let names = wanted.iter().map(|(.., domain)| (*domain).to_owned()).collect();
        let answer = match machine.ask(&watch::Question::Senders(names)) {
            Ok(watch::Answer::Senders(all)) => all,
            Ok(_) => vec![],
            Err(e) => {
                panelkeel_log::warn!("the servers of the large mail providers could not be looked up: {e}");
                vec![]
            }
        };
        let mut found = BTreeMap::new();
        for ((key, name, _), (_, result)) in wanted.into_iter().zip(answer) {
            match result {
                Ok(nets) => _ = found.insert((*key).to_owned(), nets),
                Err(why) => panelkeel_log::warn!("the mail servers of {name} could not be looked up: {why}"),
            }
        }
        let changed = self.lock().change_greylist(|s| {
            s.looked_up = now();
            for (key, nets) in found {
                let known = s.provider(&key);
                s.providers.insert(key, Known { nets, updated: now(), ..known });
            }
        });
        if changed.is_err() {
            panelkeel_log::error!("the servers of the large mail providers could not be saved");
        }
    }
}

// ---- the real system ----

pub(super) fn ready() -> bool {
    Path::new(SOCKET).exists()
}

pub(super) fn write(settings: &Settings) -> io::Result<()> {
    replace(Path::new(SETTINGS), &serde_json::to_vec(settings)?, None)
}

pub(super) fn ask(most: usize) -> io::Result<Entries> {
    let stream = UnixStream::connect(SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write_message(&stream, &Question::Entries(most))?;
    read_message(&stream, 32 << 20)
}

/// For the tests' system.
pub(super) fn example() -> Entry {
    Entry {
        id: 1,
        ip: "192.0.2.7".into(),
        from: "ann@out.example".into(),
        to: "bob@bob.example".into(),
        created: 1_800_000_000,
        blocked_until: 1_800_000_300,
        retry_until: 1_800_014_400,
        expires: 1_800_259_200,
        deferred: 2,
        accepted: 0,
    }
}
