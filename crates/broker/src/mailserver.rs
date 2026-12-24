//! The mail servers' own settings, and whom they keep away: options, blocked
//! countries and domains, the spam filter's service, and who may connect to
//! mail servers elsewhere.
//!
//! A change is tested by the programs that will read it before it is in use.

mod countries;
mod linux;
pub(crate) use linux::DOVECOT;
mod options;

use crate::settings::{Key, KeyKind, Values};
use crate::{Caller, FakeSystem, Inner, Panel, internal, reject, system};
pub use linux::System;
use panelkeel_places::here;
use panelkeel_proto::mailserver::*;
use panelkeel_proto::profile::Role;
use panelkeel_proto::settings::Module;
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// Documented with this default: programs of accounts reach no mail server elsewhere.
pub const ONLY_SERVER_SENDS: Key =
    Key { module: Module::Mail, name: "smtpmailgidonly", kind: KeyKind::Flag, default: "1", part: "mailserver" };

/// How soon a message that another server put off is tried again. Exim looks every five minutes. After two hours
/// the pauses grow, as they did before.
pub const RETRY_MINUTES: Key = Key::main("exim-retrytime", KeyKind::Number(5, 120), "15", "mailserver");
pub const SETTINGS: &[Key] = &[ONLY_SERVER_SENDS, RETRY_MINUTES];

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    options: Values,
    /// For the server that takes the outgoing mail.
    relay_password: Option<Secret>,
    countries: BTreeSet<String>,
    domains: BTreeSet<String>,
    spam: SpamFilter,
}

/// Everything that the servers read from this part.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Files {
    exim: String,
    dovecot: String,
    blocked_hosts: String,
    trusted_hosts: String,
    blocked_domains: String,
    /// By the first part of an address, because Exim reads a file from its start to the line it needs,
    /// and a large country has a hundred thousand networks.
    blocked_networks: BTreeMap<String, String>,
    password: String,
    spamd: String,
}

/// Why a change was not made.
pub enum Refusal {
    /// What the program that read it says.
    Fault(Fault),
    Failed(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        Self::Failed(e)
    }
}

fn files<S: system::System>(p: &Inner<S>, state: &State) -> io::Result<Files> {
    let receives = p.store.state.profile.on(Role::ReceiveMail);
    let r = options::render(state, receives, p.store.state.settings.number(&RETRY_MINUTES));
    // Servers whose accounts have their mail here.
    let partners = &p.store.state.nodes.partners();
    let system = &p.system;
    let networks = if state.countries.is_empty() { vec![] } else { system.country_networks(&state.countries)? };
    Ok(Files {
        exim: r.exim,
        dovecot: r.dovecot,
        blocked_hosts: r.blocked_hosts,
        trusted_hosts: r.trusted_hosts + &options::network_lines(partners.iter()),
        blocked_domains: r.blocked_domains,
        blocked_networks: countries::by_first_part(&networks),
        password: r.password,
        spamd: spamd(&state.spam),
    })
}

/// The start of the spam filter. Documented defaults, except the first: more children need more memory.
fn spamd(s: &SpamFilter) -> String {
    format!(
        "# Written by the panel. Changes here are overwritten.\n\
         {}=\"--max-children {} --max-conn-per-child {} --timeout-child {} --timeout-tcp {} --nouser-config \
         --virtual-config-dir=/etc/panelkeel-mail/spam/%u --username={} --listen=127.0.0.1\"\n\
         PIDFILE=\"/run/spamd.pid\"\n",
        here().spamd_variable,
        s.children.unwrap_or(5),
        s.connections.unwrap_or(200),
        s.child_timeout.unwrap_or(300),
        s.tcp_timeout.unwrap_or(30),
        here().spamd_user,
    )
}

/// Puts a changed state into use, and then keeps it.
fn change<S: system::System>(p: &mut Inner<S>, with: impl FnOnce(&mut State)) -> Result<(), Failure> {
    let mut new = p.store.state.mailserver.clone();
    with(&mut new);
    options::together(&new).map_err(Failure::Rejected)?;
    let prepare = |state: &State| files(p, state).map_err(internal("prepare the mail server's files"));
    let (before, after) = (prepare(&p.store.state.mailserver)?, prepare(&new)?);
    match p.system.publish_mail_server(&after) {
        Ok(()) => {}
        Err(Refusal::Fault(f)) => return reject(format!("The mail server does not accept this: {}", f.message)),
        Err(Refusal::Failed(e)) => return Err(internal("change the mail server")(e)),
    }
    if let Err(e) = p.save(|s| s.mailserver = new) {
        if p.system.publish_mail_server(&before).is_err() {
            panelkeel_log::error!("the mail server has settings that could not be saved");
        }
        return Err(e);
    }
    Ok(())
}

impl<S: system::System> Panel<S> {
    /// At the start of the broker: the files can be from before an update.
    pub fn refresh_mail_server(&self) {
        start(&mut self.lock());
    }
}

/// Writes the files again, after a change that is not in this part of the state.
pub(crate) fn refresh<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    let files = files(p, &p.store.state.mailserver)?;
    p.system.publish_mail_server(&files).map_err(|refusal| match refusal {
        Refusal::Fault(f) => io::Error::other(f.message),
        Refusal::Failed(e) => e,
    })
}

/// Writes the files and the firewall again. What fails goes to the log.
pub(crate) fn start<S: system::System>(p: &mut Inner<S>) {
    if p.system.mail_host().is_none() {
        return;
    }
    if let Err(e) = firewall(p) {
        panelkeel_log::error!("connections to other mail servers are not limited: {e}");
    }
    let result = files(p, &p.store.state.mailserver).map_err(Refusal::Failed);
    match result.and_then(|f| p.system.publish_mail_server(&f)) {
        Ok(()) => {}
        Err(Refusal::Fault(f)) => panelkeel_log::error!("the mail server does not accept its settings: {}", f.message),
        Err(Refusal::Failed(e)) => panelkeel_log::error!("the mail server's settings were not written: {e}"),
    }
}

/// Only root and the mail server itself may talk to mail servers elsewhere.
/// Programs that sign in at another provider use other ports, and are left alone.
pub(crate) fn firewall<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    let on = p.store.state.settings.flag(&ONLY_SERVER_SENDS);
    let rules = format!(
        "table inet panelkeel_smtp {{\n chain out {{\n  type filter hook output priority 0; policy accept;\n  \
         tcp dport 25 fib daddr type != local meta skuid != {{ 0, \"{}\" }} reject with icmpx admin-prohibited\n \
         }}\n}}\n",
        here().exim_user,
    );
    p.system.limit_smtp(on.then_some(rules.as_str()))
}

fn country(text: &str) -> Result<String, String> {
    let code = text.trim().to_ascii_uppercase();
    if countries::known().contains(&*code) {
        return Ok(code);
    }
    Err(format!("“{}” is not the code of a country, such as GR.", text.escape_debug()))
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // An administrator can also be a token with some rights only.
    caller.need("all")?;
    if p.system.mail_host().is_none() {
        return reject("This server has no mail server.");
    }
    let state = &p.store.state.mailserver;
    match op {
        Op::Options => {}
        Op::SetOptions { values, password } => {
            let mut checked = vec![];
            for (name, value) in values {
                let Some(key) = options::ALL.iter().find(|k| k.name == name) else {
                    return reject(format!("The mail server has no setting “{}”.", name.escape_debug()));
                };
                checked.push((key, key.check(&value).map_err(Failure::Rejected)?));
            }
            if password.as_ref().is_some_and(|p| p.0.len() > 500 || p.0.chars().any(char::is_control)) {
                return reject("The password for the other server is too long, or has more than one line.");
            }
            change(p, |s| {
                checked.into_iter().for_each(|(key, value)| s.options.set(key, value));
                if let Some(password) = password {
                    s.relay_password = Some(password).filter(|p| !p.0.is_empty());
                }
            })?;
        }
        Op::ResetOptions => change(p, |s| (s.options, s.relay_password) = Default::default())?,
        Op::Check { repair } => {
            let look = |e| internal("test the mail server's configuration")(e);
            let mut fault = p.system.test_mail_server(None).map_err(look)?;
            if repair && fault.is_some() {
                let files = files(p, state).map_err(look)?;
                fault = match p.system.publish_mail_server(&files) {
                    Ok(()) => p.system.test_mail_server(None).map_err(look)?,
                    Err(Refusal::Fault(f)) => Some(f),
                    Err(Refusal::Failed(e)) => return Err(look(e)),
                };
            }
            return Ok(Reply::Checked(fault));
        }
        Op::Try(text) => {
            let fault = p.system.test_mail_server(Some(&text));
            return fault.map(Reply::Checked).map_err(internal("test the configuration"));
        }
        Op::Abilities => {
            let (version, options) = p.system.mail_server_abilities().map_err(internal("ask the mail server"))?;
            return Ok(Reply::Abilities { version, options });
        }
        Op::Text => {
            let (exim, dovecot) = p.system.mail_server_text().map_err(internal("read the configuration"))?;
            return Ok(Reply::Text { exim, dovecot });
        }
        Op::CleanUp => {
            p.system.clean_up_mail_server().map_err(internal("remove the files of a test"))?;
            return Ok(Reply::Done);
        }
        Op::Blocks => {
            return Ok(Reply::Blocks {
                countries: state.countries.iter().cloned().collect(),
                domains: state.domains.iter().cloned().collect(),
                known: countries::known().into_iter().map(Into::into).collect(),
                source: p.system.country_source(),
            });
        }
        Op::Block { what, names, on } => {
            let check = if what == Blocked::Country { country } else { options::pattern };
            let names: BTreeSet<String> =
                names.iter().map(|n| check(n)).collect::<Result<_, _>>().map_err(Failure::Rejected)?;
            if what == Blocked::Country && on && p.system.country_source().is_none() {
                return reject("This server has no list of addresses by country. Install the package geoip-database.");
            }
            let old = if what == Blocked::Country { &state.countries } else { &state.domains };
            let new: BTreeSet<String> =
                if on { old.union(&names).cloned().collect() } else { old.difference(&names).cloned().collect() };
            if new.len() > 10_000 {
                return reject("The list can have up to 10,000 entries.");
            }
            let updated = new != *old;
            if updated {
                change(p, |s| *(if what == Blocked::Country { &mut s.countries } else { &mut s.domains }) = new)?;
            }
            return Ok(Reply::Updated(updated));
        }
        Op::SpamFilter => {
            let s = &state.spam;
            return Ok(Reply::SpamFilter(SpamFilter {
                children: s.children.or(Some(5)),
                connections: s.connections.or(Some(200)),
                child_timeout: s.child_timeout.or(Some(300)),
                tcp_timeout: s.tcp_timeout.or(Some(30)),
            }));
        }
        Op::SetSpamFilter(new) => {
            for (name, value, most) in [
                ("number of processes", new.children, 500),
                ("number of messages for each process", new.connections, 100_000),
                ("time for a message", new.child_timeout, 3600),
                ("time for a connection", new.tcp_timeout, 3600),
            ] {
                if value.is_some_and(|v| !(1..=most).contains(&v)) {
                    return reject(format!("The {name} must be from 1 to {most}."));
                }
            }
            change(p, |s| {
                let old = &mut s.spam;
                old.children = new.children.or(old.children);
                old.connections = new.connections.or(old.connections);
                old.child_timeout = new.child_timeout.or(old.child_timeout);
                old.tcp_timeout = new.tcp_timeout.or(old.tcp_timeout);
            })?;
            return Ok(Reply::Done);
        }
    }
    let state = &p.store.state.mailserver;
    Ok(Reply::Options {
        options: options::ALL.iter().map(|k| k.describe(&state.options)).collect(),
        password_set: state.relay_password.is_some(),
    })
}

/// How long Exim tries to deliver a message, in days.
pub(crate) fn retry_days(state: &State) -> i64 {
    state.options.number(&options::RETRY) as i64
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub files: Files,
    /// What the mail server says against the next files.
    pub fault: Option<Fault>,
    pub firewall: Option<String>,
}

impl System for FakeSystem {
    fn publish_mail_server(&mut self, files: &Files) -> Result<(), Refusal> {
        if let Some(fault) = self.mailserver.fault.clone() {
            return Err(Refusal::Fault(fault));
        }
        self.mailserver.files = files.clone();
        Ok(())
    }
    fn test_mail_server(&self, text: Option<&str>) -> io::Result<Option<Fault>> {
        let broken = text.is_some_and(|t| t.contains("nonsense"));
        let fault = Fault { line: Some(2), message: "main option \"nonsense\" unknown".into() };
        Ok(self.mailserver.fault.clone().or(broken.then_some(fault)))
    }
    fn mail_server_abilities(&self) -> io::Result<(String, Vec<String>)> {
        Ok(("Exim version 4.97\nSupport for: DKIM SPF Content_Scanning\n".into(), vec!["message_size_limit".into()]))
    }
    fn mail_server_text(&self) -> io::Result<(String, String)> {
        Ok((self.mailserver.files.exim.clone(), self.mailserver.files.dovecot.clone()))
    }
    fn clean_up_mail_server(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn country_source(&self) -> Option<String> {
        Some("Test 20260101".into())
    }
    fn country_networks(&self, countries: &BTreeSet<String>) -> io::Result<Vec<ipnet::IpNet>> {
        Ok(if countries.contains("GR") { vec!["192.0.2.0/24".parse().map_err(io::Error::other)?] } else { vec![] })
    }
    fn limit_smtp(&mut self, rules: Option<&str>) -> io::Result<()> {
        self.mailserver.firewall = rules.map(Into::into);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
