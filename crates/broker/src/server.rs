//! The server itself: its services and their recovery, health, name, time,
//! addresses, and messages to the administrator.
//!
//! This work can take minutes, so it runs without the lock on the panel's
//! state, and takes that lock only to read or save something.

mod fake;
mod health;
pub mod machine;
#[cfg(test)]
mod tests;
pub(crate) mod watch;

use crate::settings::{Key, KeyKind};
use crate::{
    Caller, Inner, Panel, access, dns, domains, internal, ipv6, mail, reject, resellers, session, setup, system,
    validate,
};
pub use fake::{Fake, FakeMachine};
use machine::{Added, AddedAddresses, AllAddresses, Machine, NoChange, Real, Unit};
use panelkeel_proto::server::{Address, Event, Identity, Importance, Op, Reply, Service};
use panelkeel_proto::settings::Module;
use panelkeel_proto::watch::{Answer, Found, Question};
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Reply as AnyReply};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const INTERVAL: Key = Key::main("chkservd_check_interval", KeyKind::Number(60, 7200), "300", "service checks");
/// 0: never.
const THRESHOLD: Key = Key::main("tcp_check_failure_threshold", KeyKind::Number(0, 20), "3", "service checks");
const QUIET_RECOVERY: Key = Key::main("skip_chkservd_recovery_notify", KeyKind::Flag, "0", "service checks");
const NO_DISKS: Key = Key::main("skipdiskusage", KeyKind::Flag, "0", "disk checks");
const DISK_WARN: Key = Key::main("system_diskusage_warn_percent", KeyKind::Decimal(0.0, 100.0), "82.55", "disk checks");
const DISK_FULL: Key =
    Key::main("system_diskusage_critical_percent", KeyKind::Decimal(0.0, 100.0), "92.55", "disk checks");
const NO_MEMORY: Key = Key::main("skipoomcheck", KeyKind::Flag, "0", "memory checks");
/// Who gets the messages about the server.
pub(crate) const CONTACT: Key = Key {
    module: Module::Basic,
    name: "CONTACTEMAIL",
    kind: KeyKind::Text(contact),
    default: "",
    part: "messages to the administrator",
};

pub const SETTINGS: &[Key] = &[INTERVAL, THRESHOLD, QUIET_RECOVERY, NO_DISKS, DISK_WARN, DISK_FULL, NO_MEMORY, CONTACT];

fn contact(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() { Ok(String::new()) } else { validate::email(text).map(|()| text.to_owned()) }
}

pub trait System {
    fn machine(&self) -> Arc<dyn Machine>;
}

impl System for system::Linux {
    fn machine(&self) -> Arc<dyn Machine> {
        Arc::new(Real)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Services for which somebody chose. The others are watched while they are enabled.
    monitored: BTreeMap<String, bool>,
    /// By app and event, such as `chkservd/Notify`.
    importances: BTreeMap<String, Importance>,
    added: AddedAddresses,
    /// What the internet sees instead of an address of this server.
    public: BTreeMap<Ipv4Addr, Ipv4Addr>,
    /// What public DNS called each of this server's addresses when somebody last asked.
    pub(crate) names: BTreeMap<IpAddr, String>,
}

/// What this part remembers while the broker runs.
#[derive(Default)]
pub(crate) struct Live {
    /// One change to the server at a time. The checks wait for it too, so they
    /// do not see a service that is just being restarted.
    pub(crate) busy: Mutex<()>,
    pub(crate) seen: Mutex<watch::Seen>,
}

pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A service by its documented name.
struct Known {
    name: &'static str,
    title: &'static str,
    /// Its units on the supported systems. The missing ones do not count.
    units: &'static [&'static str],
    /// The panel does not work without it, so it is always enabled and watched.
    fixed: bool,
    /// Tests its configuration.
    test: Test,
}

enum Test {
    /// A program and its arguments, or nothing.
    Is(&'static [&'static str]),
    Exim,
    Apache,
}

impl Test {
    fn command(&self) -> Vec<&'static str> {
        match self {
            Self::Is(all) => all.to_vec(),
            Self::Exim => vec![panelkeel_places::here().exim, "-bV"],
            Self::Apache => vec![panelkeel_places::here().apache_control, "configtest"],
        }
    }
}

const fn known(name: &'static str, title: &'static str, units: &'static [&'static str]) -> Known {
    Known { name, title, units, fixed: false, test: Test::Is(&[]) }
}

const DOVECOT: Known = Known { test: Test::Is(&["doveconf", "-n"]), ..known("", "", &["dovecot.service"]) };

const SERVICES: &[Known] = &[
    Known { fixed: true, ..known("apache_php_fpm", "PHP", &["php*-fpm.service"]) },
    // The socket starts the program when the first mail comes.
    known("cPGreyList", "Greylisting", &["panelkeel-greylist.socket"]),
    known("clamd", "Virus scanner", &["clamav-daemon.service", "clamd@scan.service"]),
    Known { fixed: true, ..known("cpsrvd", "This panel", &["panelkeel-web.service"]) },
    known("crond", "Scheduled tasks", &["cron.service", "crond.service"]),
    Known { test: Test::Exim, ..known("exim", "Outgoing and incoming mail", &["exim4.service", "exim.service"]) },
    known("ftpd", "FTP", &["panelkeel-ftp.service", "pure-ftpd.service", "proftpd.service", "vsftpd.service"]),
    Known { test: Test::Apache, ..known("httpd", "Web server", &["apache2.service", "httpd.service"]) },
    Known { name: "imap", title: "Mailboxes over IMAP", ..DOVECOT },
    known("ipaliases", "Additional IP addresses", &[machine::ADDRESS_UNIT]),
    Known { name: "lmtp", title: "Delivery into mailboxes", ..DOVECOT },
    known("mysql", "Database server", &["mariadb.service", "mysql.service", "mysqld.service"]),
    known("named", "DNS server", &["pdns.service"]),
    known("nscd", "Cache for user names", &["nscd.service", "unscd.service"]),
    Known { name: "pop", title: "Mailboxes over POP3", ..DOVECOT },
    // Not documented, like the next.
    known("panelkeel-apps", "Customers' apps", &["panelkeel-apps.service"]),
    // The only way from the web server to PHP. Its socket starts the program when it is needed.
    Known { fixed: true, ..known("panelkeel-gate", "Way to PHP", &["panelkeel-gate.socket"]) },
    known("panelkeel-terminal", "Terminals in the browser", &["panelkeel-terminal.service"]),
    known("panelkeel-webmail", "Webmail", &["panelkeel-webmail.service"]),
    // On Debian the first is empty and always "runs"; the servers are the others.
    known("postgresql", "PostgreSQL", &["postgresql.service", "postgresql@*.service"]),
    known("rsyslogd", "System log", &["rsyslog.service"]),
    known("spamd", "Spam filter", &["spamd.service", "spamassassin.service"]),
    Known { test: Test::Is(&["sshd", "-t"]), ..known("sshd", "SSH", &["ssh.service", "sshd.service", "ssh.socket"]) },
];

/// Whether other services of the table have the same program.
pub(crate) fn is_shared(name: &str) -> bool {
    SERVICES.iter().any(|k| k.name == name && SERVICES.iter().any(|o| o.name != name && o.units == k.units))
}

/// The units of a service that are in use.
pub(crate) fn used_units(m: &dyn Machine, name: &str) -> io::Result<Vec<String>> {
    let Some(known) = SERVICES.iter().find(|s| s.name == name) else { return Ok(vec![]) };
    let used = m.units(known.units)?.into_iter().filter(|u| u.enabled || u.state == "active");
    Ok(used.map(|u| u.id).collect())
}

/// Starts a service for good. One that is not installed is no error.
pub(crate) fn start_units(m: &dyn Machine, name: &str) -> io::Result<()> {
    let Some(known) = SERVICES.iter().find(|s| s.name == name) else { return Ok(()) };
    // Of several units, such as a service and its socket, the first is enough.
    let Some(first) = m.units(known.units)?.into_iter().next() else { return Ok(()) };
    m.test_configuration(&known.test.command())?;
    m.switch_units(&[first.id], true)
}

fn service(name: &str) -> Result<&'static Known, Failure> {
    let known = SERVICES.iter().find(|s| s.name == name);
    known.ok_or_else(|| Failure::Rejected(format!("This server has no service “{}”.", name.escape_debug())))
}

/// One kind of message to the administrator. The names of the first three are the documented ones.
struct Kind {
    app: &'static str,
    event: &'static str,
    default: Importance,
}

const fn kind(app: &'static str, event: &'static str, default: Importance) -> Kind {
    Kind { app, event, default }
}

const EVENTS: &[Kind] = &[
    // Not documented with this name.
    kind("Software", "Notify", Importance::High),
    kind("chkservd", "Notify", Importance::High),
    kind("chkservd", "DiskUsage", Importance::High),
    kind("chkservd", "OOM", Importance::High),
    // Undocumented: these are off, because busy servers would send too many.
    kind("killacct", "Notify", Importance::Disabled),
    kind("suspendacct", "Notify", Importance::Disabled),
    kind("unsuspendacct", "Notify", Importance::Disabled),
    kind("upacct", "Notify", Importance::Disabled),
    kind("wwwacct", "Notify", Importance::Disabled),
];

/// Something that the administrator may want to know.
pub(crate) struct Notice {
    app: &'static str,
    event: &'static str,
    subject: String,
    text: String,
}

impl Notice {
    /// Nightly work on packages or the panel itself that did not succeed.
    pub(crate) fn software(subject: &str, text: String) -> Self {
        Self { app: "Software", event: "Notify", subject: subject.into(), text }
    }
}

/// What to tell after this operation has worked.
pub(crate) fn account_event(op: &AnyOp) -> Option<Notice> {
    let (app, user, text) = match op {
        AnyOp::CreateAccount { user, domain, .. } => {
            ("wwwacct", user, format!("created for the domain {}", domain.escape_debug()))
        }
        AnyOp::RemoveAccount { user, .. } => ("killacct", user, "removed with everything in it".into()),
        AnyOp::SuspendAccount { user, .. } => ("suspendacct", user, "suspended".into()),
        AnyOp::UnsuspendAccount { user } => ("unsuspendacct", user, "unsuspended".into()),
        AnyOp::ChangePackage { user, package } => {
            ("upacct", user, format!("moved to the package “{}”", package.escape_debug()))
        }
        _ => return None,
    };
    let subject = format!("Account {user}: {text}");
    Some(Notice { app, event: "Notify", text: format!("The account {user} was {text}."), subject })
}

/// What was done, in the words of the caller's next line.
fn done() -> Outcome {
    Ok(AnyReply::Server(Reply::Done))
}

fn note(text: impl Into<String>) -> Outcome {
    Ok(AnyReply::Server(Reply::Note(text.into())))
}

/// Whether these units do their work: all that should run do, and at least one does.
fn is_running(units: &[Unit]) -> bool {
    // A service that starts or stops right now has not failed.
    let up = |u: &Unit| ["active", "activating", "reloading", "deactivating"].contains(&u.state.as_str());
    units.iter().any(up) && units.iter().filter(|u| u.enabled).all(up)
}

/// Whether accounts can get this address, as far as the panel knows without a look at the network.
pub(crate) fn gives(state: &crate::store::State, address: &str) -> bool {
    let of = |local: &Ipv4Addr| state.server.public.get(local).unwrap_or(local).to_string();
    address == state.shared_ip || state.server.added.keys().any(|a| of(a) == address)
}

/// All addresses that `gives` allows.
pub(crate) fn all_given(state: &crate::store::State) -> Vec<String> {
    let of = |local: &Ipv4Addr| state.server.public.get(local).unwrap_or(local).to_string();
    std::iter::once(state.shared_ip.clone()).chain(state.server.added.keys().map(of)).collect()
}

/// Every address the panel added, as seen from the internet (the public one
/// where the address is behind NAT).
pub(crate) fn added_addresses(state: &crate::store::State) -> Vec<std::net::IpAddr> {
    let of = |local: &Ipv4Addr| *state.server.public.get(local).unwrap_or(local);
    state.server.added.keys().map(|a| std::net::IpAddr::V4(of(a))).collect()
}

/// What the system must have: the addresses added by the administrator, and those of accounts.
pub(crate) fn every(state: &crate::store::State) -> AllAddresses {
    with(&state.server.added, state)
}

/// The same with another list of the administrator's addresses.
fn with(added: &AddedAddresses, state: &crate::store::State) -> AllAddresses {
    let v4 = added.iter().map(|(a, x)| (IpAddr::V4(*a), x.clone()));
    v4.chain(state.ipv6.bound.iter().map(|(a, x)| (IpAddr::V6(*a), x.clone()))).collect()
}

/// The host name's rules that are documented.
fn check_hostname(name: &str) -> Result<String, String> {
    let name = validate::domain(name)?;
    if name.matches('.').count() < 2 {
        return Err("The host name must have at least three parts, such as server.example.com.".into());
    }
    if name.starts_with("www") || name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err("The host name must not begin with “www” or a digit.".into());
    }
    // The panel's own addresses in every domain.
    if name.split('.').next().is_some_and(|l| {
        [
            "cpanel",
            "webmail",
            "whm",
            "webdisk",
            "cpcalendars",
            "cpcontacts",
            "mail",
            "ftp",
            "autodiscover",
            "autoconfig",
        ]
        .contains(&l)
    }) {
        return Err("The first part of this host name is used for a service of each domain. Choose another.".into());
    }
    // Longer names do not fit into the kernel's record.
    if name.len() > 64 {
        return Err("The host name must not be longer than 64 characters.".into());
    }
    Ok(name)
}

impl<S: system::System> Panel<S> {
    pub(crate) fn machine(&self) -> Arc<dyn Machine> {
        self.lock().system.machine()
    }

    pub(crate) fn run_server(&self, caller: &Caller, op: Op) -> Outcome {
        let op = AnyOp::Server(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        let AnyOp::Server(op) = op else { return Err(Failure::AccessDenied) };
        match &op {
            Op::Overview { account } => {
                caller.may_use(account)?;
                self.lock().account(account)?;
            }
            Op::Services { .. } | Op::Health | Op::Disks | Op::NeedsReboot => caller.need("status")?,
            // Documented: who manages only DNS servers may do this for only that service.
            Op::Restart { name, .. } if name == "named" && caller.has("clustering") => {}
            Op::Configure { name, .. } if name == "named" && caller.has("clustering") => {}
            Op::Restart { .. } => caller.need("restart")?,
            _ => caller.need("all")?,
        }
        let machine = self.machine();
        let m = &*machine;
        let ok = |reply| Ok(AnyReply::Server(reply));
        match op {
            Op::Services { name } => {
                let mut all = self.services(m)?;
                if let Some(name) = name {
                    service(&name)?;
                    all.retain(|s| s.name == name);
                }
                ok(Reply::Services(all))
            }
            Op::Restart { name, later } => self.restart(caller, machine, &name, later),
            Op::Configure { name, enabled, monitored } => self.configure(caller, m, &name, enabled, monitored),
            Op::MonitorAll => {
                let enabled: Vec<_> = self.services(m)?.into_iter().filter(|s| s.enabled).map(|s| s.name).collect();
                self.lock().save(|s| s.server.monitored.extend(enabled.into_iter().map(|n| (n, true))))?;
                ok(Reply::Services(self.services(m)?))
            }
            Op::Overview { .. } => {
                let load = self.lock().system.load();
                ok(Reply::Overview {
                    services: self.services(m)?,
                    load,
                    processors: health::processors(),
                    memory: health::memory(),
                    disks: m.disks().map_err(internal("read the disks"))?,
                })
            }
            Op::Health => {
                let load = self.lock().system.load();
                ok(Reply::Health(m.health(load)))
            }
            Op::Disks => ok(Reply::Disks(m.disks().map_err(internal("read the disks"))?)),
            Op::NeedsReboot => ok(Reply::NeedsReboot(m.needs_reboot())),
            Op::Reboot { force } => {
                panelkeel_log::info!("the server restarts because the administrator asked for it");
                let context = panelkeel_log::current();
                std::thread::spawn(move || {
                    let _request = context.map(panelkeel_log::enter);
                    if let Err(e) = machine.reboot(force) {
                        panelkeel_log::error!("the server could not be restarted: {e}");
                    }
                });
                done()
            }
            Op::Identity => ok(Reply::Identity(Identity {
                hostname: self.lock().system.hostname(),
                time: crate::now(),
                zone: m.time_zone(),
                zones: m.time_zones(),
                time_synchronised: m.time_synchronised(),
                resolvers: m.resolvers(),
            })),
            Op::SetHostname { name } => self.set_hostname(m, &name),
            Op::SetTimeZone { zone } => {
                if !m.time_zones().contains(&zone) {
                    return reject(format!("There is no time zone “{}”.", zone.escape_debug()));
                }
                let _busy = locked(&self.server.busy);
                m.set_time_zone(&zone).map_err(internal("change the time zone"))?;
                // It would otherwise start tasks at the old times.
                self.restart_now(m, service("crond")?).map_err(internal("restart the scheduled tasks"))?;
                note(
                    "Programs that already run keep the old time zone until they restart. Scheduled tasks use the new one.",
                )
            }
            Op::SetResolvers { servers } => self.set_resolvers(m, &servers),
            Op::Addresses => ok(Reply::Addresses(self.addresses(m)?)),
            Op::AddAddresses { addresses, prefix } => self.add_addresses(m, &addresses, prefix),
            Op::RemoveAddress { address, interface, only_if_up } => {
                self.remove_address(m, address, interface, only_if_up)
            }
            Op::SetPublicAddress { local, public } => self.set_public_address(m, local, public),
            Op::MoveAccount { account, address } => {
                let all = self.addresses(m)?;
                if !all.iter().any(|a| a.public == address) {
                    return reject(format!("{address} is not an address of this server."));
                }
                self.lock().move_account(&account, address)?;
                done()
            }
            Op::SharedAddress { user } => {
                let p = self.lock();
                ok(Reply::SharedAddress(match user.as_str() {
                    "root" => p.store.state.shared_ip.clone(),
                    // Documented: this for somebody without a shared address of their own.
                    user => resellers::own_main_address(&p.store.state, user).unwrap_or_else(|| "~".into()),
                }))
            }
            Op::Events => {
                let state = self.lock().store.state.server.clone();
                let event =
                    |k: &Kind| Event { app: k.app.into(), event: k.event.into(), importance: state.importance(k) };
                ok(Reply::Events(EVENTS.iter().map(event).collect()))
            }
            Op::SetImportance { app, event, importance } => {
                let fits = |k: &&Kind| k.app == app && event.as_ref().is_none_or(|e| e == k.event);
                let found: Vec<_> = EVENTS.iter().filter(fits).map(|k| format!("{}/{}", k.app, k.event)).collect();
                if found.is_empty() {
                    return reject("This server sends no messages with this name, so it has no effect.");
                }
                self.lock().save(|s| s.server.importances.extend(found.into_iter().map(|k| (k, importance))))?;
                done()
            }
            Op::TestMessage => {
                let (to, host) = {
                    let p = self.lock();
                    (p.store.state.settings.text(&CONTACT).to_owned(), p.system.hostname())
                };
                if to.is_empty() {
                    return reject("Set an address for messages about the server first.");
                }
                if !m.has_mail() {
                    return reject("This server has no mail server, so it cannot send messages.");
                }
                let text = "This is a test. Messages about this server arrive here.";
                m.send_message(&to, &message(&host, &to, Importance::Medium, "Test message", text))
                    .map_err(internal("send the message"))?;
                note(format!("The message to {to} waits in the mail queue, which is sent every few minutes."))
            }
            Op::Log { text, problems, seconds, last } => {
                let part = m.log(text, problems, seconds, last.min(500)).map_err(internal("read the log"))?;
                let machine::LogPart { entries, left_out, more, debug } = part;
                ok(Reply::Log { entries, left_out, more, debug })
            }
            Op::SetDebugLog { on } => {
                m.set_debug_log(on).map_err(internal("change the log"))?;
                done()
            }
        }
    }

    fn services(&self, m: &dyn Machine) -> Result<Vec<Service>, Failure> {
        self.read_services(m).map_err(internal("read the services"))
    }

    pub(crate) fn installed_services(&self) -> io::Result<BTreeSet<String>> {
        let all = self.read_services(&*self.machine())?;
        Ok(all.into_iter().filter(|s| s.installed).map(|s| s.name).collect())
    }

    pub(crate) fn enabled_services(&self) -> io::Result<Vec<String>> {
        let all = self.read_services(&*self.machine())?;
        Ok(all.into_iter().filter(|s| s.enabled).map(|s| s.name).collect())
    }

    fn read_services(&self, m: &dyn Machine) -> io::Result<Vec<Service>> {
        let (monitored, profile) = {
            let state = &self.lock().store.state;
            (state.server.monitored.clone(), state.profile.clone())
        };
        let problems = locked(&self.server.seen).problems.clone();
        // One question for all. The place of a unit says whose it is.
        let one = |k: &Known| -> io::Result<Service> {
            let units = m.units(k.units)?;
            // Of several with one program, the profile can leave out some.
            let enabled = units.iter().any(|u| u.enabled) && !profile.stops(k.name);
            let monitored = enabled && (k.fixed || monitored.get(k.name).copied().unwrap_or(true));
            let shares = |o: &&Known| o.name != k.name && o.units == k.units;
            Ok(Service {
                name: k.name.into(),
                title: k.title.into(),
                installed: !units.is_empty(),
                enabled,
                monitored,
                running: is_running(&units),
                problem: problems.get(k.name).filter(|_| monitored).cloned(),
                shares_with: SERVICES.iter().filter(shares).map(|o| o.name.into()).collect(),
                fixed: k.fixed,
            })
        };
        // Side by side, because each costs a call of a program.
        std::thread::scope(|scope| {
            let all: Vec<_> = SERVICES.iter().map(|k| scope.spawn(move || one(k))).collect();
            all.into_iter().map(|t| t.join().unwrap_or_else(|_| Err(io::Error::other("the check failed")))).collect()
        })
    }

    fn restart(&self, caller: &Caller, machine: Arc<dyn Machine>, name: &str, later: bool) -> Outcome {
        let known = service(name)?;
        let units = machine.units(known.units).map_err(internal("read the service"))?;
        if units.is_empty() {
            return reject(format!("The service “{name}” is not installed."));
        }
        if self.lock().store.state.profile.stops(name) || !units.iter().any(|u| u.enabled || u.state == "active") {
            return reject(format!("The service “{name}” is switched off. Enable it first."));
        }
        let output = if later || known.name == "cpsrvd" {
            let context = panelkeel_log::current();
            let units = running_units(&units);
            std::thread::spawn(move || {
                let _request = context.map(panelkeel_log::enter);
                // The answer goes out through the panel's own service.
                std::thread::sleep(Duration::from_secs(1));
                let work =
                    machine.test_configuration(&known.test.command()).and_then(|()| machine.restart_units(&units));
                if let Err(e) = work {
                    panelkeel_log::error!("{} could not be restarted: {e}", known.name);
                }
            });
            if later { String::new() } else { "The panel restarts in a second. You stay signed in.\n".into() }
        } else {
            let _busy = locked(&self.server.busy);
            self.restart_now(&*machine, known).map_err(|e| service_failure(caller, known, &e))?;
            let after = machine.units(known.units).map_err(internal("read the service"))?;
            if !is_running(&after) {
                return reject(format!("{} was restarted, but does not run.", known.title));
            }
            locked(&self.server.seen).forget(known.name);
            format!("{name} was restarted and runs.\n")
        };
        Ok(AnyReply::Server(Reply::Restarted { name: name.into(), output }))
    }

    /// A running service is only stopped if it will start again.
    fn restart_now(&self, m: &dyn Machine, known: &Known) -> io::Result<()> {
        let units = running_units(&m.units(known.units)?);
        if units.is_empty() {
            return Ok(());
        }
        m.test_configuration(&known.test.command())?;
        m.restart_units(&units)
    }

    fn configure(
        &self,
        caller: &Caller,
        m: &dyn Machine,
        name: &str,
        enabled: Option<bool>,
        monitored: Option<bool>,
    ) -> Outcome {
        let known = service(name)?;
        let all = self.services(m)?;
        let now = all.iter().find(|s| s.name == name);
        if !now.is_some_and(|s| s.installed) {
            return reject(format!("The service “{name}” is not installed."));
        }
        if known.fixed && (enabled == Some(false) || monitored == Some(false)) {
            return reject(format!("The panel needs “{name}”, so it is always enabled and watched."));
        }
        if (enabled == Some(true) || monitored == Some(true)) && self.lock().store.state.profile.stops(name) {
            return reject(format!("This server's profile leaves out “{name}”. Change the profile first."));
        }
        let shared = now.map(|s| s.shares_with.join(", ")).unwrap_or_default();
        if enabled == Some(false) && !shared.is_empty() {
            return reject(format!("“{name}” cannot be switched off alone: the same program also does {shared}."));
        }
        let _busy = locked(&self.server.busy);
        if let Some(on) = enabled
            && now.is_some_and(|s| s.enabled != on || s.running != on)
        {
            let units: Vec<_> = m.units(known.units).map_err(internal("read the service"))?;
            let off: Vec<_> = units.iter().filter(|u| u.enabled || u.state == "active").map(|u| u.id.clone()).collect();
            // Of several units, such as a service and its socket, the first is enough.
            let first = units.first().map(|u| u.id.clone());
            let chosen = if !on {
                off
            } else if off.is_empty() {
                first.into_iter().collect()
            } else {
                off
            };
            if on {
                m.test_configuration(&known.test.command()).map_err(|e| service_failure(caller, known, &e))?;
            }
            m.switch_units(&chosen, on).map_err(|e| service_failure(caller, known, &e))?;
        }
        if let Some(on) = monitored {
            self.lock().save(|s| {
                s.server.monitored.insert(name.into(), on);
            })?;
        }
        locked(&self.server.seen).forget(name);
        done()
    }

    fn set_hostname(&self, m: &dyn Machine, name: &str) -> Outcome {
        let name = check_hostname(name).map_err(Failure::Rejected)?;
        let _busy = locked(&self.server.busy);
        let old = {
            let p = self.lock();
            let hosted =
                |user: &String| domains::websites(&p, user).iter().any(|w| w.name == name || w.aliases.contains(&name));
            if p.store.state.dns.zones.contains_key(&name) || p.store.state.accounts.keys().any(hosted) {
                return reject("An account uses this domain. The host name must be one that no account uses.");
            }
            p.system.hostname()
        };
        if old == name {
            return done();
        }
        let exim = service("exim")?;
        // After an error, this has put the old name back itself.
        m.set_hostname(&name).map_err(internal("change the host name"))?;
        let follow = || -> io::Result<()> {
            self.restart_now(m, exim)?;
            let mut p = self.lock();
            if p.system.mail_host().is_some() { mail::refresh(&mut p) } else { Ok(()) }
        };
        if let Err(e) = follow() {
            if let Err(undo) = m.set_hostname(&old).and_then(|()| follow()) {
                panelkeel_log::error!("could not undo the change of the host name: {undo}");
            }
            return Err(internal("change the host name")(e));
        }
        // The name has changed already, so this is no reason to call it a failure.
        let covered = setup::renamed(&mut self.lock(), &name).unwrap_or_else(|e| {
            panelkeel_log::error!("could not ask for a certificate for the new host name: {e:?}");
            false
        });
        let warn = if covered { "" } else { " Mail programs and browsers warn until this name has a certificate." };
        note(format!("The DNS of {name} must point to this server.{warn}"))
    }

    fn set_resolvers(&self, m: &dyn Machine, servers: &[IpAddr]) -> Outcome {
        if servers.is_empty() || servers.len() > 3 {
            return reject("Name one to three name servers.");
        }
        for (at, s) in servers.iter().enumerate() {
            if s.is_loopback() || s.is_unspecified() || s.is_multicast() {
                return reject(format!("{s} cannot be used as a name server for this server."));
            }
            if servers[..at].contains(s) {
                return reject(format!("{s} is there twice."));
            }
        }
        let _busy = locked(&self.server.busy);
        let undo = match m.set_resolvers(servers) {
            Ok(undo) => undo,
            Err(NoChange::Refused(why)) => return reject(why),
            Err(NoChange::Failed(e)) => return Err(internal("change the name servers")(e)),
        };
        let bad: Vec<String> = match m.ask(&Question::Resolvers) {
            Ok(Answer::Resolvers(all)) if !all.is_empty() => all
                .into_iter()
                .filter(|(_, why)| !why.is_empty())
                .map(|(server, why)| format!("{server}: {why}"))
                .collect(),
            other => {
                panelkeel_log::error!("the new name servers could not be tried: {other:?}");
                vec!["they could not be tried".into()]
            }
        };
        if bad.is_empty() {
            return done();
        }
        undo().map_err(internal("put the old name servers back"))?;
        reject(format!("Nothing was changed, because the server could not find names with these: {}.", bad.join("; ")))
    }

    /// The addresses of this server, without those that only it can reach.
    pub(crate) fn addresses(&self, m: &dyn Machine) -> Result<Vec<Address>, Failure> {
        let found = found_addresses(m).map_err(internal("read the server's addresses"))?;
        Ok(describe(&self.lock().store.state, found))
    }

    fn add_addresses(&self, m: &dyn Machine, addresses: &[Ipv4Addr], prefix: u8) -> Outcome {
        if !(8..=32).contains(&prefix) {
            return reject("The network mask is not one for addresses on the internet.");
        }
        if addresses.is_empty() {
            return reject("There is no address to add.");
        }
        if addresses.len() > 256 {
            return reject("Add at most 256 addresses at once.");
        }
        let bad = |a: &&Ipv4Addr| {
            let net = ipnet::Ipv4Net::new(**a, prefix);
            let edge = net.is_ok_and(|n| prefix < 31 && (n.network() == **a || n.broadcast() == **a));
            a.is_loopback() || a.is_multicast() || a.is_unspecified() || a.is_broadcast() || a.is_link_local() || edge
        };
        if let Some(bad) = addresses.iter().find(bad) {
            return reject(format!("{bad} with this network mask is not an address that a server can have."));
        }
        let _busy = locked(&self.server.busy);
        let found = found_addresses(m).map_err(internal("read the server's addresses"))?;
        let there = |a: &Ipv4Addr| found.iter().any(|f| f.address == IpAddr::V4(*a));
        let (old, new): (Vec<_>, Vec<_>) = addresses.iter().copied().partition(there);
        let mut messages: Vec<String> =
            old.iter().map(|a| format!("{a} is already an address of this server.")).collect();
        if new.is_empty() {
            return reject(messages.join(" "));
        }
        let main = found.iter().find(|f| f.outward && f.address.is_ipv4());
        let Some(interface) = main.map(|f| device(&f.interface).to_owned()) else {
            return reject("The server has no network interface that leads to the internet.");
        };
        let before = self.lock().store.state.server.added.clone();
        let mut all = before.clone();
        all.extend(new.iter().map(|a| (*a, Added { prefix, interface: interface.clone() })));
        let apply = || -> io::Result<()> {
            let every = with(&all, &self.lock().store.state);
            m.set_addresses(&every, &[])?;
            let after = found_addresses(m)?;
            match new.iter().find(|a| !after.iter().any(|f| f.address == IpAddr::V4(**a))) {
                Some(missing) => Err(io::Error::other(format!("{missing} did not become active"))),
                None => self.lock().store.update(|s| s.server.added = all.clone()),
            }
        };
        if let Err(e) = apply() {
            let gone = Added { prefix, interface: interface.clone() };
            let gone: Vec<_> = new.iter().map(|a| (IpAddr::V4(*a), gone.clone())).collect();
            let before = with(&before, &self.lock().store.state);
            if let Err(undo) = m.set_addresses(&before, &gone) {
                panelkeel_log::error!("could not remove the new addresses again: {undo}");
            }
            return Err(internal("add the addresses")(e));
        }
        messages.extend(new.iter().map(|a| format!("{a} was added to {interface}.")));
        Ok(AnyReply::Server(Reply::Messages(messages)))
    }

    fn remove_address(&self, m: &dyn Machine, a: Ipv4Addr, interface: Option<String>, only_if_up: bool) -> Outcome {
        let _busy = locked(&self.server.busy);
        let all = self.addresses(m)?;
        let before = self.lock().store.state.server.added.clone();
        let there = all.iter().find(|x| x.address == IpAddr::V4(a));
        let Some(added) = before.get(&a) else {
            return reject(match there {
                Some(_) => format!("{a} was not added by the panel, so remove it in the settings of the system."),
                None => format!("{a} is not an address of this server."),
            });
        };
        if there.is_some_and(|x| x.main) {
            return reject(format!("{a} is the main address of this server."));
        }
        let public = self.lock().store.state.server.public.get(&a).copied().unwrap_or(a);
        let users: Vec<_> = {
            let p = self.lock();
            p.store.state.accounts.iter().filter(|(_, x)| x.ip == public.to_string()).map(|(u, _)| u.clone()).collect()
        };
        if !users.is_empty() {
            return reject(format!("{a} is used by: {}. Give them another address first.", users.join(", ")));
        }
        let resellers = resellers::with_address(&self.lock().store.state, &public.to_string());
        if !resellers.is_empty() {
            return reject(format!(
                "{a} belongs to the resellers: {}. Give them another address first.",
                resellers.join(", ")
            ));
        }
        if interface.as_ref().is_some_and(|i| device(i) != added.interface) {
            return reject(format!("{a} is on {}.", added.interface));
        }
        if only_if_up && !there.is_some_and(|x| x.up) {
            return reject(format!("{} is down, so {a} stays.", added.interface));
        }
        let mut left = before.clone();
        left.remove(&a);
        let apply = || -> io::Result<()> {
            let every = with(&left, &self.lock().store.state);
            m.set_addresses(&every, &[(IpAddr::V4(a), added.clone())])?;
            if found_addresses(m)?.iter().any(|f| f.address == IpAddr::V4(a)) {
                return Err(io::Error::other(format!("{a} is still active")));
            }
            self.lock().store.update(|s| {
                s.server.added.remove(&a);
                s.server.public.remove(&a);
            })
        };
        if let Err(e) = apply() {
            let before = with(&before, &self.lock().store.state);
            if let Err(undo) = m.set_addresses(&before, &[]) {
                panelkeel_log::error!("could not add {a} again: {undo}");
            }
            return Err(internal("remove the address")(e));
        }
        done()
    }

    fn set_public_address(&self, m: &dyn Machine, local: Ipv4Addr, public: Ipv4Addr) -> Outcome {
        if public.is_loopback() || public.is_unspecified() || public.is_multicast() || public.is_broadcast() {
            return reject(format!("{public} is not an address on the internet."));
        }
        let _busy = locked(&self.server.busy);
        let all = self.addresses(m)?;
        let Some(now) = all.iter().find(|a| a.address == IpAddr::V4(local)) else {
            return reject(format!("{local} is not an address of this server."));
        };
        if all.iter().any(|a| a.address != now.address && a.public == IpAddr::V4(public)) {
            return reject(format!("{public} already belongs to another address of this server."));
        }
        if now.public == IpAddr::V4(public) {
            return done();
        }
        let IpAddr::V4(old) = now.public else { return reject(format!("{local} has no public address.")) };
        let mut p = self.lock();
        let main = now.main;
        let mut work = || {
            for user in &now.accounts {
                p.move_account(user, public)?;
            }
            if main {
                dns::send_from(&mut p, &old.to_string(), public).map_err(internal("change the DNS"))
            } else {
                Ok(())
            }
        };
        if let Err(e) = work() {
            // Those that were not reached yet have the old address already.
            for user in &now.accounts {
                if let Err(undo) = p.move_account(user, old) {
                    panelkeel_log::error!("could not undo the new address of {user}: {undo:?}");
                }
            }
            return Err(e);
        }
        p.save(|s| {
            s.server.public.insert(local, public);
            resellers::readdress(s, &old.to_string(), &public.to_string());
            if main {
                s.shared_ip = public.to_string();
            }
        })?;
        done()
    }

    /// Sends the administrator a message, if they want this kind.
    pub(crate) fn tell(&self, notice: &Notice) {
        let (machine, to, host, importance) = {
            let p = self.lock();
            let kind = EVENTS.iter().find(|k| k.app == notice.app && k.event == notice.event);
            let importance = kind.map_or(Importance::Disabled, |k| p.store.state.server.importance(k));
            let to = p.store.state.settings.text(&CONTACT).to_owned();
            (p.system.machine(), to, p.system.hostname(), importance)
        };
        if importance == Importance::Disabled || to.is_empty() || !machine.has_mail() {
            return;
        }
        send(&*machine, &host, &to, importance, &notice.subject, &notice.text);
    }

    /// A message to the owner of an account, or without an address to the administrator.
    pub(crate) fn send_notice(&self, to: Option<String>, importance: Importance, subject: &str, text: &str) {
        let (machine, to, host) = {
            let p = self.lock();
            let to = to.unwrap_or_else(|| p.store.state.settings.text(&CONTACT).to_owned());
            (p.system.machine(), to, p.system.hostname())
        };
        if !to.is_empty() && machine.has_mail() {
            send(&*machine, &host, &to, importance, subject, text);
        }
    }
}

impl State {
    /// After somebody chose not to, or to, watch a service.
    pub(crate) fn watch(&mut self, name: &str) {
        self.monitored.insert(name.into(), true);
    }

    fn importance(&self, k: &Kind) -> Importance {
        self.importances.get(&format!("{}/{}", k.app, k.event)).copied().unwrap_or(k.default)
    }
}

impl<S: system::System> Inner<S> {
    /// In the account's record and in its DNS zones.
    fn move_account(&mut self, user: &str, to: Ipv4Addr) -> Result<(), Failure> {
        let old = self.account(user)?.ip.clone();
        if old == to.to_string() {
            return Ok(());
        }
        dns::readdress(self, user, &old, to).map_err(internal("change the account's DNS"))?;
        let saved = self.save(|s| {
            if let Some(a) = s.accounts.get_mut(user) {
                a.ip = to.to_string();
            }
        });
        if saved.is_err()
            && let Ok(ip) = old.parse()
            && let Err(undo) = dns::readdress(self, user, &to.to_string(), ip)
        {
            panelkeel_log::error!("could not undo the change of {user}'s DNS: {undo}");
        }
        saved.map(|_| ())
    }
}

/// The interface of an address without its label.
fn device(interface: &str) -> &str {
    interface.split(':').next().unwrap_or_default()
}

fn running_units(units: &[Unit]) -> Vec<String> {
    units.iter().filter(|u| u.enabled || u.state == "active").map(|u| u.id.clone()).collect()
}

/// Services say what is wrong with their configuration, which the administrator needs to read.
fn service_failure(caller: &Caller, known: &Known, e: &io::Error) -> Failure {
    panelkeel_log::error!("{}: {e}", known.name);
    if !caller.is_administrator() {
        // It can name the domains of others.
        return Failure::Rejected(format!(
            "{}: this failed. The server's administrator finds the reason in the panel's log.",
            known.title
        ));
    }
    let why = panelkeel_log::tidy(&e.to_string());
    Failure::Rejected(format!("{}: {why}", known.title))
}

pub(crate) fn found_addresses(m: &dyn Machine) -> io::Result<Vec<Found>> {
    match m.ask(&Question::Addresses)? {
        Answer::Addresses(all) => Ok(all),
        _ => Err(io::Error::other("an unexpected answer")),
    }
}

/// The addresses of this server as others see them, each with the one that it has here.
pub(crate) fn own_addresses(state: &crate::store::State, m: &dyn Machine) -> io::Result<Vec<(IpAddr, IpAddr)>> {
    Ok(describe(state, found_addresses(m)?).into_iter().map(|a| (a.public, a.address)).collect())
}

/// `found` is only looked at, never trusted to be complete or true.
fn describe(state: &crate::store::State, found: Vec<Found>) -> Vec<Address> {
    let shared: Option<Ipv4Addr> = state.shared_ip.parse().ok();
    let v4 = |f: &Found| if let IpAddr::V4(a) = f.address { Some(a) } else { None };
    let local = |f: &Found| match f.address {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unicast_link_local(),
    };
    let own: Vec<Found> = found.into_iter().filter(|f| !local(f)).collect();
    // Behind address translation the shared address is not on this server. Then
    // it belongs to the first address that leads to the internet.
    let main = own.iter().find(|f| v4(f).is_some() && v4(f) == shared);
    let paired = || own.iter().find(|f| v4(f).is_some_and(|a| state.server.public.get(&a).copied() == shared));
    let outward = || own.iter().find(|f| f.outward && v4(f).is_some());
    let main = main.or_else(paired).or_else(outward).map(|f| f.address);
    let one = |f: &Found| {
        let public = v4(f).map(|a| match state.server.public.get(&a) {
            Some(public) => *public,
            None if main == Some(f.address) => shared.unwrap_or(a),
            None => a,
        });
        let public = public.map_or(f.address, IpAddr::V4);
        let text = public.to_string();
        Address {
            address: f.address,
            prefix: f.prefix,
            interface: f.interface.chars().filter(|c| c.is_ascii_graphic()).take(32).collect(),
            up: f.up,
            main: main == Some(f.address),
            ours: v4(f).is_some_and(|a| state.server.added.contains_key(&a)),
            public,
            name: state.server.names.get(&f.address).cloned(),
            accounts: match f.address {
                IpAddr::V4(_) => state.accounts.iter().filter(|(_, a)| a.ip == text).map(|(u, _)| u.clone()).collect(),
                IpAddr::V6(a) => ipv6::users(state, a),
            },
        }
    };
    own.iter().map(one).collect()
}

/// A header field without line breaks. Exim passes it on as it is, and mail programs of today
/// read UTF-8 there only if it is marked.
fn header(text: &str) -> String {
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if text.is_ascii() {
        return text;
    }
    let mut words: Vec<String> = vec![String::new()];
    for c in text.chars() {
        if words.last().is_some_and(|w| w.len() > 45) {
            words.push(String::new());
        }
        let mut bytes = [0; 4];
        let text: String = c.encode_utf8(&mut bytes).bytes().map(|b| format!("={b:02X}")).collect();
        let plain = c.is_ascii_alphanumeric();
        if let Some(w) = words.last_mut() {
            w.push_str(if plain { c.encode_utf8(&mut bytes) } else { &text });
        }
    }
    words.iter().map(|w| format!("=?UTF-8?Q?{w}?=")).collect::<Vec<_>>().join("\n ")
}

/// A message that an administrator wrote. The caller has checked the addresses.
pub(crate) fn letter(host: &str, to: &str, letter: &panelkeel_proto::accounts::Letter) -> String {
    let name = &letter.sender_name;
    let name = if name.is_ascii() {
        format!("\"{}\"", header(name).replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        header(name)
    };
    format!(
        "From: {name} <{}>\nTo: {to}\nSubject: {}\nDate: {}\nX-Mailer: PanelKeel on {host}\nPrecedence: bulk\n\
         MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n{}\n",
        letter.sender,
        header(&letter.subject),
        chrono::Local::now().to_rfc2822(),
        letter.text.replace('\r', ""),
    )
}

/// A complete message. The subject and the text can hold names that a customer chose.
fn send(machine: &dyn Machine, host: &str, to: &str, importance: Importance, subject: &str, text: &str) {
    if let Err(e) = machine.send_message(to, &message(host, to, importance, subject, text)) {
        panelkeel_log::error!("the message “{subject}” could not be sent: {e}");
    }
}

pub(crate) fn message(host: &str, to: &str, importance: Importance, subject: &str, text: &str) -> String {
    let encoded = header(&format!("[{host}] {subject}"));
    let high = if importance == Importance::High { "Importance: high\n" } else { "" };
    let time = chrono::Local::now();
    format!(
        "From: \"{host}\" <root@{host}>\nTo: {to}\nSubject: {encoded}\nDate: {}\n{high}Auto-Submitted: auto-generated\n\
         MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n\
         {text}\n\nServer: {host}\nTime: {}\n",
        time.to_rfc2822(),
        time.format("%Y-%m-%d %H:%M:%S %:z"),
    )
}
