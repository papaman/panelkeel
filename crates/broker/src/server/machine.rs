//! What this part does to the machine. None of it needs the panel's state, so
//! none of it runs while the state is locked.

use super::health;
use crate::record;
use crate::system::run;
use panelkeel_log::read::{Filter, Reader};
use panelkeel_places::here;
use panelkeel_proto::server::{Disk, Health, NeedsReboot};
use panelkeel_proto::watch::{Answer, Question, SOCKET};
use panelkeel_proto::{read_message, write_message};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const UNIT_FOLDERS: [&str; 4] = [
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    // Debian makes these at every start, one for each PostgreSQL server.
    "/run/systemd/generator/postgresql.service.wants",
];
/// Read by panelkeel-addresses.service.
const ADDRESSES: &str = "/etc/panelkeel/addresses.batch";
pub const ADDRESS_UNIT: &str = "panelkeel-addresses.service";
/// Read by panelkeel-web.service.
const PANEL_PORTS: &str = "/etc/panelkeel/ipv6.env";
const MAIL: &str = "/etc/panelkeel-mail";
const RESOLVED: &str = "/etc/systemd/resolved.conf.d/90-panelkeel.conf";
/// How much of the log is searched at most.
const LOG_BYTES: u64 = 64 << 20;

/// A unit of systemd that is installed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unit {
    pub id: String,
    /// `active`, `failed` and so on, as systemd says.
    pub state: String,
    pub enabled: bool,
}

/// An address that the panel added.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Added {
    pub prefix: u8,
    pub interface: String,
}

pub type AddedAddresses = BTreeMap<Ipv4Addr, Added>;
/// Those, and the IPv6 addresses of accounts.
pub type AllAddresses = BTreeMap<IpAddr, Added>;

pub struct LogPart {
    pub entries: Vec<Map<String, Value>>,
    pub left_out: Vec<String>,
    pub more: usize,
    pub debug: bool,
}

pub trait Machine: Send + Sync {
    /// Those that are installed. `php*-fpm.service` stands for every version.
    fn units(&self, names: &[&str]) -> io::Result<Vec<Unit>>;
    /// The error is what the service's own test says about its configuration.
    fn test_configuration(&self, command: &[&str]) -> io::Result<()>;
    fn restart_units(&self, units: &[String]) -> io::Result<()>;
    /// Starts them now and with the system, or neither.
    fn switch_units(&self, units: &[String], on: bool) -> io::Result<()>;
    /// Whether the system starts, stops or updates itself, when services may be down.
    fn is_changing(&self) -> bool;
    /// Asks the program that sees the network.
    fn ask(&self, question: &Question) -> io::Result<Answer>;
    fn health(&self, load: [f64; 3]) -> Health;
    fn disks(&self) -> io::Result<Vec<Disk>>;
    fn out_of_memory(&self) -> u64;
    fn needs_reboot(&self) -> NeedsReboot;
    /// A moment later, so that the answer still goes out.
    fn reboot(&self, force: bool) -> io::Result<()>;
    /// In every file that holds it. All of them are put back after an error.
    fn set_hostname(&self, name: &str) -> io::Result<()>;
    fn time_zone(&self) -> String;
    fn time_zones(&self) -> Vec<String>;
    fn set_time_zone(&self, zone: &str) -> io::Result<()>;
    fn time_synchronised(&self) -> Option<bool>;
    fn resolvers(&self) -> Vec<String>;
    /// Whoever calls checks that they answer, and calls the returned function if they do not.
    fn set_resolvers(&self, servers: &[IpAddr]) -> Result<Undo, NoChange>;
    /// Writes the list that is applied at every start, and applies it now. Whoever calls checks the result.
    fn set_addresses(&self, all: &AllAddresses, gone: &[(IpAddr, Added)]) -> io::Result<()>;
    /// Whether the panel's own ports are open over IPv6. The panel restarts a moment later.
    fn answer_over_ipv6(&self, on: bool) -> io::Result<()>;
    /// Whether this server can send messages.
    fn has_mail(&self) -> bool;
    fn send_message(&self, to: &str, text: &str) -> io::Result<()>;
    fn log(&self, text: Option<String>, problems: bool, seconds: u64, last: usize) -> io::Result<LogPart>;
    fn set_debug_log(&self, on: bool) -> io::Result<()>;
}

pub type Undo = Box<dyn FnOnce() -> io::Result<()>>;

pub enum NoChange {
    /// For the administrator.
    Refused(String),
    Failed(io::Error),
}

impl From<io::Error> for NoChange {
    fn from(e: io::Error) -> Self {
        Self::Failed(e)
    }
}

pub struct Real;

/// The first lines of what a command says, whatever it exits with.
pub(crate) fn output(program: &str, args: &[&str]) -> io::Result<(bool, String)> {
    let note = record::Command::new(program, args);
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .inspect_err(|e| note.failed(&e.to_string()))?;
    note.tool(out.status.success(), &String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned()))
}

/// The content and the rights of a file. `None`: there was no file.
type Old = Option<(Vec<u8>, fs::Metadata)>;

/// Files as they were, to put them back.
#[derive(Default)]
struct Before(Vec<(PathBuf, Old)>);

impl Before {
    fn keep(&mut self, path: &Path) -> io::Result<()> {
        let old = match fs::read(path) {
            Ok(text) => Some((text, fs::metadata(path)?)),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        self.0.push((path.into(), old));
        Ok(())
    }

    fn write(&mut self, path: &Path, text: &str) -> io::Result<()> {
        self.keep(path)?;
        let like = self.0.last().and_then(|(_, old)| old.as_ref()).map(|(_, m)| m.clone());
        replace(path, text.as_bytes(), like.as_ref())
    }

    /// Tries every file, and returns the first error.
    fn restore(self) -> io::Result<()> {
        let one = |(path, old): (PathBuf, Old)| match old {
            Some((text, like)) => replace(&path, &text, Some(&like)),
            None => match fs::remove_file(&path) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        let results: Vec<_> = self.0.into_iter().rev().map(one).collect();
        results.into_iter().collect()
    }
}

/// A complete file or none, with the rights of the old one.
/// Complete at any moment, and with the rights of `like`, or for everyone to read.
pub(crate) fn replace(path: &Path, text: &[u8], like: Option<&fs::Metadata>) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut new = path.as_os_str().to_owned();
    new.push(".panelkeel-new");
    let new = PathBuf::from(new);
    let write = || {
        fs::write(&new, text)?;
        fs::set_permissions(&new, fs::Permissions::from_mode(like.map_or(0o644, |m| m.mode() & 0o7777)))?;
        if let Some(m) = like {
            chown(&new, Some(m.uid()), Some(m.gid()))?;
        }
        match fs::rename(&new, path) {
            // Containers mount some of these files one by one, so they can only be written over.
            Err(e) if e.kind() == ErrorKind::ResourceBusy => fs::write(path, text),
            other => other,
        }
    };
    write().inspect_err(|_| drop(fs::remove_file(&new)))?;
    // Only left over if the file was written over.
    let _ = fs::remove_file(&new);
    Ok(())
}

/// /etc/hosts with the new name in place of the old one.
fn hosts(text: &str, old: &str, new: &str) -> String {
    let short = |name: &str| name.split('.').next().unwrap_or_default().to_owned();
    let (old_short, new_short) = (short(old), short(new));
    let mut found = false;
    let mut lines: Vec<String> = vec![];
    for line in text.lines() {
        let (entry, comment) = line.split_once('#').map_or((line, None), |(e, c)| (e, Some(c)));
        let mut words = entry.split_whitespace();
        let Some(address) = words.next() else {
            lines.push(line.into());
            continue;
        };
        let names: Vec<&str> = words.collect();
        if !names.iter().any(|n| n.eq_ignore_ascii_case(old) || *n == old_short && *n != "localhost") {
            lines.push(line.into());
            continue;
        }
        found = true;
        let old_one = |n: &str| n != "localhost" && (n.eq_ignore_ascii_case(old) || n == old_short);
        let own = |n: &&&str| !old_one(n) && **n != new && **n != new_short;
        let others: Vec<&str> = names.iter().filter(own).copied().collect();
        let all = [&[new, &new_short], &others[..]].concat().join(" ");
        lines.push(format!("{address} {all}{}", comment.map(|c| format!(" #{c}")).unwrap_or_default()));
    }
    if !found {
        lines.push(format!("127.0.1.1 {new} {new_short}"));
    }
    lines.join("\n") + "\n"
}

/// /etc/resolv.conf with other servers. Everything else stays.
fn resolv_conf(text: &str, servers: &[IpAddr]) -> String {
    let kept = text.lines().filter(|l| l.split_whitespace().next() != Some("nameserver"));
    let servers = servers.iter().map(|s| format!("nameserver {s}"));
    kept.map(str::to_owned).chain(servers).collect::<Vec<_>>().join("\n") + "\n"
}

/// The commands for `ip -batch`, which brings an address up again without an error if it is there.
fn address_file(all: &AllAddresses, gone: &[(IpAddr, Added)]) -> String {
    let gone = gone.iter().map(|(ip, a)| format!("address del {ip}/{} dev {}\n", a.prefix, a.interface));
    let line = |(ip, a): (&IpAddr, &Added)| {
        if ip.is_ipv6() {
            // Not preferred: the server's own connections, such as those of mail, never leave from a customer's address.
            return format!("address replace {ip}/{} dev {} preferred_lft 0\n", a.prefix, a.interface);
        }
        // The kernel allows 15 bytes for it.
        let label = Some(format!("{}:pk", a.interface)).filter(|l| l.len() <= 15);
        let label = label.map(|l| format!(" label {l}")).unwrap_or_default();
        format!("address replace {ip}/{} dev {}{label}\n", a.prefix, a.interface)
    };
    gone.chain(all.iter().map(line)).collect()
}

/// Blocks of `systemctl show`.
fn parse_units(text: &str) -> Vec<Unit> {
    let mut seen = BTreeSet::new();
    let one = |block: &str| {
        let value =
            |name: &str| block.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).unwrap_or_default();
        let on = ["enabled", "enabled-runtime", "static", "generated", "alias", "linked"];
        (value("LoadState") == "loaded").then(|| Unit {
            id: value("Id").into(),
            state: value("ActiveState").into(),
            enabled: on.contains(&value("UnitFileState")),
        })
    };
    // Two names can be one unit.
    let mut units: Vec<Unit> = text.split("\n\n").filter_map(one).filter(|u| seen.insert(u.id.clone())).collect();
    // Debian's PostgreSQL servers count as enabled for ever, but start only with this one.
    let postgresql = units.iter().any(|u| u.id == "postgresql.service" && u.enabled);
    units.iter_mut().filter(|u| u.id.starts_with("postgresql@")).for_each(|u| u.enabled &= postgresql);
    units
}

/// Whether another program holds this lock of a package manager.
/// Whether the package is installed, and its version.
fn package_version(name: &str) -> io::Result<(bool, String)> {
    if panelkeel_places::here().is_red_hat() {
        output("rpm", &["-q", "--queryformat", "%{VERSION}-%{RELEASE}", "--", name])
    } else {
        output("dpkg-query", &["-W", "-f", "${Version}", "--", name])
    }
}

fn is_locked(path: &str) -> bool {
    let Ok(file) = fs::OpenOptions::new().write(true).open(path) else { return false };
    let busy = rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive);
    matches!(busy, Err(rustix::io::Errno::ACCESS | rustix::io::Errno::AGAIN))
}

fn resolved_is_used() -> bool {
    fs::read_link("/etc/resolv.conf").is_ok_and(|to| to.to_string_lossy().contains("systemd/resolve"))
}

impl Machine for Real {
    fn units(&self, names: &[&str]) -> io::Result<Vec<Unit>> {
        let mut wanted = vec![];
        for name in names {
            let Some((start, end)) = name.split_once('*') else {
                wanted.push(name.to_string());
                continue;
            };
            let files = UNIT_FOLDERS.iter().filter_map(|d| fs::read_dir(d).ok()).flatten().flatten();
            let files = files.filter_map(|e| e.file_name().into_string().ok());
            wanted.extend(
                files.filter(|n| n.starts_with(start) && n.ends_with(end) && n.len() > start.len() + end.len()),
            );
        }
        if wanted.is_empty() {
            return Ok(vec![]);
        }
        let mut args = vec!["show", "--property=Id,LoadState,ActiveState,UnitFileState", "--"];
        args.extend(wanted.iter().map(String::as_str));
        match output("systemctl", &args)? {
            (true, text) => Ok(parse_units(&text)),
            _ => Err(io::Error::other("systemd does not answer")),
        }
    }

    fn test_configuration(&self, command: &[&str]) -> io::Result<()> {
        let Some((program, args)) = command.split_first() else { return Ok(()) };
        if *program == "sshd" {
            // Only there while it runs, and the test wants it.
            fs::create_dir_all("/run/sshd")?;
        }
        run(program, args, None)
    }

    fn restart_units(&self, units: &[String]) -> io::Result<()> {
        // A service that failed too often is otherwise not started again.
        let _ = output(
            "systemctl",
            &[&["reset-failed", "--"], &units.iter().map(String::as_str).collect::<Vec<_>>()[..]].concat(),
        );
        run("systemctl", ["restart", "--"].into_iter().chain(units.iter().map(String::as_str)), None)
    }

    fn switch_units(&self, units: &[String], on: bool) -> io::Result<()> {
        let what = if on { "enable" } else { "disable" };
        run("systemctl", [what, "--now", "--"].into_iter().chain(units.iter().map(String::as_str)), None)
    }

    fn is_changing(&self) -> bool {
        let state = output("systemctl", &["is-system-running"]).map(|(_, s)| s.trim().to_owned()).unwrap_or_default();
        ["initializing", "starting", "stopping"].contains(&state.as_str())
            // The database server's version is being changed.
            || Path::new("/run/panelkeel-database-upgrade").exists()
            || ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/rpm/.rpm.lock"]
                .into_iter()
                .any(is_locked)
    }

    fn ask(&self, question: &Question) -> io::Result<Answer> {
        let stream = UnixStream::connect(SOCKET)
            .map_err(|e| io::Error::new(e.kind(), format!("{SOCKET}, which sees the network, does not answer: {e}")))?;
        // Rules for the firewall are downloaded first.
        let seconds = if matches!(question, Question::RuleSet { .. }) { 65 } else { 25 };
        stream.set_read_timeout(Some(Duration::from_secs(seconds)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_message(&stream, question)?;
        read_message(&stream, 32 << 20)
    }

    fn health(&self, load: [f64; 3]) -> Health {
        health::health(load)
    }

    fn disks(&self) -> io::Result<Vec<Disk>> {
        health::disks()
    }

    fn out_of_memory(&self) -> u64 {
        health::out_of_memory()
    }

    fn needs_reboot(&self) -> NeedsReboot {
        let mut found = health::needs_reboot();
        for (name, version) in &mut found.packages {
            // Without a version the caller still learns the name.
            if let Ok((true, text)) = package_version(name) {
                *version = text;
            }
        }
        found
    }

    fn reboot(&self, force: bool) -> io::Result<()> {
        std::thread::sleep(Duration::from_secs(2));
        // Once is enough for systemd to skip the services. Twice would skip even writing to the disks.
        let force = force.then_some("--force");
        run("systemctl", ["reboot"].into_iter().chain(force), None)
    }

    fn set_hostname(&self, name: &str) -> io::Result<()> {
        let old = rustix::system::uname().nodename().to_string_lossy().into_owned();
        let mut before = Before::default();
        let mail = Path::new(MAIL);
        let mut change = || -> io::Result<()> {
            before.write(Path::new("/etc/hostname"), &format!("{name}\n"))?;
            let text = fs::read_to_string("/etc/hosts").unwrap_or_default();
            before.write(Path::new("/etc/hosts"), &hosts(&text, &old, name))?;
            if Path::new("/etc/cloud/cloud.cfg.d").is_dir() {
                // Otherwise the provider's name comes back with the next start.
                let text = "# Written by the panel.\npreserve_hostname: true\nmanage_etc_hosts: false\n";
                before.write(Path::new("/etc/cloud/cloud.cfg.d/99-panelkeel.cfg"), text)?;
            }
            rustix::system::sethostname(name.as_bytes())?;
            if self.has_mail() {
                before.write(&mail.join("hostname"), &format!("{name}\n"))?;
                let conf = mail.join("server.conf");
                let line = |l: &str| match l.starts_with("primary_hostname") {
                    true => format!("primary_hostname = {name}\n"),
                    false => format!("{l}\n"),
                };
                let text: String = fs::read_to_string(&conf)?.lines().map(line).collect();
                before.write(&conf, &text)?;
                run(here().exim, ["-bV"], None)?;
            }
            Ok(())
        };
        let changed = change();
        if changed.is_err() {
            let name = rustix::system::sethostname(old.as_bytes()).map_err(io::Error::from);
            if let Err(e) = before.restore().and(name) {
                panelkeel_log::error!("could not undo the change of the host name: {e}");
            }
        }
        changed
    }

    fn time_zone(&self) -> String {
        let to = fs::read_link("/etc/localtime").unwrap_or_default();
        to.to_string_lossy().split_once("zoneinfo/").map_or("UTC".into(), |(_, z)| z.to_owned())
    }

    fn time_zones(&self) -> Vec<String> {
        health::zones()
    }

    fn set_time_zone(&self, zone: &str) -> io::Result<()> {
        let file = health::zone_file(zone).ok_or(ErrorKind::NotFound)?;
        let new = Path::new("/etc/localtime.panelkeel-new");
        let _ = fs::remove_file(new);
        symlink(Path::new("..").join(file.strip_prefix("/").unwrap_or(&file)), new)?;
        fs::rename(new, "/etc/localtime")?;
        // Debian has the name here too.
        if Path::new("/etc/timezone").exists() {
            replace(Path::new("/etc/timezone"), format!("{zone}\n").as_bytes(), None)?;
        }
        Ok(())
    }

    fn time_synchronised(&self) -> Option<bool> {
        match output("timedatectl", &["show", "--property=NTPSynchronized", "--value"]) {
            Ok((true, text)) => Some(text.trim() == "yes"),
            _ => None,
        }
    }

    fn resolvers(&self) -> Vec<String> {
        // What systemd-resolved asks itself, not its own address.
        let path = if resolved_is_used() { "/run/systemd/resolve/resolv.conf" } else { "/etc/resolv.conf" };
        let text = fs::read_to_string(path).unwrap_or_default();
        text.lines().filter_map(|l| l.strip_prefix("nameserver")).map(|s| s.trim().to_owned()).collect()
    }

    fn set_resolvers(&self, servers: &[IpAddr]) -> Result<Undo, NoChange> {
        let mut before = Before::default();
        if resolved_is_used() {
            let list = servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
            // The domain sends every question to these, before those that the network names.
            let text = format!("# Written by the panel.\n[Resolve]\nDNS=\nDNS={list}\nDomains=~.\n");
            before.write(Path::new(RESOLVED), &text)?;
            let restart = || run("systemctl", ["restart", "systemd-resolved"], None);
            if let Err(e) = restart() {
                before.restore().and_then(|()| restart()).unwrap_or_else(|e| panelkeel_log::error!("resolvers: {e}"));
                return Err(e.into());
            }
            return Ok(Box::new(move || before.restore().and_then(|()| restart())));
        }
        let path = Path::new("/etc/resolv.conf");
        let text = fs::read_to_string(path).unwrap_or_default();
        let owner = ["NetworkManager", "resolvconf", "dhclient", "dhcpcd"]
            .into_iter()
            .find(|o| text.lines().any(|l| l.starts_with('#') && l.contains(o)));
        if fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) || owner.is_some() {
            let owner = owner.unwrap_or("another program");
            return Err(NoChange::Refused(format!(
                "/etc/resolv.conf is written by {owner}, which would undo the change. Set the name servers there."
            )));
        }
        before.write(path, &resolv_conf(&text, servers))?;
        Ok(Box::new(move || before.restore()))
    }

    fn set_addresses(&self, all: &AllAddresses, gone: &[(IpAddr, Added)]) -> io::Result<()> {
        let path = Path::new(ADDRESSES);
        let old = fs::read(path).unwrap_or_default();
        let restart = || self.restart_units(&[ADDRESS_UNIT.to_owned()]);
        replace(path, address_file(all, gone).as_bytes(), None)?;
        let applied = restart();
        let after = if applied.is_ok() { address_file(all, &[]).into_bytes() } else { old };
        if !gone.is_empty() || applied.is_err() {
            replace(path, &after, None)?;
        }
        applied
    }

    fn answer_over_ipv6(&self, on: bool) -> io::Result<()> {
        let path = Path::new(PANEL_PORTS);
        if on {
            replace(path, b"# Written by the panel, for panelkeel-web.\nPANELKEEL_IPV6=1\n", None)?;
        } else if let Err(e) = fs::remove_file(path)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e);
        }
        // The answer to the one who changed this goes out through that service.
        let context = panelkeel_log::current();
        std::thread::spawn(move || {
            let _request = context.map(panelkeel_log::enter);
            std::thread::sleep(Duration::from_secs(1));
            if let Err(e) = Real.restart_units(&["panelkeel-web.service".to_owned()]) {
                panelkeel_log::error!("the panel's web service could not be restarted: {e}");
            }
        });
        Ok(())
    }

    fn has_mail(&self) -> bool {
        Path::new(MAIL).join("hostname").exists() && Path::new(here().exim).exists()
    }

    fn send_message(&self, to: &str, text: &str) -> io::Result<()> {
        // Exim's daemon delivers it, because the broker has no network.
        run(here().exim, ["-odq", "-i", "--", to], Some(text))
    }

    fn log(&self, text: Option<String>, problems: bool, seconds: u64, last: usize) -> io::Result<LogPart> {
        let since = chrono::Utc::now() - chrono::Duration::seconds(seconds.min(i32::MAX as u64) as i64);
        let mut reader = Reader::new(LOG_BYTES);
        let mut entries = reader.read(&panelkeel_log::folders(), since)?;
        let mut filter = Filter::new(text, problems);
        filter.learn(&entries);
        entries.retain(|e| filter.shows(e));
        let more = entries.len().saturating_sub(last);
        let entries = entries.into_iter().skip(more).map(|e| e.fields).collect();
        Ok(LogPart { entries, left_out: reader.left_out, more, debug: panelkeel_log::switch_file().exists() })
    }

    fn set_debug_log(&self, on: bool) -> io::Result<()> {
        panelkeel_log::set_debug(on)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_file_keeps_everything_else() {
        let old = "127.0.0.1 localhost\n# a note\n127.0.1.1\tdev.example.com dev other # mine\n::1 localhost\n";
        let new = "127.0.0.1 localhost\n# a note\n127.0.1.1 srv.example.net srv other # mine\n::1 localhost\n";
        assert_eq!(hosts(old, "dev.example.com", "srv.example.net"), new);
        assert_eq!(hosts(new, "srv.example.net", "srv.example.net"), new);
        assert_eq!(hosts("127.0.0.1 localhost\n", "localhost", "a.b.c"), "127.0.0.1 a.b.c a localhost\n");
        assert_eq!(hosts("127.0.0.1 localhost\n", "x", "a.b.c"), "127.0.0.1 localhost\n127.0.1.1 a.b.c a\n");
    }

    #[test]
    fn only_the_name_servers_change() {
        let old = "search example.com\nnameserver 192.0.2.1\nnameserver 192.0.2.2\noptions edns0\n";
        let new = resolv_conf(old, &["192.0.2.9".parse().unwrap(), "2001:db8::1".parse().unwrap()]);
        assert_eq!(new, "search example.com\noptions edns0\nnameserver 192.0.2.9\nnameserver 2001:db8::1\n");
    }

    #[test]
    fn addresses_become_commands() {
        let added = |prefix, interface: &str| Added { prefix, interface: interface.into() };
        let all = AllAddresses::from([("192.0.2.5".parse().unwrap(), added(24, "eth0"))]);
        let keep = "address replace 192.0.2.5/24 dev eth0 label eth0:pk\n";
        assert_eq!(address_file(&all, &[]), keep);
        let gone = ("192.0.2.6".parse().unwrap(), added(24, "enp0s31f6abcd12"));
        let six = ("2001:db8::6".parse().unwrap(), added(128, "eth0"));
        let text = address_file(&all, &[gone.clone(), six.clone()]);
        let first = "address del 192.0.2.6/24 dev enp0s31f6abcd12\naddress del 2001:db8::6/128 dev eth0\n";
        assert_eq!(text, format!("{first}{keep}"));
        assert!(!address_file(&AllAddresses::from([gone]), &[]).contains("label"));
        let text = address_file(&AllAddresses::from([six]), &[]);
        assert_eq!(text, "address replace 2001:db8::6/128 dev eth0 preferred_lft 0\n");
    }

    #[test]
    fn units_are_read_once_each() {
        let block = |id: &str, load: &str, active: &str, file: &str| {
            format!("Id={id}\nLoadState={load}\nActiveState={active}\nUnitFileState={file}\n")
        };
        let text = [
            block("mariadb.service", "loaded", "active", "enabled"),
            block("mariadb.service", "loaded", "active", "enabled"),
            block("ssh.service", "loaded", "inactive", "disabled"),
            block("x.service", "not-found", "inactive", ""),
        ]
        .join("\n");
        let units = parse_units(&text);
        assert_eq!(units.len(), 2);
        assert!(units[0].enabled && units[0].state == "active" && !units[1].enabled);
        for (file, enabled) in [("enabled", true), ("disabled", false)] {
            let server = block("postgresql@16-main.service", "loaded", "failed", "enabled-runtime");
            let units = parse_units(&[block("postgresql.service", "loaded", "active", file), server].join("\n"));
            assert_eq!(units.iter().map(|u| u.enabled).collect::<Vec<_>>(), [enabled; 2]);
        }
    }

    #[test]
    fn files_come_back_as_they_were() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("new/b"));
        fs::write(&a, "old").unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o640)).unwrap();
        let mut before = Before::default();
        before.write(&a, "new").unwrap();
        before.write(&b, "new").unwrap();
        assert_eq!((fs::read_to_string(&a).unwrap(), fs::metadata(&a).unwrap().mode() & 0o777), ("new".into(), 0o640));
        before.restore().unwrap();
        assert_eq!((fs::read_to_string(&a).unwrap(), fs::metadata(&a).unwrap().mode() & 0o777), ("old".into(), 0o640));
        assert!(!b.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
