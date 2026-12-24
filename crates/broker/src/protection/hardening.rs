//! Settings of the system that leave less to attack: compilers, limits for
//! shells, passwords over SSH, administrators, and who may reach which port.

use crate::server::machine::replace;
use crate::system::run as run_program;
use crate::{Caller, Inner, internal, reject, session::How, system, validate};
use ipnet::IpNet;
use panelkeel_proto::Failure;
use panelkeel_proto::protection::{Action, Hardening, HardeningChange, Op, PortRule, Reply};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

/// Who may still use the compilers.
const COMPILERS: &str = "panelkeel-compilers";
const LIMITS: &str = "/etc/security/limits.d/90-panelkeel.conf";
/// Read before the files of others, because the first value counts.
const SSH: &str = "/etc/ssh/sshd_config.d/01-panelkeel-passwords.conf";
const TABLE: &str = "panelkeel_access";
const MOST_RULES: usize = 500;
/// The ways to the administrator: SSH and this panel.
const OURS: [u16; 3] = [22, 2086, 2087];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The administrator signs in with a password only from here. Empty means from everywhere.
    pub(super) root_from: Vec<IpNet>,
    pub(super) no_compilers: bool,
    compiler_users: BTreeSet<String>,
    no_traceroute: bool,
    pub(super) limits: bool,
    ports: Vec<PortRule>,
}

impl State {
    pub(super) fn forget(&mut self, user: &str) {
        self.compiler_users.remove(user);
    }

    pub(crate) fn root_may_come_from(&self, ip: IpAddr) -> bool {
        self.root_from.is_empty() || holds(&self.root_from, ip)
    }
}

fn holds(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(&ip))
}

/// What this part finds on the system, whoever set it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    pub ssh: bool,
    pub ssh_passwords: bool,
    pub ssh_root_password: bool,
    /// Root can sign in with a key.
    pub root_key: bool,
    /// The group whose members become root, and those members.
    pub group: Option<String>,
    pub administrators: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Only these users can run compilers. `None` gives them back to everyone.
    Compilers(Option<BTreeSet<String>>),
    Traceroute(bool),
    Limits(bool),
    SshPasswords(bool),
    /// Group, user, and whether they are in it.
    Member(String, String, bool),
    /// The rules of the firewall. `None` removes them.
    Ports(Option<String>),
}

/// Whether this list lets the caller in. Of an IPv6 address the session knows only the network.
fn reaches(nets: &[IpNet], ip: IpAddr) -> bool {
    let wide = matches!(ip, IpAddr::V6(_)).then(|| IpNet::new(ip, 64).ok()).flatten();
    holds(nets, ip) || wide.is_some_and(|w| nets.iter().any(|n| w.contains(n)))
}

/// Where the caller is, if they came over the network and their way in tells.
fn place<S>(inner: &Inner<S>, caller: &Caller) -> Option<IpAddr> {
    match &caller.how {
        How::Password(_, ip) | How::Code(_, ip, _) | How::External(_, ip) | How::Address(_, ip) => Some(*ip),
        How::Session(key) => inner.live.place(key),
        _ => None,
    }
}

fn root_nets(texts: &[String]) -> Result<Vec<IpNet>, Failure> {
    let mut nets = vec![];
    for text in texts {
        let text = text.trim();
        let one = text.parse::<IpNet>().ok().or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from));
        let Some(net) = one else {
            return reject(format!("“{}” is not an address or a network in CIDR format.", text.escape_debug()));
        };
        nets.push(net.trunc());
    }
    if nets.is_empty() {
        return reject("Give at least one network.");
    }
    Ok(IpNet::aggregate(&nets))
}

fn check_rule(r: &PortRule) -> Result<(), Failure> {
    if r.port == 0 {
        return reject("A port must be from 1 to 65535.");
    }
    if !["tcp", "udp"].contains(&r.protocol.as_str()) {
        return reject("The protocol must be tcp or udp.");
    }
    validate::line("comment", &r.comment, 200).map_err(Failure::Rejected)
}

/// What happens to a new connection from here.
fn meets(rules: &[PortRule], ip: IpAddr, port: u16) -> Action {
    let hit =
        |r: &&PortRule| r.port == port && r.protocol == "tcp" && r.from.is_none_or(|n| n.contains(&ip.to_canonical()));
    rules.iter().find(hit).map_or(Action::Accept, |r| r.action)
}

/// Before the panel's list of blocked addresses is no need: that one drops first.
fn table(rules: &[PortRule]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let mut text = format!(
        "table inet {TABLE} {{\nchain input {{\ntype filter hook input priority -5; policy accept;\n\
         ct state established,related accept\niif lo accept\n"
    );
    for r in rules {
        let from = match r.from {
            None => String::new(),
            Some(net) if net.addr().is_ipv4() => format!("ip saddr {net} "),
            Some(net) => format!("ip6 saddr {net} "),
        };
        let what = match r.action {
            Action::Accept => "accept",
            Action::Drop => "drop",
            Action::Reject => "reject",
        };
        text += &format!("{from}{} dport {} {what}\n", r.protocol, r.port);
    }
    Some(text + "}\n}\n")
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::RestrictRoot { from } => {
            let nets = root_nets(&from)?;
            if place(inner, caller).is_some_and(|ip| !reaches(&nets, ip)) {
                return reject("Your own address is not in this list, so you could not sign in again. Add it first.");
            }
            inner.save(|s| s.protection.hardening.root_from.clone_from(&nets))?;
            let short =
                |n: &IpNet| if n.prefix_len() == n.max_prefix_len() { n.addr().to_string() } else { n.to_string() };
            Ok(Reply::Networks(nets.iter().map(short).collect()))
        }
        Op::AllowRoot => {
            inner.save(|s| s.protection.hardening.root_from.clear())?;
            Ok(Reply::Done)
        }
        Op::Hardening => show(inner),
        Op::Harden { change, force } => {
            harden(inner, change, force)?;
            show(inner)
        }
        Op::SetAdministrator { user, on, force } => {
            let found = inner.system.hardening().map_err(internal("read the settings"))?;
            let Some(group) = found.group else {
                return reject("This server has no group whose members become root.");
            };
            if on && inner.store.state.accounts.contains_key(&user) {
                return reject("This is a hosting account. As an administrator it would control all others.");
            }
            if on
                && (user.starts_with('-') || !inner.system.user_exists(&user).map_err(internal("look up the user"))?)
            {
                return reject("There is no such user on this server.");
            }
            if !on && !found.administrators.contains(&user) {
                return reject("This user is not an administrator.");
            }
            if !on && !force && found.administrators.len() == 1 && !found.root_key && !found.ssh_root_password {
                return reject("This is the last way to become root over SSH. Use “force” if you have another one.");
            }
            inner.system.harden(&Step::Member(group, user, on)).map_err(internal("change the group"))?;
            show(inner)
        }
        Op::PortRules => Ok(Reply::PortRules(inner.store.state.protection.hardening.ports.clone())),
        Op::SetPortRules { rules, force } => {
            if rules.len() > MOST_RULES {
                return reject(format!("At most {MOST_RULES} rules are possible."));
            }
            rules.iter().try_for_each(check_rule)?;
            let from = place(inner, caller);
            // Someone at the server itself has no address, but a rule for everybody is easy to regret.
            let nobody = |port: &u16| {
                let from = from.unwrap_or(IpAddr::from([192, 0, 2, 1]));
                meets(&rules, from, *port) != Action::Accept
                    && (place(inner, caller).is_some()
                        || !rules.iter().any(|r| r.port == *port && r.action == Action::Accept))
            };
            if !force && let Some(port) = OURS.iter().find(|p| nobody(p)) {
                return reject(format!(
                    "With these rules you could not reach port {port} any more. Accept your own address first."
                ));
            }
            let before = inner.store.state.protection.hardening.ports.clone();
            if let Err(e) = inner.system.harden(&Step::Ports(table(&rules))) {
                panelkeel_log::error!("the rules for ports were not used: {e}");
                return reject("The firewall does not accept these rules, so nothing was changed.");
            }
            if let Err(e) = inner.save(|s| s.protection.hardening.ports.clone_from(&rules)) {
                inner.system.harden(&Step::Ports(table(&before))).map_err(internal("undo the change"))?;
                return Err(e);
            }
            Ok(Reply::PortRules(rules))
        }
        other => Err(internal("answer")(io::Error::other(format!("{other:?} is not about the server's settings")))),
    }
}

fn show<S: system::System>(inner: &Inner<S>) -> Result<Reply, Failure> {
    let found = inner.system.hardening().map_err(internal("read the settings"))?;
    let s = &inner.store.state.protection.hardening;
    Ok(Reply::Hardening(Box::new(Hardening {
        root_from: s.root_from.iter().map(ToString::to_string).collect(),
        compilers: !s.no_compilers,
        compiler_users: s.compiler_users.clone(),
        traceroute: !s.no_traceroute,
        shell_limits: s.limits,
        ssh: found.ssh,
        ssh_passwords: found.ssh_passwords,
        root_key: found.root_key,
        administrator_group: found.group,
        administrators: found.administrators,
    })))
}

fn harden<S: system::System>(inner: &mut Inner<S>, change: HardeningChange, force: bool) -> Result<(), Failure> {
    let mut next = inner.store.state.protection.hardening.clone();
    let old = next.clone();
    let compilers = |s: &State| Step::Compilers(s.no_compilers.then(|| s.compiler_users.clone()));
    // Each with the way back.
    let mut steps = vec![];
    if change.compilers.is_some() || change.compiler_users.is_some() {
        next.no_compilers = change.compilers.map_or(next.no_compilers, |on| !on);
        if let Some(users) = change.compiler_users {
            for user in &users {
                inner.account(user)?;
            }
            next.compiler_users = users;
        }
        steps.push((compilers(&next), compilers(&old)));
    }
    if let Some(on) = change.traceroute {
        next.no_traceroute = !on;
        steps.push((Step::Traceroute(on), Step::Traceroute(!old.no_traceroute)));
    }
    if let Some(on) = change.shell_limits {
        next.limits = on;
        steps.push((Step::Limits(on), Step::Limits(old.limits)));
    }
    if let Some(on) = change.ssh_passwords {
        let found = inner.system.hardening().map_err(internal("read the settings"))?;
        if !found.ssh {
            return reject("There is no SSH server on this machine.");
        }
        if !on && !force && !found.root_key {
            return reject("Root has no SSH key, so nobody could sign in over SSH any more. Add a key for root first.");
        }
        steps.push((Step::SshPasswords(on), Step::SshPasswords(found.ssh_passwords)));
    }
    if steps.is_empty() {
        return reject("Give at least one setting.");
    }
    let mut result = Ok(());
    let mut done = 0;
    for (step, _) in &steps {
        result = inner.system.harden(step).map_err(internal("change the setting"));
        if result.is_err() {
            break;
        }
        done += 1;
    }
    if result.is_ok() {
        result = inner.save(|s| s.protection.hardening = next).map(|_| ());
    }
    if result.is_err() {
        for (_, back) in &steps[..done] {
            if let Err(e) = inner.system.harden(back) {
                panelkeel_log::error!("a change that failed could not be undone: {e}");
            }
        }
    }
    result
}

/// After a start: a restart of the server empties the firewall, and updates can bring other compilers.
pub(crate) fn refresh<S: system::System>(inner: &mut Inner<S>) {
    let s = inner.store.state.protection.hardening.clone();
    let mut steps = vec![];
    if !s.ports.is_empty() {
        steps.push(Step::Ports(table(&s.ports)));
    }
    if s.no_compilers {
        steps.push(Step::Compilers(Some(s.compiler_users)));
    }
    if s.no_traceroute {
        steps.push(Step::Traceroute(false));
    }
    for step in steps {
        if let Err(e) = inner.system.harden(&step) {
            panelkeel_log::error!("a protection of the server is not in use: {e}");
        }
    }
}

// ---- the real system ----

/// Everything that a program prints, whether or not it likes the question.
fn printed(program: &str, args: &[&str]) -> io::Result<String> {
    let path = "/usr/sbin:/usr/bin:/sbin:/bin";
    let out = Command::new(program).args(args).env_clear().env("PATH", path).env("LC_ALL", "C").output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(super) fn find() -> io::Result<Found> {
    let groups = fs::read_to_string("/etc/group")?;
    // Debian has the first, the other families the second.
    let group = |name: &str| {
        let line = groups.lines().find(|l| l.split(':').next() == Some(name))?;
        let members = line.split(':').nth(3)?.split(',').filter(|m| !m.is_empty()).map(String::from).collect();
        Some((name.to_owned(), members))
    };
    let (group, administrators) =
        group("sudo").or_else(|| group("wheel")).map_or((None, vec![]), |(g, m)| (Some(g), m));
    let sshd = Path::new("/usr/sbin/sshd").exists();
    if sshd {
        // Its own unit makes it at the first start, and it says nothing without.
        fs::create_dir_all("/run/sshd")?;
    }
    let settings = if sshd { printed("sshd", &["-T"])? } else { String::new() };
    let unknown = sshd && settings.is_empty();
    if unknown {
        panelkeel_log::error!("the SSH server does not accept its own configuration");
    }
    let is = |name: &str, value: &str| settings.lines().any(|l| l == format!("{name} {value}"));
    // If nobody knows, the worse is true.
    let passwords = unknown || is("passwordauthentication", "yes") || is("kbdinteractiveauthentication", "yes");
    let keys = fs::read_to_string("/root/.ssh/authorized_keys").unwrap_or_default();
    Ok(Found {
        ssh: sshd,
        ssh_passwords: passwords,
        ssh_root_password: unknown || passwords && is("permitrootlogin", "yes"),
        root_key: keys.lines().any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')),
        group,
        administrators,
    })
}

/// Compilers and what they start, under every name that they have.
fn compilers() -> BTreeSet<PathBuf> {
    let known = |name: &str| {
        // Such as x86_64-linux-gnu-gcc-13.
        let name = name.rsplit_once("-linux-gnu-").map_or(name, |(_, n)| n);
        let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').trim_end_matches('-');
        ["gcc", "g++", "cc", "c++", "cpp", "clang", "clang++", "tcc", "c89", "c99", "cc1", "cc1plus"].contains(&name)
    };
    let mut places = vec![PathBuf::from("/usr/bin")];
    for start in ["/usr/libexec/gcc", "/usr/lib/gcc"] {
        let below = |p: &Path| fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
        places.extend(below(Path::new(start)).iter().flat_map(|p| below(p)));
    }
    let files = places.iter().flat_map(|p| fs::read_dir(p).into_iter().flatten().flatten());
    let named = files.filter(|e| e.file_name().to_str().is_some_and(known));
    real(named.map(|e| e.path()))
}

fn traceroutes() -> BTreeSet<PathBuf> {
    // Not mtr-packet: a change of its owner would take its right to send packets.
    let names = ["traceroute", "traceroute6", "tracepath", "tracepath6", "mtr", "tcptraceroute"];
    // Debian has some of them in both.
    real(["/usr/bin", "/usr/sbin"].iter().flat_map(|dir| names.iter().map(move |n| Path::new(dir).join(n))))
}

/// The files themselves, not the links that lead to them.
fn real(paths: impl Iterator<Item = PathBuf>) -> BTreeSet<PathBuf> {
    let files = paths.filter_map(|p| fs::canonicalize(p).ok());
    files.filter(|p| p.starts_with("/usr") && p.is_file()).collect()
}

/// Lets only this group run these files, also after an update of their packages.
fn close(files: &BTreeSet<PathBuf>, group: &str, mode: u32) -> io::Result<()> {
    let gid = group_id(group)?;
    for file in files {
        let m = fs::metadata(file)?;
        if (m.uid(), m.gid(), m.mode() & 0o7777) == (0, gid, mode) {
            continue;
        }
        let name = file.to_string_lossy();
        if Path::new("/usr/bin/dpkg-statoverride").exists() {
            let args = ["--force-statoverride-add", "--update", "--add", "root", group, &format!("{mode:o}"), &name];
            run_program("dpkg-statoverride", args, None)?;
        } else {
            chown(file, Some(0), Some(gid))?;
            fs::set_permissions(file, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

fn open(files: &BTreeSet<PathBuf>, group: &str, mode: u32) -> io::Result<()> {
    let gid = group_id(group)?;
    for file in files {
        let m = fs::metadata(file)?;
        // Only what looks like our own change.
        if (m.uid(), m.gid(), m.mode() & 0o7777) != (0, gid, mode) {
            continue;
        }
        if Path::new("/usr/bin/dpkg-statoverride").exists() {
            run_program(
                "dpkg-statoverride",
                ["--force-statoverride-remove", "--remove", &file.to_string_lossy()],
                None,
            )?;
        }
        chown(file, Some(0), Some(0))?;
        fs::set_permissions(file, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn group_id(name: &str) -> io::Result<u32> {
    let groups = fs::read_to_string("/etc/group")?;
    let mut lines = groups.lines().map(|l| l.split(':').collect::<Vec<_>>());
    let id = lines.find(|l| l.first() == Some(&name)).and_then(|l| l.get(2)?.parse().ok());
    id.ok_or_else(|| io::Error::other(format!("there is no group {name}")))
}

/// Core files hold what a program had in memory. 200 processes are enough for a shell
/// next to a website, whose processes count too.
const LIMITS_TEXT: &str = "# Written by the panel. Changes here are overwritten.\n\
    @panelkeel-accounts hard nproc 200\n@panelkeel-accounts hard core 0\n@panelkeel-accounts hard nofile 4096\n";

pub(super) fn apply(step: &Step, nft: impl Fn(&str) -> io::Result<()>) -> io::Result<()> {
    match step {
        Step::Compilers(users) => {
            if group_id(COMPILERS).is_err() {
                run_program("groupadd", ["--system", COMPILERS], None)?;
            }
            let list = users.iter().flatten().cloned().collect::<Vec<_>>().join(",");
            run_program("gpasswd", ["-M", &list, COMPILERS], None)?;
            if users.is_some() { close(&compilers(), COMPILERS, 0o750) } else { open(&compilers(), COMPILERS, 0o750) }
        }
        Step::Traceroute(true) => open(&traceroutes(), "root", 0o700),
        Step::Traceroute(false) => close(&traceroutes(), "root", 0o700),
        Step::Limits(true) => replace(Path::new(LIMITS), LIMITS_TEXT.as_bytes(), None),
        Step::Limits(false) => gone(Path::new(LIMITS)),
        Step::SshPasswords(on) => ssh_passwords(*on),
        Step::Member(group, user, on) => run_program("gpasswd", [if *on { "-a" } else { "-d" }, user, group], None),
        Step::Ports(rules) => {
            if rules.is_none() && !Path::new("/usr/sbin/nft").exists() {
                return Ok(());
            }
            let rules = rules.as_deref().unwrap_or_default();
            // Adding it first makes the removal work in every case.
            nft(&format!("add table inet {TABLE}\ndelete table inet {TABLE}\n{rules}"))
        }
    }
}

fn gone(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Says so in both cases, because the files of others can say the opposite.
fn ssh_passwords(on: bool) -> io::Result<()> {
    let path = Path::new(SSH);
    let before = fs::read(path).ok();
    let value = if on { "yes" } else { "no" };
    let text = format!(
        "# Written by the panel. Changes here are overwritten.\nPasswordAuthentication {value}\nKbdInteractiveAuthentication {value}\n"
    );
    replace(path, text.as_bytes(), None)?;
    let test = || {
        run_program("sshd", ["-t"], None)?;
        let now = printed("sshd", &["-T"])?;
        if !now.lines().any(|l| l == format!("passwordauthentication {value}")) {
            return Err(io::Error::other("another file for the SSH server decides about this"));
        }
        if Path::new("/run/systemd/system").exists() {
            // The name differs between the families. A server that does not run needs no message.
            run_program("systemctl", ["try-reload-or-restart", "ssh.service", "sshd.service"], None)
                .or_else(|_| run_program("systemctl", ["try-reload-or-restart", "ssh.service"], None))?;
        }
        Ok(())
    };
    let result = test();
    if result.is_err() {
        match before {
            Some(text) => replace(path, &text, None)?,
            None => gone(path)?,
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(port: u16, from: &str, action: Action) -> PortRule {
        PortRule { port, protocol: "tcp".into(), from: from.parse().ok(), action, comment: String::new() }
    }

    #[test]
    fn the_first_rule_that_fits_decides() {
        let rules = [rule(22, "198.51.100.0/24", Action::Accept), rule(22, "", Action::Drop)];
        assert_eq!(meets(&rules, [198, 51, 100, 7].into(), 22), Action::Accept);
        assert_eq!(meets(&rules, "::ffff:198.51.100.7".parse().unwrap(), 22), Action::Accept);
        assert_eq!(meets(&rules, [203, 0, 113, 7].into(), 22), Action::Drop);
        assert_eq!(meets(&rules, [203, 0, 113, 7].into(), 80), Action::Accept);
        let text = table(&rules).unwrap();
        let first = text.find("ip saddr 198.51.100.0/24 tcp dport 22 accept").unwrap();
        assert!(first < text.find("\ntcp dport 22 drop").unwrap());
        assert_eq!(table(&[]), None);
    }

    #[test]
    fn networks_are_joined() {
        let nets = |all: &[&str]| root_nets(&all.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>());
        let joined = nets(&["10.0.0.0/9", "10.128.0.0/9", "10.1.2.3", "2001:db8::1"]).unwrap();
        assert_eq!(joined.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.0.0.0/8", "2001:db8::1/128"]);
        assert!(nets(&["example.com"]).is_err() && nets(&[]).is_err());
    }
}
