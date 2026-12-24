//! Exim's, Dovecot's and SpamAssassin's files on the real system.

use super::{Files, Refusal, countries};
use crate::mail::files::{DIR, put};
use crate::security::nft;
use crate::{record, system};
use ipnet::IpNet;
use panelkeel_places::here;
use panelkeel_proto::mailserver::Fault;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub trait System {
    /// Puts the files into use, or changes nothing if a server does not accept them.
    fn publish_mail_server(&mut self, files: &Files) -> Result<(), Refusal>;
    /// Tests the configuration in use, or another one of Exim.
    fn test_mail_server(&self, text: Option<&str>) -> io::Result<Option<Fault>>;
    /// What Exim says about itself, and the names of its options.
    fn mail_server_abilities(&self) -> io::Result<(String, Vec<String>)>;
    /// The configurations of Exim and of Dovecot, for people.
    fn mail_server_text(&self) -> io::Result<(String, String)>;
    /// Removes what an interrupted test left behind.
    fn clean_up_mail_server(&mut self) -> io::Result<()>;
    /// Where the addresses of countries are from. None: they are not here.
    fn country_source(&self) -> Option<String>;
    fn country_networks(&self, countries: &BTreeSet<String>) -> io::Result<Vec<IpNet>>;
    /// Replaces the rules for connections to mail servers elsewhere. None removes them.
    fn limit_smtp(&mut self, rules: Option<&str>) -> io::Result<()>;
}

pub(crate) const DOVECOT: &str = "/etc/dovecot/dovecot.conf";
const COUNTRIES: [(&str, bool); 2] = [("/usr/share/GeoIP/GeoIP.dat", false), ("/usr/share/GeoIP/GeoIPv6.dat", true)];
/// How the files of a test begin. Nothing else in the directory has such a name.
const TRIAL: &str = ".try-";
/// Exim's own group. It may read these files, and accounts may not.
fn group() -> &'static str {
    here().exim_user
}

fn own(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

/// Whether the program accepted it, and all it said.
fn ask(program: &str, args: &[&str]) -> io::Result<(bool, String, String)> {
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
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    note.tool(out.status.success(), &text(&out.stderr));
    Ok((out.status.success(), text(&out.stdout), text(&out.stderr)))
}

/// As Exim's own user: a configuration can name files and programs, and what is tested can be anybody's text.
fn exim(args: &[&str]) -> io::Result<(bool, String, String)> {
    let h = here();
    let ids = ["--reuid=", "--regid="].map(|id| id.to_owned() + h.exim_user);
    ask("setpriv", &[&[&*ids[0], &*ids[1], "--clear-groups", "--no-new-privs", h.exim], args].concat())
}

/// `… configuration error in line 12 of FILE:` and the reason on the next line.
fn fault(said: &str, file: &str) -> Fault {
    let line = said.split_once(" in line ").and_then(|(_, rest)| rest.split_once(" of "));
    let line = line.filter(|(_, of)| of.starts_with(file)).and_then(|(n, _)| n.parse().ok());
    // A program can say more than one thing before it gives up. The last is why.
    let from = said.rfind("onfiguration error").map_or(0, |i| said[..i].rfind('\n').map_or(0, |n| n + 1));
    let words: Vec<_> = said[from..].split_whitespace().collect();
    Fault { line, message: words.join(" ").replace(file, "the configuration").chars().take(2000).collect() }
}

fn test_exim(file: &str) -> io::Result<Option<Fault>> {
    let (good, out, errors) = exim(&["-C", file, "-bV"])?;
    // It ends with success after some faults.
    let bad = !good || errors.contains("onfiguration error");
    Ok(bad.then(|| fault(if errors.trim().is_empty() { &out } else { &errors }, file)))
}

fn test_dovecot(file: &str) -> io::Result<Option<Fault>> {
    let (good, _, errors) = ask("doveconf", &["-c", file, "-n"])?;
    Ok((!good).then(|| Fault { line: None, message: errors.trim().replace(file, "the configuration") }))
}

/// Files of a test, which are gone after it.
struct Trial(Vec<PathBuf>);

impl Trial {
    fn add(&mut self, name: &str, text: &str) -> io::Result<String> {
        let path = own(&format!("{TRIAL}{name}"));
        self.0.push(path.clone());
        put(&path, text, group())?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// Tests the configuration `main` with a new version of the file `part` that it includes.
    fn with(
        &mut self,
        main: &str,
        part: &str,
        text: &str,
        test: fn(&str) -> io::Result<Option<Fault>>,
    ) -> Result<(), Refusal> {
        let whole = fs::read_to_string(main)?;
        let place = own(part).to_string_lossy().into_owned();
        if !whole.contains(&place) {
            return Err(
                io::Error::other(format!("{main} does not include {place}: run the panel's setup again")).into()
            );
        }
        let new = self.add(part, text)?;
        let whole = self.add(&format!("main-{part}"), &whole.replace(&place, &new))?;
        match test(&whole)? {
            None => Ok(()),
            Some(fault) => Err(Refusal::Fault(fault)),
        }
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        self.0.iter().for_each(|p| drop(fs::remove_file(p)));
    }
}

fn reload(unit: &str, pid_file: &str, restart: bool) -> io::Result<()> {
    if Path::new("/run/systemd/system").exists() {
        // A service that the administrator stopped stays so.
        let how = if restart { "try-restart" } else { "try-reload-or-restart" };
        return system::run("systemctl", [how, unit], None);
    }
    let pid = fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse().ok());
    match pid.and_then(rustix::process::Pid::from_raw) {
        Some(pid) => match rustix::process::kill_process(pid, rustix::process::Signal::HUP) {
            Err(rustix::io::Errno::SRCH) => Ok(()),
            other => Ok(other?),
        },
        None => Ok(()),
    }
}

/// Makes the directory hold these files and no others, and returns what it held.
fn write_networks(new: &BTreeMap<String, String>) -> io::Result<BTreeMap<String, String>> {
    let dir = own("blocked-networks");
    let mut old = BTreeMap::new();
    for entry in fs::read_dir(&dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        old.insert(name, fs::read_to_string(entry.path())?);
    }
    for (name, text) in new.iter().filter(|(name, text)| old.get(*name) != Some(text)) {
        put(&dir.join(name), text, group())?;
    }
    for name in old.keys().filter(|name| !new.contains_key(*name)) {
        fs::remove_file(dir.join(name))?;
    }
    Ok(old)
}

/// Unit, file with the number of its process, and whether only a new start is enough.
type Service = (String, &'static str, bool);

fn publish(files: &Files) -> Result<(), Refusal> {
    let h = here();
    let same = |path: &Path, text: &str| fs::read_to_string(path).is_ok_and(|now| now == text);
    let (exim, dovecot) = (own("options.conf"), own("dovecot-options.conf"));
    let mut trial = Trial(vec![]);
    if !same(&exim, &files.exim) {
        trial.with(here().exim_conf, "options.conf", &files.exim, test_exim)?;
    }
    if !same(&dovecot, &files.dovecot) {
        trial.with(DOVECOT, "dovecot-options.conf", &files.dovecot, test_dovecot)?;
    }
    drop(trial);
    let exim_reload: &[Service] = &[(format!("{}.service", h.exim_service), h.exim_pid, false)];
    let wanted: [(PathBuf, &str, &str, &[Service]); 7] = [
        // Exim reads these for each connection or message.
        (own("blocked-hosts"), &files.blocked_hosts, group(), &[]),
        (own("trusted-hosts"), &files.trusted_hosts, group(), &[]),
        (own("blocked-domains"), &files.blocked_domains, group(), &[]),
        // Before the options that name it.
        (own("relay-password"), &files.password, group(), &[]),
        (exim, &files.exim, group(), exim_reload),
        (dovecot, &files.dovecot, "root", &[("dovecot.service".to_owned(), "/run/dovecot/master.pid", false)]),
        (
            h.spamd_options.into(),
            &files.spamd,
            "root",
            &[(format!("{}.service", h.spamd_service), "/run/spamd.pid", true)],
        ),
    ];
    let mut undo: Vec<(&Path, Option<String>, &str)> = vec![];
    let mut services = vec![];
    let mut change = || -> io::Result<()> {
        for (path, text, group, reloads) in &wanted {
            let before = match fs::read_to_string(path) {
                Ok(now) => Some(now),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            if before.as_deref() != Some(*text) {
                undo.push((path, before, group));
                put(path, text, group)?;
                services.extend_from_slice(reloads);
            }
        }
        services.iter().try_for_each(|(unit, pid, restart)| reload(unit, pid, *restart))
    };
    let result = change();
    if result.is_err() {
        for (path, before, group) in undo.into_iter().rev() {
            let restored = match before {
                Some(text) => put(path, &text, group),
                None => fs::remove_file(path),
            };
            if let Err(e) = restored {
                panelkeel_log::error!("could not restore {}: {e}", path.display());
            }
        }
        for (unit, pid, restart) in services {
            if let Err(e) = reload(&unit, pid, restart) {
                panelkeel_log::error!("{unit} could not be reloaded after an undone change: {e}");
            }
        }
    }
    Ok(result?)
}

impl System for system::Linux {
    fn publish_mail_server(&mut self, files: &Files) -> Result<(), Refusal> {
        let old = write_networks(&files.blocked_networks)?;
        let result = publish(files);
        if result.is_err()
            && let Err(e) = write_networks(&old)
        {
            panelkeel_log::error!("could not restore the blocked networks: {e}");
        }
        result
    }

    fn test_mail_server(&self, text: Option<&str>) -> io::Result<Option<Fault>> {
        let Some(text) = text else {
            let exim = test_exim(here().exim_conf)?;
            return if exim.is_some() { Ok(exim) } else { test_dovecot(DOVECOT) };
        };
        let mut trial = Trial(vec![]);
        let file = trial.add("text.conf", text)?;
        test_exim(&file)
    }

    fn mail_server_abilities(&self) -> io::Result<(String, Vec<String>)> {
        let version = exim(&["-bV"])?.1;
        let options = exim(&["-bP"])?.1;
        // `name = value`, or `no_name` for something that is switched off.
        let name = |l: &str| l.split(" =").next().map(|n| n.trim().trim_start_matches("no_").to_owned());
        Ok((version, options.lines().filter_map(name).filter(|n| !n.is_empty() && !n.contains(' ')).collect()))
    }

    fn mail_server_text(&self) -> io::Result<(String, String)> {
        let mut all = String::new();
        for path in [own("server.conf"), own("options.conf"), here().exim_conf.into()] {
            let text = fs::read_to_string(&path).unwrap_or_default();
            all += &format!("# ---- {} ----\n{text}\n", path.display());
        }
        Ok((all, ask("doveconf", &["-n"])?.1))
    }

    fn clean_up_mail_server(&mut self) -> io::Result<()> {
        for entry in fs::read_dir(DIR)?.flatten() {
            if entry.file_name().to_string_lossy().starts_with(TRIAL) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn country_source(&self) -> Option<String> {
        countries::source(&fs::read(COUNTRIES[0].0).ok()?)
    }

    fn country_networks(&self, wanted: &BTreeSet<String>) -> io::Result<Vec<IpNet>> {
        let mut all = vec![];
        for (path, v6) in COUNTRIES {
            all.extend(countries::networks(&fs::read(path)?, v6, wanted)?);
        }
        Ok(all)
    }

    fn limit_smtp(&mut self, rules: Option<&str>) -> io::Result<()> {
        if !crate::security::System::firewall_works(self) {
            return if rules.is_none() { Ok(()) } else { Err(io::Error::other("nftables is not installed")) };
        }
        // Adding it first makes the removal work in every case.
        let table = "table inet panelkeel_smtp";
        nft(&format!("add {table}\ndelete {table}\n{}", rules.unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_has_its_line() {
        let said = "2026-12-24 01:00:00 Exim configuration error in line 3 of /x/.try-text.conf:\n  main option \"x\" unknown\n";
        let f = fault(said, "/x/.try-text.conf");
        assert_eq!(f.line, Some(3));
        assert!(f.message.ends_with("in line 3 of the configuration: main option \"x\" unknown"), "{}", f.message);
        // A line of another file is not a line of this text.
        assert_eq!(fault("configuration error in line 3 of /etc/other:\n x", "/x/.try-text.conf").line, None);
    }
}
