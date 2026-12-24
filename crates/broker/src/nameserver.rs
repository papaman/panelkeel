//! PowerDNS with its BIND backend: one zone file per zone, and one file that lists them.
//!
//! `deploy/setup/20-dns.sh` writes the server's settings. Without that file the
//! panel leaves an installed PowerDNS alone, because it may serve something else.

use crate::dns::{StoredZone, Zones, partners::Link};
use crate::record;
use crate::sites::Changes;
use crate::system::{self, run};
use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

pub mod copies;
pub mod keys;

const SETTINGS: &[&str] = &["/etc/powerdns/pdns.d/panelkeel.conf", "/etc/pdns/pdns.d/panelkeel.conf"];
const ZONES: &str = "/var/named";
const MAX_OUTPUT: u64 = 8 << 20;
const LIST: &str = "/var/named/panelkeel-zones.conf";
/// Where zones are checked before the server sees them. Only root can enter it.
const CHECK: &str = "/var/lib/panelkeel-zone-check";

fn installed() -> bool {
    SETTINGS.iter().any(|f| Path::new(f).exists()) && Path::new(ZONES).is_dir()
}

/// Runs one of PowerDNS's tools and returns whether it succeeded, and what it printed.
fn tool(program: &str, args: &[&str]) -> io::Result<(bool, String)> {
    let note = record::Command::new(program, args);
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .output()?;
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text).trim().to_owned();
    // Not a problem of its own: the caller knows which failures are harmless.
    note.tool(out.status.success(), &text);
    Ok((out.status.success(), text))
}

/// Sends a command to the running server and returns its answer.
fn control(args: &[&str]) -> io::Result<String> {
    match tool("pdns_control", args)? {
        (true, answer) => Ok(answer),
        (false, why) => Err(io::Error::other(format!("pdns_control {} failed: {why}", args.join(" ")))),
    }
}

/// Complaints of the check that are not about our zones: the BIND backend marks
/// delegated names correctly and the tool still objects, and different TTLs for
/// one name are served as they are, which the older API functions can produce.
const HARMLESS: &[&str] = &["[Error] Following record is auth=0,", "[Error] TTL mismatch in rrset:"];

fn passed(ok: bool, output: &str) -> bool {
    let mut errors = output.lines().filter(|l| l.starts_with("[Error]")).peekable();
    ok || errors.peek().is_some() && errors.all(|l| HARMLESS.iter().any(|h| l.starts_with(h)))
}

pub fn running() -> bool {
    installed() && control(&["rping"]).is_ok()
}

fn file(zone: &str) -> String {
    format!("{ZONES}/{zone}.db")
}

/// The names have passed `validate::domain`, so they cannot contain quotes, spaces or slashes.
fn list<'a>(zones: impl Iterator<Item = &'a str>, file: impl Fn(&str) -> String) -> String {
    let mut out = String::from("// Written by the panel. Changes here are overwritten.\n");
    for z in zones {
        out += &format!("zone \"{z}\" {{ type master; file \"{}\"; }};\n", file(z));
    }
    out
}

/// Lets PowerDNS's own tool read the zone from a private folder.
fn check(zone: &str, text: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let _ = fs::remove_dir_all(CHECK);
    fs::DirBuilder::new().mode(0o700).create(CHECK)?;
    let result = (|| {
        fs::write(format!("{CHECK}/zone"), text)?;
        fs::write(format!("{CHECK}/list"), list([zone].into_iter(), |_| format!("{CHECK}/zone")))?;
        fs::write(format!("{CHECK}/pdns.conf"), format!("launch=bind\nbind-config={CHECK}/list\n"))?;
        match tool("pdnsutil", &[&format!("--config-dir={CHECK}"), "check-zone", zone])? {
            (ok, output) if passed(ok, &output) => Ok(()),
            (_, output) => Err(io::Error::other(format!("pdnsutil refused {zone}: {output}"))),
        }
    })();
    let _ = fs::remove_dir_all(CHECK);
    result
}

/// For a text that no zone has yet. Without a name server there is nothing to ask.
pub fn try_zone(name: &str, text: &str) -> io::Result<()> {
    if installed() { check(name, text) } else { Ok(()) }
}

/// Whether the server has read the list. Not known at the start, because the panel can have been stopped in between.
static READ: AtomicBool = AtomicBool::new(false);

pub fn publish(zones: &Zones, links: &[Link], changed: &[String]) -> io::Result<bool> {
    if !installed() {
        return Ok(false);
    }
    // Zones from before the name server was installed have no file yet.
    let missing = zones.keys().filter(|n| !changed.contains(n) && !Path::new(&file(n)).exists());
    let changed: Vec<&String> = changed.iter().chain(missing).collect();
    for name in &changed {
        if let Some(z) = zones.get(*name) {
            check(name, &z.text)?;
        }
    }
    let systemd = Path::new("/run/systemd/system").exists();
    if systemd && control(&["rping"]).is_err() && !system::is_switched_off("pdns") {
        run("systemctl", ["restart", "pdns"], None)?;
    }
    let up = running();
    let mut changes = Changes::default();
    // First, so that the server never has a zone without the key for it.
    let old_rights = copies::grant(zones, links)?;
    let mut change = || -> io::Result<()> {
        for name in &changed {
            changes.set(Path::new(&file(name)), zones.get(*name).map(|z| z.text.as_str()))?;
        }
        let mut catalogs = vec![];
        for (name, text) in links.iter().filter_map(|l| l.catalog.as_ref()) {
            if changes.set(Path::new(&file(name)), Some(text))? {
                catalogs.push(name.as_str());
            }
        }
        let ours = links.iter().filter_map(|l| l.catalog.as_ref()).map(|(name, _)| name.as_str());
        let text = list(zones.keys().map(String::as_str).chain(ours), file) + &copies::list(links);
        let relisted = changes.set(Path::new(LIST), Some(&text))?;
        if !up {
            return Ok(());
        }
        reload(zones, &changed, relisted || !READ.load(Ordering::Relaxed))?;
        catalogs.iter().try_for_each(|name| reload_zone(name))?;
        READ.store(true, Ordering::Relaxed);
        tell_partners(zones, links, &changed, &catalogs);
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
        if let Some(Err(e)) = old_rights.map(|old| copies::restore(&old)) {
            panelkeel_log::error!("could not give the partner servers their old rights back: {e}");
        }
        if up && let Err(e) = control(&["rediscover"]).and_then(|_| control(&["reload"])) {
            panelkeel_log::error!("could not reload the name server after undoing a change: {e}");
        }
    }
    result.map(|()| up)
}

/// Writes the files that differ from the zones, and removes zone files that belong
/// to none. The folder is root's own, so there is no link that somebody else made.
pub fn clean(zones: &Zones, links: &[Link]) -> io::Result<(Vec<String>, Vec<String>)> {
    if !installed() {
        return Ok(Default::default());
    }
    let differs = |(name, z): &(&String, &StoredZone)| fs::read_to_string(file(name)).ok().as_deref() != Some(&*z.text);
    let repaired: Vec<String> = zones.iter().filter(differs).map(|(n, _)| n.clone()).collect();
    publish(zones, links, &repaired)?;
    let lists: Vec<&str> = links.iter().filter_map(|l| l.catalog.as_ref()).map(|(name, _)| name.as_str()).collect();
    let mut removed = vec![];
    for entry in fs::read_dir(ZONES)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        let Some(zone) = name.strip_suffix(".db") else { continue };
        if entry.file_type()?.is_file() && !zones.contains_key(zone) && !lists.contains(&zone) {
            fs::remove_file(entry.path())?;
            removed.push(name);
        }
    }
    removed.sort();
    Ok((repaired, removed))
}

/// Makes the server read the list if that is different, and then only the changed zones.
fn reload(zones: &Zones, changed: &[&String], relisted: bool) -> io::Result<()> {
    if relisted {
        control(&["rediscover"])?;
    }
    for name in changed {
        if zones.contains_key(*name) {
            reload_zone(name)?;
        }
        // It also remembers that a zone did not exist, or that it did.
        control(&["purge", &format!("{name}$")])?;
    }
    Ok(())
}

/// Makes copies current at once. A partner that is away finds out by itself later, so nothing here is an error.
fn tell_partners(zones: &Zones, links: &[Link], changed: &[&String], catalogs: &[&str]) {
    let sending = links.iter().any(|l| l.catalog.is_some());
    let ours = changed.iter().map(|n| n.as_str()).filter(|n| sending && zones.contains_key(*n));
    for name in ours.chain(catalogs.iter().copied()) {
        let _ = control(&["notify", name]);
    }
    for name in links.iter().flat_map(|l| &l.copies).filter(|n| changed.contains(n)) {
        let _ = control(&["retrieve", name]);
    }
}

/// Makes the server read a zone and its keys again, if it is running.
fn finish(zone: &str) -> io::Result<()> {
    if !running() {
        return Ok(());
    }
    reload_zone(zone)?;
    control(&["purge", &format!("{zone}$")]).map(|_| ())
}

fn reload_zone(name: &str) -> io::Result<()> {
    // The command succeeds even if the zone is missing, but says so.
    let answer = control(&["bind-reload-now", name])?;
    if !answer.contains("parsed into memory") {
        return Err(io::Error::other(format!("the name server refused the zone: {answer}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_complaints_are_ignored() {
        let auth = "[Error] Following record is auth=0, run pdnsutil rectify-zone?: s.a.example IN NS n.example";
        assert!(passed(true, "Checked 4 records of 'a.example', 0 errors, 0 warnings."));
        assert!(passed(false, &format!("{auth}\nChecked 4 records of 'a.example', 1 errors, 0 warnings.")));
        assert!(!passed(false, &format!("{auth}\n[Error] CNAME x.a.example found")));
        assert!(!passed(false, "Unable to start"));
        assert!(!passed(false, ""));
    }

    #[test]
    fn the_list_names_each_zone_and_file() {
        let text = list(["a.example", "b.example"].into_iter(), file);
        assert_eq!(
            text.lines().nth(2).unwrap(),
            "zone \"b.example\" { type master; file \"/var/named/b.example.db\"; };"
        );
    }
}
