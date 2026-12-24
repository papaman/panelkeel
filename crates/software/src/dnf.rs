//! The same questions as in `packages.rs`, for the package manager of AlmaLinux and Rocky Linux.

use crate::names;
use crate::packages::{Steps, must, run};
use panelkeel_proto::software::{Change, Package, State};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

/// Only what a change needs goes: other packages that nobody asked for may be in use without their knowledge.
pub const OPTIONS: [&str; 4] =
    ["-y", "--setopt=install_weak_deps=False", "--setopt=clean_requirements_on_remove=False", "--color=never"];

/// Between the fields and the entries. No package has these in its texts.
const FIELD: char = '\u{1f}';
const ENTRY: char = '\u{1e}';

/// Every installed package with its version. Of several kernels, the one that came last.
pub fn installed() -> io::Result<BTreeMap<String, String>> {
    let text = must("rpm", &["-qa", "--qf", "%{INSTALLTIME}\t%{NAME}\t%{EVR}\n"])?;
    let one = |l: &str| {
        let mut parts = l.splitn(3, '\t');
        let time: u64 = parts.next()?.parse().ok()?;
        let name = parts.next()?.to_owned();
        // dnf does not write an epoch of zero.
        Some((time, name, parts.next()?.trim_start_matches("0:").to_owned()))
    };
    let mut all: Vec<_> = text.lines().filter_map(one).filter(|(_, n, _)| n != "gpg-pubkey").collect();
    all.sort();
    Ok(all.into_iter().map(|(_, name, version)| (name, version)).collect())
}

/// Asks the lists that are here, without the network. Packages for older processors are left out.
fn offers(more: &[&str]) -> io::Result<String> {
    let architectures = format!("--arch={},noarch", std::env::consts::ARCH);
    must("dnf", &[&["-C", "-q", "repoquery", "--latest-limit=1", &architectures][..], more].concat())
}

/// Every package that the sources offer.
pub fn offered() -> io::Result<BTreeSet<String>> {
    Ok(offers(&["--qf", "%{name}"])?.lines().filter(|n| names::is_package(n)).map(str::to_owned).collect())
}

/// Those that these need, and these.
pub fn with_needs(wanted: &[String]) -> io::Result<BTreeSet<String>> {
    let mut args = vec!["-C", "-q", "repoquery", "--installed", "--requires", "--resolve", "--recursive"];
    args.extend(["--qf", "%{name}", "--"]);
    args.extend(wanted.iter().map(String::as_str));
    let found = must("dnf", &args)?;
    Ok(found.lines().filter(|n| names::is_package(n)).map(str::to_owned).chain(wanted.iter().cloned()).collect())
}

/// The inner error is dnf's, for people.
pub fn simulate(args: &[&str]) -> io::Result<Result<Steps, String>> {
    let out = run("dnf", &[&["-C", "--assumeno"], &OPTIONS[1..], args].concat())?;
    let text = String::from_utf8_lossy(&out.stdout);
    // It ends with an error too when it was only told not to begin.
    if out.status.success() || text.lines().any(|l| l.starts_with("Transaction Summary")) {
        return Ok(Ok(steps(&text, &installed()?)));
    }
    let why = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = why.lines().filter(|l| !l.trim().is_empty() && !l.contains("--skip-broken")).collect();
    let why: String = lines.join(" ").trim_start_matches("Error: ").chars().take(1000).collect();
    Ok(Err(if why.is_empty() { "The package manager gave no reason.".into() } else { why }))
}

/// Reads the table that dnf shows before it asks.
fn steps(text: &str, installed: &BTreeMap<String, String>) -> Steps {
    let mut found = Steps::default();
    let mut to: Option<&mut BTreeSet<String>> = None;
    for line in text.lines().skip_while(|l| !l.starts_with("====")) {
        if line.starts_with("Transaction Summary") {
            break;
        }
        if let Some(title) = line.strip_suffix(':').filter(|l| !l.starts_with(' ')) {
            to = match title.split(' ').next().unwrap_or_default() {
                "Installing" => Some(&mut found.install),
                "Upgrading" | "Downgrading" | "Reinstalling" => Some(&mut found.upgrade),
                "Removing" => Some(&mut found.remove),
                // Such as “Skipping packages with conflicts”.
                _ => None,
            };
            continue;
        }
        // A name stands after one space. More of them begin the rest of a long line, or “replacing …”.
        let name = line.strip_prefix(' ').filter(|l| !l.starts_with(' ')).and_then(|l| l.split(' ').next());
        if let (Some(name), Some(to)) = (name, to.as_mut()) {
            to.insert(name.to_owned());
        }
    }
    // A new kernel comes beside the old one, and counts as an update all the same.
    let again: Vec<String> = found.install.iter().filter(|n| installed.contains_key(*n)).cloned().collect();
    for name in again {
        found.install.remove(&name);
        found.upgrade.insert(name);
    }
    found
}

/// The calls of dnf for a change, one after the other.
pub fn calls(change: &Change) -> Vec<Vec<String>> {
    [("install", &change.install), ("remove", &change.remove), ("upgrade", &change.upgrade)]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(what, names)| [what.to_owned(), "--".into()].into_iter().chain(names.iter().cloned()).collect())
        .collect()
}

/// In the order of their names. Unknown ones are missing.
pub fn describe(wanted: &[String]) -> io::Result<Vec<Package>> {
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    let names: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let known = installed()?;
    let form = ["name", "evr", "arch", "group", "summary", "url", "installsize", "repoid", "description"]
        .map(|f| format!("%{{{f}}}{FIELD}"))
        .concat()
        + &ENTRY.to_string();
    let mut all: BTreeMap<String, Package> = BTreeMap::new();
    let mut add = |text: &str, is_offered: bool| {
        for entry in text.split(ENTRY) {
            let f: Vec<&str> = entry.trim_start().split(FIELD).collect();
            let [name, version, architecture, section, about, homepage, size, source, description, ..] = f[..] else {
                continue;
            };
            if all.contains_key(name) || !wanted.iter().any(|w| w == name) {
                continue;
            }
            let installed = known.get(name).cloned();
            let latest = is_offered.then(|| version.to_owned());
            let state = match (&installed, &latest) {
                (None, _) => State::NotInstalled,
                (Some(a), Some(b)) if a != b => State::Updatable,
                _ => State::Installed,
            };
            let package = Package {
                name: name.into(),
                state,
                installed,
                latest,
                architecture: architecture.into(),
                section: section.into(),
                about: about.into(),
                description: description.trim().into(),
                homepage: homepage.trim_start_matches("(none)").trim_start_matches("None").into(),
                size: size.parse().unwrap_or(0),
                source: source.into(),
                requires: vec![],
                conflicts: vec![],
            };
            all.insert(name.into(), package);
        }
    };
    add(&offers(&[&["--qf", &form, "--"], &names[..]].concat())?, true);
    // Such as the panel itself, which no source offers.
    add(&must("dnf", &[&["-C", "-q", "repoquery", "--installed", "--qf", &form, "--"], &names[..]].concat())?, false);
    for (question, conflicts) in [("--requires", false), ("--conflicts", true)] {
        // One question for each package, so only where somebody looks at a few.
        for name in wanted.iter().filter(|_| wanted.len() <= 5) {
            let Some(package) = all.get_mut(name) else { continue };
            let place: &[&str] = if package.latest.is_some() { &[] } else { &["--installed"] };
            let text = must(
                "dnf",
                &[&["-C", "-q", "repoquery"], place, &["--latest-limit=1", question, "--", name]].concat(),
            )?;
            let found =
                text.lines().filter(|l| !l.is_empty() && !l.starts_with("rpmlib(")).map(str::to_owned).collect();
            *(if conflicts { &mut package.conflicts } else { &mut package.requires }) = found;
        }
    }
    Ok(all.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_read() {
        let text = "Last metadata expiration check: 0:03:22 ago.\nDependencies resolved.\n=====\n Package  Arch  Version  Repository  Size\n=====\n\
Installing:\n htop  x86_64  3.3.0-5.el10_0  epel  196 k\n kernel  x86_64  6.12  baseos  2 k\n\
Installing dependencies:\n a-very-long-name-of-a-package\n        noarch  0.007-7.el10_0  epel  20 k\n\
Upgrading:\n rpm  x86_64  4.19  baseos  543 k\n     replacing  old.x86_64 1.0\n\
Removing dependent packages:\n php-gd  x86_64  8.3  @appstream  119 k\n\
Skipping packages with broken dependencies:\n other  x86_64  1  epel  1 k\n\nTransaction Summary\n=====\nInstall  2 Packages\n";
        let set = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
        let known = [("kernel".to_owned(), "6.11".to_owned())].into();
        let wanted = Steps {
            install: set(&["htop", "a-very-long-name-of-a-package"]),
            upgrade: set(&["rpm", "kernel"]),
            remove: set(&["php-gd"]),
        };
        assert_eq!(steps(text, &known), wanted);
    }

    #[test]
    fn names_never_come_before_the_end_of_options() {
        let c = Change { install: vec!["a1".into()], remove: vec!["b1".into()], upgrade: vec![] };
        assert_eq!(calls(&c), [["install", "--", "a1"], ["remove", "--", "b1"]]);
    }
}
