//! What the distribution's package manager knows, and what a change would do.
//! Nothing here changes the system or needs the network.

use crate::{dnf, names};
use panelkeel_places::here;
use panelkeel_proto::software::{Change, Package, Plan, State};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::process::{Command, Output, Stdio};

/// Nobody is there to answer questions, and files that the panel or the administrator changed stay.
pub const ENVIRONMENT: [(&str, &str); 5] = [
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("UCF_FORCE_CONFFOLD", "1"),
    // Restarts services that still use an old library, where the program that knows them is installed.
    ("NEEDRESTART_MODE", "a"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
];

pub const OPTIONS: [&str; 7] = [
    "-y",
    "-o",
    "DPkg::Lock::Timeout=600",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
];

/// The server cannot be used or reached without these, whatever the parts of the panel say.
const ALWAYS: [&str; 11] = [
    "panelkeel",
    "systemd",
    "systemd-sysv",
    "openssh-server",
    "sudo",
    "apt",
    "dpkg",
    "dnf",
    "rpm",
    "ca-certificates",
    "openssl",
];

pub(crate) fn run(program: &str, args: &[&str]) -> io::Result<Output> {
    Command::new(program).args(args).envs(ENVIRONMENT).current_dir("/").stdin(Stdio::null()).output()
}

/// The output, or what the program says about its failure.
fn ask(program: &str, args: &[&str]) -> io::Result<Result<String, String>> {
    let out = run(program, args)?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    Ok(if out.status.success() { Ok(text(&out.stdout)) } else { Err(errors(&text(&out.stderr))) })
}

/// Lines for people, without the marks of apt.
fn errors(text: &str) -> String {
    let lines: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("E: ")).collect();
    let text = if lines.is_empty() { text.trim().to_owned() } else { lines.join(" ") };
    text.chars().take(1000).collect()
}

pub(crate) fn must(program: &str, args: &[&str]) -> io::Result<String> {
    ask(program, args)?.map_err(io::Error::other)
}

/// Every installed package with its version.
pub fn installed() -> io::Result<BTreeMap<String, String>> {
    if here().is_red_hat() {
        return dnf::installed();
    }
    let text = must("dpkg-query", &["-W", "-f", "${db:Status-Status}\t${Package}\t${Version}\n"])?;
    let one = |l: &str| {
        let mut parts = l.strip_prefix("installed\t")?.split('\t');
        Some((parts.next()?.to_owned(), parts.next()?.to_owned()))
    };
    Ok(text.lines().filter_map(one).collect())
}

/// Every package that the sources offer.
pub fn offered() -> io::Result<BTreeSet<String>> {
    if here().is_red_hat() {
        return dnf::offered();
    }
    Ok(must("apt-cache", &["pkgnames"])?.lines().filter(|n| names::is_package(n)).map(str::to_owned).collect())
}

/// Packages that an update of the system would change, and new ones that come with them.
pub fn updates() -> io::Result<Steps> {
    simulate(if here().is_red_hat() { &["upgrade"] } else { &["upgrade", "--with-new-pkgs"] })?
        .map_err(io::Error::other)
}

/// What a run of apt would do.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Steps {
    pub install: BTreeSet<String>,
    pub upgrade: BTreeSet<String>,
    pub remove: BTreeSet<String>,
}

fn steps(text: &str) -> Steps {
    let mut found = Steps::default();
    for line in text.lines() {
        let mut words = line.split(' ');
        let (Some(what), Some(name)) = (words.next(), words.next()) else { continue };
        let old = words.next().is_some_and(|w| w.starts_with('['));
        let name = name.split(':').next().unwrap_or(name).to_owned();
        match what {
            "Inst" if old => found.upgrade.insert(name),
            "Inst" => found.install.insert(name),
            "Remv" | "Purg" => found.remove.insert(name),
            _ => false,
        };
    }
    found
}

/// The inner error is apt's, for people.
fn simulate(args: &[&str]) -> io::Result<Result<Steps, String>> {
    if here().is_red_hat() {
        return dnf::simulate(args);
    }
    let all = [&["-s", "-q"], &OPTIONS[..], args].concat();
    Ok(ask("apt-get", &all)?.map(|text| steps(&text)))
}

/// The program that changes packages, and the options that every call of it needs.
pub fn manager() -> (&'static str, &'static [&'static str]) {
    if here().is_red_hat() { ("dnf", &dnf::OPTIONS) } else { ("apt-get", &OPTIONS) }
}

/// Its calls for a change, one after the other.
pub fn calls(change: &Change) -> Vec<Vec<String>> {
    if here().is_red_hat() {
        return dnf::calls(change);
    }
    let mut all = vec![];
    if !change.install.is_empty() || !change.remove.is_empty() {
        // Without what a package only recommends: on a server that is mostly more services.
        let mut call = vec!["install".to_owned(), "--no-install-recommends".into(), "--".into()];
        call.extend(change.install.iter().cloned());
        call.extend(change.remove.iter().map(|n| format!("{n}-")));
        all.push(call);
    }
    if !change.upgrade.is_empty() {
        let mut call =
            vec!["install".to_owned(), "--only-upgrade".into(), "--no-install-recommends".into(), "--".into()];
        call.extend(change.upgrade.iter().cloned());
        all.push(call);
    }
    all
}

/// A version of PHP goes as a whole.
pub fn complete(change: &Change, installed: &BTreeMap<String, String>) -> Change {
    let mut change = change.clone();
    let whole: Vec<String> = change
        .remove
        .iter()
        .filter_map(|n| names::php_part(n))
        .filter(|(_, part)| ["common", "fpm", "cli"].contains(part))
        .map(|(v, _)| names::php_name(v, ""))
        .collect();
    change.remove.extend(installed.keys().filter(|n| whole.iter().any(|w| n.starts_with(w))).cloned());
    for list in [&mut change.install, &mut change.remove, &mut change.upgrade] {
        list.sort();
        list.dedup();
    }
    change
}

/// What the scripts of the parts say in their first lines, such as `# Packages: exim4 spamd`,
/// or `# Packages(redhat): exim`.
fn header(name: &str) -> io::Result<BTreeSet<String>> {
    let mut all = BTreeSet::new();
    for file in fs::read_dir(crate::share().join("deploy/setup"))? {
        let text = fs::read_to_string(file?.path())?;
        let start = if here().is_red_hat() { format!("# {name}(redhat): ") } else { format!("# {name}: ") };
        all.extend(
            text.lines().filter_map(|l| l.strip_prefix(&start)).flat_map(str::split_whitespace).map(str::to_owned),
        );
    }
    Ok(all)
}

/// Packages that the panel cannot do without.
pub fn needed() -> io::Result<BTreeSet<String>> {
    let mut all = header("Packages")?;
    all.extend(ALWAYS.map(str::to_owned));
    Ok(all)
}

/// Those that are installed, with everything that they need.
pub fn ours(installed: &BTreeMap<String, String>) -> io::Result<BTreeSet<String>> {
    let needed: Vec<String> = needed()?.into_iter().filter(|n| installed.contains_key(n)).collect();
    if here().is_red_hat() {
        return dnf::with_needs(&needed);
    }
    let mut args = vec!["depends", "--recurse", "--installed", "--no-recommends", "--no-suggests", "--no-enhances"];
    args.extend(["--no-conflicts", "--no-breaks", "--no-replaces", "--"]);
    args.extend(needed.iter().map(String::as_str));
    let text = must("apt-cache", &args)?;
    // The names stand at the beginning, and what they need below them.
    let name = |l: &str| l.split(':').next().filter(|n| names::is_package(n)).map(str::to_owned);
    Ok(text.lines().filter(|l| !l.starts_with(' ')).filter_map(name).collect())
}

/// The kernel and what belongs to it. A new one counts only after a restart of the server.
pub fn is_kernel(name: &str) -> bool {
    ["linux-image", "linux-headers", "linux-modules", "linux-generic", "linux-virtual", "linux-cloud", "linux-tools"]
        .iter()
        .any(|k| name.starts_with(k))
        || here().is_red_hat() && (name == "kernel" || name.starts_with("kernel-"))
}

/// Refuses what would end the panel, or the walls between accounts.
pub fn allowed(steps: &Steps, change: &Change) -> io::Result<Result<(), String>> {
    if let Some(n) = steps.install.iter().chain(&change.install).find(|n| names::runs_code_in_the_web_server(n)) {
        return Ok(Err(format!(
            "“{n}” runs programs inside the web server, where every website could read the files of all others. The panel does not install it."
        )));
    }
    let needed = needed()?;
    if let Some(n) = steps.remove.iter().find(|n| needed.contains(*n)) {
        return Ok(Err(format!("The panel needs “{n}”, which this would remove. Nothing was changed.")));
    }
    let conflicts = header("Conflicts")?;
    if let Some(n) = steps.install.iter().find(|n| conflicts.contains(*n) && !needed.contains(*n)) {
        return Ok(Err(format!("“{n}” does the same work as a service of the panel, so both cannot run here.")));
    }
    Ok(Ok(()))
}

/// What a change would do, if it is allowed.
pub fn plan(change: &Change) -> io::Result<Result<Plan, String>> {
    let known = installed()?;
    let change = complete(change, &known);
    let mut all = Steps::default();
    for call in calls(&change) {
        let args: Vec<&str> = call.iter().map(String::as_str).collect();
        match simulate(&args)? {
            Err(why) => return Ok(Err(why)),
            Ok(steps) => {
                all.install.extend(steps.install);
                all.upgrade.extend(steps.upgrade);
                all.remove.extend(steps.remove);
            }
        }
    }
    if let Err(why) = allowed(&all, &change)? {
        return Ok(Err(why));
    }
    let named = change.install.iter().chain(&change.remove).chain(&change.upgrade);
    let same = |n: &&String| !all.install.contains(*n) && !all.upgrade.contains(*n) && !all.remove.contains(*n);
    let unaffected: BTreeSet<String> = named.filter(same).cloned().collect();
    let list = |s: BTreeSet<String>| s.into_iter().collect();
    Ok(Ok(Plan {
        unaffected: list(unaffected),
        install: list(all.install),
        remove: list(all.remove),
        upgrade: list(all.upgrade),
        notes: vec![],
    }))
}

/// The fields of one entry, such as `Section: web`.
fn fields(entry: &str) -> BTreeMap<&str, String> {
    let mut all: BTreeMap<&str, String> = BTreeMap::new();
    let mut last = "";
    for line in entry.lines() {
        if let Some(more) = line.strip_prefix(' ') {
            if let Some(text) = all.get_mut(last) {
                text.push('\n');
                text.push_str(if more.trim() == "." { "" } else { more });
            }
        } else if let Some((name, value)) = line.split_once(':') {
            last = name;
            all.insert(name, value.trim().to_owned());
        }
    }
    all
}

fn list(text: Option<&String>) -> Vec<String> {
    text.map(|t| t.split(',').map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect()).unwrap_or_default()
}

/// By package: the version that is installed, the one that could be, and where that comes from.
type Versions = BTreeMap<String, (Option<String>, Option<String>, String)>;

/// Reads `apt-cache policy`.
fn versions(text: &str) -> Versions {
    let mut all = Versions::new();
    let mut now = String::new();
    let mut table = false;
    let mut here = false;
    let real = |v: &str| Some(v.trim().to_owned()).filter(|v| v != "(none)");
    for line in text.lines() {
        if !line.starts_with(' ') {
            now = line.split(':').next().unwrap_or_default().to_owned();
            all.insert(now.clone(), Default::default());
            (table, here) = (false, false);
            continue;
        }
        let Some(entry) = all.get_mut(&now) else { continue };
        if let Some(v) = line.strip_prefix("  Installed:") {
            entry.0 = real(v);
        } else if let Some(v) = line.strip_prefix("  Candidate:") {
            entry.1 = real(v);
        } else if line.starts_with("  Version table:") {
            table = true;
        } else if table && !line.starts_with("       ") {
            // “ *** 1.2 500”, or the same without the mark of the installed one.
            let version = line.trim_start_matches([' ', '*']).split(' ').next();
            here = version == entry.1.as_deref();
        } else if table && here && entry.2.is_empty() && !line.contains("/var/lib/dpkg/status") {
            entry.2 = line.split_whitespace().skip(1).take(2).collect::<Vec<_>>().join(" ");
        }
    }
    all
}

/// In the order of their names. Unknown ones are missing.
pub fn describe(wanted: &[String]) -> io::Result<Vec<Package>> {
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    if here().is_red_hat() {
        return dnf::describe(wanted);
    }
    let args = |first: &[&'static str]| -> Vec<String> {
        first.iter().map(|a| a.to_string()).chain(["--".into()]).chain(wanted.iter().cloned()).collect()
    };
    let call = |args: Vec<String>| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        // It fails if only one of the names is unknown.
        let out =
            Command::new("apt-cache").args(args).envs(ENVIRONMENT).current_dir("/").stdin(Stdio::null()).output()?;
        io::Result::Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let versions = versions(&call(args(&["policy"]))?);
    let text = call(args(&["show", "--no-all-versions"]))?;
    let mut all = BTreeMap::new();
    for entry in text.split("\n\n") {
        let f = fields(entry);
        let Some(name) = f.get("Package") else { continue };
        let Some((installed, latest, source)) = versions.get(name).cloned() else { continue };
        let state = match (&installed, &latest) {
            (None, _) => State::NotInstalled,
            (Some(a), Some(b)) if a != b => State::Updatable,
            _ => State::Installed,
        };
        let field = |n: &str| f.get(n).cloned().unwrap_or_default();
        let text = f.get("Description-en").or(f.get("Description")).cloned().unwrap_or_default();
        let (about, description) = text.split_once('\n').unwrap_or((&text, ""));
        let mut requires = list(f.get("Pre-Depends"));
        requires.extend(list(f.get("Depends")));
        let package = Package {
            name: name.clone(),
            state,
            installed,
            latest,
            architecture: field("Architecture"),
            section: field("Section"),
            about: about.into(),
            description: description.into(),
            homepage: field("Homepage"),
            size: field("Installed-Size").parse::<u64>().unwrap_or(0) * 1024,
            source,
            requires,
            conflicts: list(f.get("Conflicts")),
        };
        all.insert(name.clone(), package);
    }
    Ok(all.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_simulation_is_read() {
        let text = "Reading package lists...\nThe following packages will be REMOVED:\n  php-fpm\n\
Remv php-fpm [2:8.3+93ubuntu2]\nInst dpkg [1.22.6] (1.22.7 Ubuntu:24.04/noble-updates [amd64])\n\
Inst libfoo:i386 (1.0 Ubuntu:24.04/noble [i386])\nInst htop (3.3 Ubuntu:24.04/noble [amd64])\nConf htop (3.3 x [amd64])\n";
        let set = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
        let wanted = Steps { install: set(&["htop", "libfoo"]), upgrade: set(&["dpkg"]), remove: set(&["php-fpm"]) };
        assert_eq!(steps(text), wanted);
    }

    #[test]
    fn versions_and_sources_are_read() {
        let text = "php8.3-gd:\n  Installed: 8.3.6-0\n  Candidate: 8.3.6-1\n  Version table:\n     8.3.6-1 500\n        500 http://archive.example noble-updates/main amd64 Packages\n *** 8.3.6-0 100\n        100 /var/lib/dpkg/status\n\
htop:\n  Installed: (none)\n  Candidate: 3.3\n  Version table:\n     3.3 500\n        500 http://archive.example noble/main amd64 Packages\n";
        let all = versions(text);
        let v = |t: &str| Some(t.to_owned());
        assert_eq!(all["php8.3-gd"], (v("8.3.6-0"), v("8.3.6-1"), "http://archive.example noble-updates/main".into()));
        assert_eq!(all["htop"], (None, v("3.3"), "http://archive.example noble/main".into()));
    }

    #[test]
    fn an_entry_is_read() {
        let f = fields(
            "Package: htop\nDepends: libc6 (>= 2.38), libncursesw6\nDescription-en: one line\n more of it\n .\n the end\n",
        );
        assert_eq!(f["Description-en"], "one line\nmore of it\n\nthe end");
        assert_eq!(list(f.get("Depends")), ["libc6 (>= 2.38)", "libncursesw6"]);
    }

    #[test]
    fn a_version_of_php_goes_as_a_whole() {
        let known = ["php8.4-fpm", "php8.4-gd", "php8.3-gd", "htop"].map(|n| (n.to_owned(), "1".to_owned())).into();
        let remove = |n: &str| complete(&Change { remove: vec![n.into()], ..Default::default() }, &known).remove;
        assert_eq!(remove("php8.4-common"), ["php8.4-common", "php8.4-fpm", "php8.4-gd"]);
        assert_eq!(remove("php8.4-gd"), ["php8.4-gd"]);
    }

    #[test]
    fn names_never_come_before_the_end_of_options() {
        let c = Change { install: vec!["a1".into()], remove: vec!["b1".into()], upgrade: vec!["c1".into()] };
        let calls = calls(&c);
        assert_eq!(calls[0], ["install", "--no-install-recommends", "--", "a1", "b1-"]);
        assert_eq!(calls[1].last().unwrap(), "c1");
    }
}
