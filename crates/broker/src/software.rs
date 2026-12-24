//! The programs of the server: versions of PHP, the distribution's packages,
//! and the panel itself.
//!
//! The broker looks, decides and writes a job down. `panelkeel-software` does
//! the work, because that needs the network and outlives the broker. Nothing
//! here holds the lock on the panel's state for long.

mod fake;
#[cfg(test)]
mod tests;

use crate::server::Notice;
use crate::{Caller, Inner, Panel, access, internal, reject, session, store, system, web};
pub use fake::Fake;
use panelkeel_proto::software::{
    Change, Extension, Filter, Frequency, Job, Op, Package, Panel as Status, Php, Plan, Profile, Reply, Tier, Work,
};
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Reply as AnyReply};
use panelkeel_software::jobs::{Jobs, put};
use panelkeel_software::packages::{self, Steps};
use panelkeel_software::{Releases, folder, holds, names};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, MutexGuard};

/// Names in one request.
const MOST_NAMES: usize = 500;

/// What the panel asks the system. The network is not needed for any of it.
pub trait Programs: Send + Sync {
    fn installed(&self) -> io::Result<BTreeMap<String, String>>;
    fn offered(&self) -> io::Result<BTreeSet<String>>;
    fn needed(&self) -> io::Result<BTreeSet<String>>;
    fn updates(&self) -> io::Result<Steps>;
    fn describe(&self, names: &[String]) -> io::Result<Vec<Package>>;
    /// The inner error is for people.
    fn plan(&self, change: &Change) -> io::Result<Result<Plan, String>>;
    fn jobs(&self) -> io::Result<Vec<Job>>;
    /// Writes a job down and starts the program that does it.
    fn begin(&self, work: Work) -> io::Result<u32>;
    fn log(&self, id: u32, offset: u64, over: bool) -> io::Result<(Vec<String>, u64)>;
    /// Versions of PHP that websites cannot use now.
    fn held(&self) -> io::Result<Vec<String>>;
    fn hold(&self, version: &str) -> io::Result<()>;
    fn release(&self, version: &str) -> io::Result<()>;
    fn releases(&self) -> Option<Releases>;
    fn can_update(&self) -> bool;
    fn profiles(&self) -> io::Result<BTreeMap<String, Profile>>;
    /// The path of the file.
    fn save_profile(&self, file: &str, profile: &Profile) -> io::Result<String>;
}

pub trait System {
    fn programs(&self) -> Arc<dyn Programs>;
}

impl System for system::Linux {
    fn programs(&self) -> Arc<dyn Programs> {
        Arc::new(Real)
    }
}

struct Real;

fn profile_folder() -> std::path::PathBuf {
    folder().join("profiles")
}

impl Programs for Real {
    fn installed(&self) -> io::Result<BTreeMap<String, String>> {
        packages::installed()
    }
    fn offered(&self) -> io::Result<BTreeSet<String>> {
        packages::offered()
    }
    fn needed(&self) -> io::Result<BTreeSet<String>> {
        packages::needed()
    }
    fn updates(&self) -> io::Result<Steps> {
        packages::updates()
    }
    fn describe(&self, names: &[String]) -> io::Result<Vec<Package>> {
        packages::describe(names)
    }
    fn plan(&self, change: &Change) -> io::Result<Result<Plan, String>> {
        packages::plan(change)
    }
    fn jobs(&self) -> io::Result<Vec<Job>> {
        Jobs::here().all()
    }

    fn begin(&self, work: Work) -> io::Result<u32> {
        let jobs = Jobs::here();
        let id = jobs.create(work)?;
        start(id).inspect_err(|e| {
            let _ = jobs.end(id, Err(format!("The program that does the work could not be started: {e}")));
        })?;
        Ok(id)
    }

    fn log(&self, id: u32, offset: u64, over: bool) -> io::Result<(Vec<String>, u64)> {
        Jobs::here().log(id, offset, over)
    }
    fn held(&self) -> io::Result<Vec<String>> {
        holds::all()
    }
    fn hold(&self, version: &str) -> io::Result<()> {
        holds::hold(version)
    }
    fn release(&self, version: &str) -> io::Result<()> {
        holds::release(version)
    }
    fn releases(&self) -> Option<Releases> {
        Releases::known()
    }
    fn can_update(&self) -> bool {
        panelkeel_software::release_address().is_some() && panelkeel_software::release_key().exists()
    }

    fn profiles(&self) -> io::Result<BTreeMap<String, Profile>> {
        let files = match std::fs::read_dir(profile_folder()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            files => files?,
        };
        let mut all = BTreeMap::new();
        for file in files.flatten() {
            let Some(name) = file.file_name().to_str().filter(|n| n.ends_with(".json")).map(str::to_owned) else {
                continue;
            };
            all.insert(name, serde_json::from_slice(&std::fs::read(file.path())?)?);
        }
        Ok(all)
    }

    fn save_profile(&self, file: &str, profile: &Profile) -> io::Result<String> {
        std::fs::create_dir_all(profile_folder())?;
        let path = profile_folder().join(file);
        put(&path, &serde_json::to_vec_pretty(profile)?)?;
        Ok(path.display().to_string())
    }
}

fn start(id: u32) -> io::Result<()> {
    if Path::new("/run/systemd/system").exists() {
        let unit = format!("panelkeel-software@{id}.service");
        return system::run("systemctl", ["start", "--no-block", &unit], None);
    }
    // Without systemd, as in the tests. It still outlives this program.
    let beside = std::env::current_exe()?.with_file_name("panelkeel-software");
    let mut child = Command::new("setsid")
        .arg("--wait")
        .arg(beside)
        .arg(id.to_string())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// When the panel updates itself, and the packages of the system. Nothing happens by itself
    /// until the administrator wants it, because an update can interrupt services.
    panel: Frequency,
    system: Frequency,
    tier: Tier,
    /// The job that a night started and whose end nobody has looked at.
    nightly: Option<u32>,
    /// By kind of work, the last night on which it began.
    nights: BTreeMap<String, String>,
}

fn answer(reply: Reply) -> Outcome {
    Ok(AnyReply::Software(reply))
}

const PACKAGES: &str = "ask the package manager";

fn checked(names: &[String]) -> Result<(), Failure> {
    if names.len() > MOST_NAMES {
        return reject(format!("Name at most {MOST_NAMES} packages at once."));
    }
    match names.iter().find(|n| !names::is_package(n)) {
        Some(bad) => reject(format!("“{}” is not the name of a package.", bad.escape_debug())),
        None => Ok(()),
    }
}

/// The versions whose service is among these packages.
fn services<'a>(names: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    let version = |n: &String| names::php_part(n).filter(|(_, part)| *part == "fpm").map(|(v, _)| v.to_owned());
    names.into_iter().filter_map(version).collect()
}

/// Such as "8.3": what the distribution's `php-fpm` stands for.
fn own_version(p: &dyn Programs) -> io::Result<Option<String>> {
    if let Some(only) = names::only_php() {
        return Ok(Some(only));
    }
    let all = p.describe(&["php-fpm".to_owned()])?;
    let word = |r: &String| r.split(' ').next().unwrap_or_default().to_owned();
    Ok(services(&all.iter().flat_map(|d| d.requires.iter().map(word)).collect::<Vec<_>>()).pop_first())
}

/// Parts of a version that are not extensions, or that this panel has no use for.
fn is_extension(part: &str) -> bool {
    // Every version comes with these two.
    !["opcache", "readline", "common", "fpm", "cli", "cgi", "dev", "phpdbg", "embed", "all-dev"].contains(&part)
        && !part.ends_with("-dbgsym")
        && !part.ends_with("-all-dev")
}

impl<S: system::System> Panel<S> {
    fn programs(&self) -> Arc<dyn Programs> {
        self.lock().system.programs()
    }

    pub(crate) fn run_software(&self, caller: &Caller, op: Op) -> Outcome {
        let op = AnyOp::Software(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        caller.need("all")?;
        let AnyOp::Software(op) = op else { return Err(Failure::AccessDenied) };
        let programs = self.programs();
        let p = &*programs;
        match op {
            Op::Php => answer(Reply::Php(self.php_overview(p)?)),
            Op::Packages { state } => {
                let installed = p.installed().map_err(internal(PACKAGES))?;
                let names: Vec<String> = match state {
                    Filter::Installed => installed.into_keys().collect(),
                    Filter::Updatable => p.updates().map_err(internal(PACKAGES))?.upgrade.into_iter().collect(),
                    Filter::Any | Filter::NotInstalled => {
                        let mut all = p.offered().map_err(internal(PACKAGES))?;
                        if state == Filter::Any {
                            all.extend(installed.into_keys());
                        } else {
                            all.retain(|n| !installed.contains_key(n));
                        }
                        all.into_iter().collect()
                    }
                };
                answer(Reply::Packages(names))
            }
            Op::Describe { packages } => {
                checked(&packages)?;
                answer(Reply::Details(p.describe(&packages).map_err(internal(PACKAGES))?))
            }
            Op::Plan(change) => answer(Reply::Plan(self.look_ahead(p, &change)?.0)),
            Op::Start(work) => self.start_work(p, work).map(|(id, new)| {
                AnyReply::Software(Reply::Started { id, new, log: Jobs::here().log_path(id).display().to_string() })
            }),
            Op::Job { id } => {
                let job = all_jobs(p)?.into_iter().find(|j| j.id == id);
                answer(Reply::Job(job.ok_or_else(|| no_job(id))?))
            }
            Op::Jobs => answer(Reply::Jobs(all_jobs(p)?)),
            Op::Log { id, offset } => {
                // First, so that nothing is written after the text that we read.
                let job = all_jobs(p)?.into_iter().find(|j| j.id == id).ok_or_else(|| no_job(id))?;
                let active = job.is_active();
                let (lines, offset) = p.log(id, offset, !active).map_err(internal("read the log of the job"))?;
                answer(Reply::Log { lines, offset, active })
            }
            Op::Versions => answer(Reply::Versions(p.installed().map_err(internal(PACKAGES))?)),
            Op::Missing => {
                let (installed, offered) = (p.installed(), p.offered());
                let (installed, offered) =
                    (installed.map_err(internal(PACKAGES))?, offered.map_err(internal(PACKAGES))?);
                let mut needed = p.needed().map_err(internal(PACKAGES))?;
                // The panel itself comes from us, and a name that no source knows cannot be installed.
                needed.retain(|n| !installed.contains_key(n) && offered.contains(n));
                answer(Reply::Packages(needed.into_iter().collect()))
            }
            Op::Panel => answer(Reply::Panel(self.panel_status(p))),
            Op::SetPreferences { panel, system, tier } => {
                self.lock().save(|s| {
                    let s = &mut s.software;
                    s.panel = panel.unwrap_or(s.panel);
                    s.system = system.unwrap_or(s.system);
                    s.tier = tier.unwrap_or(s.tier);
                })?;
                answer(Reply::Done)
            }
            Op::Profiles => {
                let all = p.profiles().map_err(internal("read the profiles"))?;
                answer(Reply::Profiles { folder: profile_folder().display().to_string(), all })
            }
            Op::SaveProfile { file, profile, overwrite } => save_profile(p, &file, &profile, overwrite),
        }
    }

    fn panel_status(&self, p: &dyn Programs) -> Status {
        let s = self.lock().store.state.software.clone();
        let known = p.releases();
        Status {
            version: store::VERSION.into(),
            tier: s.tier,
            panel: s.panel,
            system: s.system,
            can_update: p.can_update(),
            newest: known.as_ref().and_then(|k| k.of(s.tier)).map(|r| r.version.clone()),
            looked: known.map(|k| k.looked),
        }
    }

    fn php_overview(&self, p: &dyn Programs) -> Result<Vec<Php>, Failure> {
        let installed = p.installed().map_err(internal(PACKAGES))?;
        let offered = p.offered().map_err(internal(PACKAGES))?;
        let needed = p.needed().map_err(internal(PACKAGES))?;
        let own = own_version(p).map_err(internal(PACKAGES))?;
        let (default, used) = {
            let inner = self.lock();
            (web::version_of(&inner, None), web::versions_in_use(&inner))
        };
        let here = services(installed.keys());
        let there = services(&offered);
        let mut versions: BTreeSet<String> = here.union(&there).cloned().collect();
        versions.extend(names::from_the_source().iter().map(|v| v.to_string()));
        let part = |n: &String| names::php_part(n).is_some_and(|(v, part)| versions.contains(v) && is_extension(part));
        let extensions: BTreeSet<&String> = offered.iter().chain(installed.keys()).filter(|n| part(n)).collect();
        let extensions: Vec<String> = extensions.into_iter().cloned().collect();
        let mut by_version: BTreeMap<String, Vec<Extension>> = BTreeMap::new();
        for d in p.describe(&extensions).map_err(internal(PACKAGES))? {
            let Some((version, name)) = names::php_part(&d.name) else { continue };
            let common = own.as_deref() == Some(version) && needed.contains(&format!("php-{name}"));
            by_version.entry(version.into()).or_default().push(Extension {
                name: name.into(),
                installed: d.installed.is_some(),
                fixed: common || needed.contains(&d.name),
                about: d.about,
                package: d.name.clone(),
            });
        }
        let row = |version: String| Php {
            installed: here.contains(&version),
            default: default.as_ref() == Some(&version),
            fixed: own.as_ref() == Some(&version),
            websites: used.get(&version).copied().unwrap_or(0),
            new_source: !here.contains(&version) && !there.contains(&version),
            extensions: by_version.remove(&version).unwrap_or_default(),
            version,
        };
        Ok(versions.into_iter().map(row).collect())
    }

    /// What a change would do, and the versions of PHP that come and go with it.
    fn look_ahead(&self, p: &dyn Programs, change: &Change) -> Result<(Plan, BTreeSet<String>), Failure> {
        let all: Vec<String> =
            [&change.install, &change.remove, &change.upgrade].into_iter().flatten().cloned().collect();
        checked(&all)?;
        if all.is_empty() {
            return reject("Name at least one package.");
        }
        if let Some(n) = change.install.iter().find(|n| change.remove.contains(n)) {
            return reject(format!("“{n}” cannot be installed and removed at once."));
        }
        let offered = p.offered().map_err(internal(PACKAGES))?;
        let from_the_source = |n: &String| {
            !offered.contains(n)
                && names::php_part(n).is_some_and(|(v, _)| {
                    names::from_the_source().contains(&v) && !offered.contains(&names::php_name(v, "fpm"))
                })
        };
        // Their source comes with the first of them, so the package manager cannot say anything yet.
        let (later, known): (Vec<_>, Vec<_>) = change.install.iter().cloned().partition(from_the_source);
        let mut plan = if known.is_empty() && change.remove.is_empty() && change.upgrade.is_empty() {
            Plan::default()
        } else {
            let known = Change { install: known, ..change.clone() };
            p.plan(&known).map_err(internal(PACKAGES))?.map_err(Failure::Rejected)?
        };
        let new = services(plan.install.iter().chain(&later));
        if let Some(n) = later.iter().find(|n| names::php_part(n).is_some_and(|(v, _)| !new.contains(v))) {
            let (version, _) = names::php_part(n).unwrap_or_default();
            return reject(format!(
                "“{n}” belongs to PHP {version}, which is not installed. Install “{}” with it.",
                names::php_name(version, "fpm")
            ));
        }
        if !later.is_empty() {
            plan.notes.push("The source packages.sury.org is added first. It offers more versions of PHP.".into());
            plan.install.extend(later);
            plan.install.sort();
        }
        let gone = services(&plan.remove);
        let inner = self.lock();
        for version in &gone {
            may_go(&inner, version)?;
        }
        Ok((plan, new.union(&gone).cloned().collect()))
    }

    /// The number of the job, and whether it is a new one.
    fn start_work(&self, p: &dyn Programs, work: Work) -> Result<(u32, bool), Failure> {
        let _one: MutexGuard<()> = self.software.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = all_jobs(p)?.iter().find(|j| j.is_active()) {
            if active.work == work && work.is_about_the_panel() {
                return Ok((active.id, false));
            }
            return reject(format!("Job {} is not finished yet. Only one can run at a time.", active.id));
        }
        let state = self.lock().store.state.software.clone();
        let mut held = BTreeSet::new();
        match &work {
            Work::Change(change) => {
                let (plan, versions) = self.look_ahead(p, change)?;
                // After an interruption, a package can count as installed that is not completely set up.
                // Every job begins with completing those.
                let clean = all_jobs(p)?.first().is_none_or(|j| j.ok == Some(true));
                if clean && plan.install.is_empty() && plan.remove.is_empty() && plan.upgrade.is_empty() {
                    return reject("There is nothing to do: the server has it like this already.");
                }
                held = versions;
            }
            Work::Upgrade { .. } if state.system == Frequency::Never => {
                return reject("Updates of the system are switched off. Change that in the update preferences first.");
            }
            Work::UpdatePanel { .. } if state.panel == Frequency::Never => {
                return reject("Updates of the panel are switched off. Change that in the update preferences first.");
            }
            Work::Look { .. } | Work::UpdatePanel { .. } if !p.can_update() => {
                return reject(
                    "This build of the panel does not know an address for new versions. Update it on the command line: panelkeel update FILE",
                );
            }
            _ => {}
        }
        let begin = || {
            // Nobody can choose a version between this look and the marks.
            let inner = self.lock();
            for version in &held {
                if web::versions_in_use(&inner).contains_key(version) {
                    may_go(&inner, version)?;
                }
                p.hold(version).map_err(internal("prepare the job"))?;
            }
            drop(inner);
            p.begin(work).map_err(internal("start the job"))
        };
        begin().map(|id| (id, true)).inspect_err(|_| {
            for version in &held {
                let _ = p.release(version);
            }
        })
    }

    /// Follows jobs to their end, and starts the nightly ones. Says whether the next turn should come soon.
    pub fn tend_software(&self) -> bool {
        let programs = self.programs();
        let p = &*programs;
        let one = self.software.lock().unwrap_or_else(|e| e.into_inner());
        let jobs = match p.jobs() {
            Ok(jobs) => jobs,
            Err(e) => {
                panelkeel_log::error!("the jobs on programs could not be read: {e}");
                return false;
            }
        };
        if jobs.iter().any(Job::is_active) {
            return true;
        }
        let held = p.held().unwrap_or_default();
        if !held.is_empty() {
            // Otherwise a new version would become the one of all websites without a choice.
            self.keep_php_default();
            for version in &held {
                if let Err(e) = p.release(version) {
                    panelkeel_log::error!("PHP {version} cannot be used by websites yet: {e}");
                }
            }
            self.refresh_websites();
        }
        drop(one);
        let state = self.lock().store.state.software.clone();
        if let Some(id) = state.nightly {
            if let Some(job) = jobs.iter().find(|j| j.id == id && j.ok == Some(false)) {
                let what = if job.work.is_about_the_panel() { "the panel" } else { "the system's packages" };
                let text = format!("{}\nThe panel shows the log of job {id} under “Updates”.", job.message);
                self.tell(&Notice::software(&format!("The nightly update of {what} failed"), text));
            }
            let _ = self.lock().save(|s| s.software.nightly = None);
            return false;
        }
        self.start_nightly(p, &state, chrono::Local::now().naive_local());
        false
    }

    fn start_nightly(&self, p: &dyn Programs, state: &State, time: chrono::NaiveDateTime) {
        use chrono::Timelike;
        let start = night_minute(&self.lock().store.state.verify_secret);
        let minute = time.hour() * 60 + time.minute();
        // An hour, because another job can be in the way.
        if !(start..start + 60).contains(&minute) {
            return;
        }
        let today = time.date().to_string();
        let system = (state.system, "system", Work::Upgrade { only_ours: false, kernel: false });
        let panel = (state.panel, "panel", Work::UpdatePanel { tier: state.tier });
        for (when, name, work) in [system, panel] {
            if when != Frequency::Daily || state.nights.get(name) == Some(&today) {
                continue;
            }
            if name == "panel" && !p.can_update() {
                continue;
            }
            let started = self.start_work(p, work);
            let id = started.as_ref().ok().map(|(id, _)| *id);
            if let Err(e) = started {
                panelkeel_log::error!("the nightly update ({name}) did not start: {e:?}");
            }
            let saved = self.lock().save(|s| {
                s.software.nights.insert(name.into(), today);
                s.software.nightly = id;
            });
            if let Err(e) = saved {
                panelkeel_log::error!("the start of the nightly update could not be saved: {e:?}");
            }
            // The other one follows when this one has ended.
            return;
        }
    }
}

/// Between 1 and 5 at night. Every server has its own minute, so that not all of them ask at once.
fn night_minute(secret: &str) -> u32 {
    let hash = Sha256::digest(format!("night/{secret}"));
    60 + u32::from(u16::from_be_bytes([hash[0], hash[1]])) % 180
}

fn no_job(id: u32) -> Failure {
    Failure::Rejected(format!("There is no job {id}. The panel keeps only the last ones."))
}

/// Newest first. One is over when websites can use what it brought.
fn all_jobs(p: &dyn Programs) -> Result<Vec<Job>, Failure> {
    let held = !p.held().map_err(internal("read the jobs"))?.is_empty();
    let mut all = p.jobs().map_err(internal("read the jobs"))?;
    if held && let Some(last) = all.first_mut() {
        (last.ok, last.ended) = (None, None);
        last.message.clear();
    }
    Ok(all)
}

/// Whether the server can do without this version of PHP.
fn may_go<S: system::System>(p: &Inner<S>, version: &str) -> Result<(), Failure> {
    if web::version_of(p, None).as_deref() == Some(version) {
        return reject(format!("PHP {version} is the default version. Choose another default first."));
    }
    match web::versions_in_use(p).get(version) {
        Some(n) => reject(format!(
            "PHP {version} is still used by {n} {}. Give them another version first.",
            if *n == 1 { "website" } else { "websites" }
        )),
        None => Ok(()),
    }
}

fn save_profile(p: &dyn Programs, file: &str, profile: &Profile, overwrite: bool) -> Outcome {
    let name = file.strip_suffix(".json").unwrap_or(file);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if !(1..=100).contains(&name.len()) || !name.bytes().all(plain) || name.starts_with(['.', '-']) {
        return reject("The name of the file has 1 to 100 letters, digits, dots, hyphens and underscores.");
    }
    if profile.name.trim().is_empty() || profile.pkgs.is_empty() {
        return reject("A profile needs a name and at least one package.");
    }
    if profile.pkgs.len() > MOST_NAMES || profile.tags.len() > 50 {
        return reject(format!("A profile has at most {MOST_NAMES} packages and 50 tags."));
    }
    let texts = [&profile.name, &profile.desc, &profile.version].into_iter().chain(&profile.tags).chain(&profile.pkgs);
    if texts.into_iter().any(|t| t.len() > 1000 || t.contains(char::is_control)) {
        return reject("The texts of a profile have at most 1000 bytes and no control characters.");
    }
    let file = format!("{name}.json");
    let exists = p.profiles().map_err(internal("read the profiles"))?.contains_key(&file);
    if exists && !overwrite {
        return answer(Reply::Saved { path: profile_folder().join(&file).display().to_string(), already: true });
    }
    let path = p.save_profile(&file, profile).map_err(internal("save the profile"))?;
    answer(Reply::Saved { path, already: false })
}
