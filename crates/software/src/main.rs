//! `panelkeel-software N` does the job N and writes down how it ended.

use panelkeel_places::here;
use panelkeel_proto::software::{Change, Tier, Work};
use panelkeel_software::jobs::{Jobs, put};
use panelkeel_software::packages::{self, ENVIRONMENT};
use panelkeel_software::{Releases, folder, holds, is_newer, names, release_address, release_key, share};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

fn main() -> ExitCode {
    panelkeel_log::init("software");
    if !rustix::process::geteuid().is_root() {
        eprintln!("this program must run as root");
        return ExitCode::FAILURE;
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let Some(id) = std::env::args().nth(1).and_then(|n| n.parse().ok()) else {
        eprintln!("the panel starts this program with the number of a job");
        return ExitCode::from(2);
    };
    match job(id) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            panelkeel_log::error!("job {id} could not begin or end: {e}");
            ExitCode::FAILURE
        }
    }
}

fn job(id: u32) -> io::Result<bool> {
    let jobs = Jobs::here();
    let (work, _mine) = jobs.take(id)?;
    let mut log = Log(OpenOptions::new().append(true).create(true).open(jobs.log_path(id))?);
    // From now on, a job without an owner counts as interrupted.
    log.say("Begins");
    panelkeel_log::info!("job {id} begins: {work:?}");
    let result = log.work(&work).map_err(|e| {
        // The last line of the log says the same.
        log.say(&format!("Failed: {e}"));
        e.to_string()
    });
    match &result {
        Ok(_) => panelkeel_log::info!("job {id} is done"),
        Err(e) => panelkeel_log::warn!("job {id} failed: {e}"),
    }
    let ok = result.is_ok();
    jobs.end(id, result)?;
    Ok(ok)
}

fn failed<T>(why: impl Into<String>) -> io::Result<T> {
    Err(io::Error::other(why.into()))
}

/// Everything that happens is written to the job's log, which only root can read.
struct Log(File);

impl Log {
    fn say(&mut self, text: &str) {
        let _ = writeln!(self.0, "== {text}");
    }

    fn run(&mut self, program: &str, args: &[&str]) -> io::Result<bool> {
        let status = Command::new(program)
            .args(args)
            .envs(ENVIRONMENT)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(self.0.try_clone()?)
            .stderr(self.0.try_clone()?)
            .status()?;
        Ok(status.success())
    }

    fn must(&mut self, program: &str, args: &[&str], or: &str) -> io::Result<()> {
        if self.run(program, args)? { Ok(()) } else { failed(or) }
    }

    fn script(&mut self, name: &str, args: &[&str]) -> io::Result<()> {
        let path = share().join("deploy").join(name);
        let all = [&["-eu", path.to_str().unwrap_or_default()], args].concat();
        self.must("sh", &all, &format!("The step {name} failed. The log says why."))
    }

    /// apt or dnf.
    fn manager(&mut self, args: &[&str]) -> io::Result<bool> {
        let (program, options) = packages::manager();
        self.run(program, &[options, args].concat())
    }

    /// The note for the administrator, if there is one.
    fn work(&mut self, work: &Work) -> io::Result<String> {
        match work {
            Work::Change(change) => {
                self.finish_what_was_interrupted()?;
                self.change(change)
            }
            Work::Upgrade { only_ours, kernel } => {
                self.finish_what_was_interrupted()?;
                self.upgrade(*only_ours, *kernel)
            }
            Work::Refresh => self.refresh().map(|()| String::new()),
            Work::Repair => {
                self.finish_what_was_interrupted()?;
                self.say("Deleting the lists of packages");
                if here().is_red_hat() {
                    self.must("dnf", &["clean", "all"], "The lists of packages could not be deleted.")?;
                    self.refresh()?;
                    self.must(
                        "dnf",
                        &["-C", "check"],
                        "Some packages miss parts or do not fit together. The log says which.",
                    )?;
                    return Ok(String::new());
                }
                for args in [&["clean"][..], &["distclean"]] {
                    // The second is new, and older versions do not know it.
                    let _ = self.manager(args)?;
                }
                if !self.manager(&["-f", "install"])? {
                    return failed("Packages with missing parts could not be completed. The log says why.");
                }
                self.refresh().map(|()| String::new())
            }
            Work::Look { tier } => {
                let found = self.look()?;
                Ok(match found.of(*tier) {
                    Some(r) => format!("The newest version is {}.", r.version),
                    None => "There is no version of this kind yet.".into(),
                })
            }
            Work::UpdatePanel { tier } => self.update_panel(*tier),
            Work::RepairPanel => {
                self.say("Putting the panel's files and settings back");
                self.must("panelkeel", &["repair"], "The panel could not be repaired. The log says why.")?;
                Ok(String::new())
            }
        }
    }

    fn finish_what_was_interrupted(&mut self) -> io::Result<()> {
        // dnf has no such state: a package is there or not.
        if here().is_red_hat() {
            return Ok(());
        }
        let options = ["--force-confdef", "--force-confold", "--configure", "-a"];
        self.must("dpkg", &options, "An earlier change of packages could not be finished. The log says why.")
    }

    fn refresh(&mut self) -> io::Result<()> {
        self.say("Reading the lists of packages");
        // Without this option, apt says that all is well even if nothing could be read.
        let args: &[&str] = if here().is_red_hat() {
            &["--setopt=*.skip_if_unavailable=False", "--refresh", "makecache"]
        } else {
            &["-o", "APT::Update::Error-Mode=any", "update"]
        };
        if self.manager(args)? {
            return Ok(());
        }
        failed("Not every list of packages could be read. The log says which one.")
    }

    fn change(&mut self, change: &Change) -> io::Result<String> {
        let all = || change.install.iter().chain(&change.remove).chain(&change.upgrade);
        if let Some(bad) = all().find(|n| !names::is_package(n)) {
            return failed(format!("“{}” is not the name of a package.", bad.escape_debug()));
        }
        // An old list is no reason to stop: apt says itself if a package is gone.
        let fresh = self.refresh().is_ok();
        let versions: BTreeSet<&str> = change
            .install
            .iter()
            .filter_map(|n| names::php_part(n))
            .filter(|(_, p)| *p == "fpm")
            .map(|(v, _)| v)
            .collect();
        if !versions.is_empty() {
            let offered = packages::offered()?;
            if versions.iter().any(|v| !offered.contains(&names::php_name(v, "fpm"))) {
                self.say("Adding the source of more PHP versions");
                self.script("php/source.sh", &[])?;
            }
        }
        let known = packages::installed()?;
        let new: Vec<&str> = versions.into_iter().filter(|v| !known.contains_key(&names::php_name(v, "fpm"))).collect();
        let change = packages::complete(change, &known);
        // After the lists were read, so this can be another answer than the panel's screen gave.
        let plan = packages::plan(&change)?.map_err(io::Error::other)?;
        for (what, list) in [("Installs", &plan.install), ("Updates", &plan.upgrade), ("Removes", &plan.remove)] {
            if !list.is_empty() {
                self.say(&format!("{what} {}", list.join(" ")));
            }
        }
        // The broker prepared the websites for the versions that it saw coming and going.
        let services = plan.install.iter().chain(&plan.remove).filter_map(|n| names::php_part(n));
        if let Some((v, _)) = services.filter(|(_, part)| *part == "fpm").find(|(v, _)| !holds::is_held(v)) {
            return failed(format!("This would also install or remove PHP {v}, so nothing was changed."));
        }
        if plan.install.is_empty() && plan.upgrade.is_empty() && plan.remove.is_empty() {
            return Ok("There was nothing to do.".into());
        }
        if !new.is_empty() {
            self.script("php/pool.sh", &new)?;
        }
        let result = self.with_marks(&plan.upgrade, |log| {
            for call in packages::calls(&change) {
                let args: Vec<&str> = call.iter().map(String::as_str).collect();
                if !log.manager(&args)? {
                    return failed("The packages could not be changed. The log says why.");
                }
            }
            Ok(())
        });
        self.php_follows(&new, &plan.remove)?;
        result?;
        Ok(if fresh { String::new() } else { "Not every list of packages could be read before.".into() })
    }

    /// apt takes whatever is named to it as wanted by a person, and would never offer to remove it again.
    fn with_marks(&mut self, named: &[String], work: impl FnOnce(&mut Self) -> io::Result<()>) -> io::Result<()> {
        if here().is_red_hat() {
            return work(self);
        }
        let out = Command::new("apt-mark").arg("showauto").envs(ENVIRONMENT).stdin(Stdio::null()).output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let before: BTreeSet<&str> = text.lines().map(|l| l.split(':').next().unwrap_or(l)).collect();
        let result = work(self);
        let again: Vec<&str> = named.iter().map(String::as_str).filter(|n| before.contains(n)).collect();
        if !again.is_empty() {
            self.run("apt-mark", &[&["auto", "--"], &again[..]].concat())?;
        }
        result
    }

    /// What the packages of PHP do not know about this server. Also after an error, when some are there.
    fn php_follows(&mut self, new: &[&str], removed: &[String]) -> io::Result<()> {
        let systemd = Path::new("/run/systemd/system").exists();
        for version in new.iter().filter(|v| Path::new(&format!("/usr/sbin/php-fpm{v}")).exists()) {
            self.script("php/pool.sh", &[version])?;
            // It would send every website to one shared PHP.
            let conf = format!("php{version}-fpm");
            if Path::new(&format!("/etc/apache2/conf-enabled/{conf}.conf")).exists() {
                self.must("a2disconf", &["-q", &conf], "The web server's settings for PHP could not be switched off.")?;
                self.must("apache2ctl", &["-k", "graceful"], "The web server could not read its settings again.")?;
            }
            if systemd {
                self.must(
                    "systemctl",
                    &["enable", "-q", "--now", &conf],
                    "The new PHP does not start. The log says why.",
                )?;
            }
        }
        for name in removed {
            let Some((version, "fpm")) = names::php_part(name) else { continue };
            // Their users may be gone when the version comes back, and then it would not start.
            for file in fs::read_dir(format!("/etc/php/{version}/fpm/pool.d")).into_iter().flatten().flatten() {
                if file.file_name().to_string_lossy().starts_with("panelkeel-") {
                    fs::remove_file(file.path())?;
                }
            }
        }
        Ok(())
    }

    fn upgrade(&mut self, only_ours: bool, kernel: bool) -> io::Result<String> {
        self.refresh()?;
        let found = packages::updates()?;
        packages::allowed(&found, &Change::default())?.map_err(io::Error::other)?;
        let ours = if only_ours { Some(packages::ours(&packages::installed()?)?) } else { None };
        let mut wanted: Vec<String> = found.upgrade.into_iter().collect();
        wanted.retain(|n| ours.as_ref().is_none_or(|o| o.contains(n)));
        let all = wanted.len();
        if !kernel {
            wanted.retain(|n| !packages::is_kernel(n));
        }
        let left = all - wanted.len();
        let note = if left > 0 { "The kernel was not updated.".into() } else { String::new() };
        if wanted.is_empty() {
            return Ok(format!("Everything is up to date. {note}").trim().into());
        }
        let change = Change { upgrade: wanted, ..Change::default() };
        let plan = packages::plan(&change)?.map_err(io::Error::other)?;
        if !plan.remove.is_empty() {
            return failed(format!(
                "An update would remove {}. Do this on the server's command line.",
                plan.remove.join(", ")
            ));
        }
        self.say(&format!("Updates {}", plan.upgrade.join(" ")));
        self.with_marks(&plan.upgrade, |log| {
            let calls = packages::calls(&change);
            let args: Vec<&str> = calls[0].iter().map(String::as_str).collect();
            if log.manager(&args)? { Ok(()) } else { failed("Not every package could be updated. The log says why.") }
        })?;
        Ok(format!("Updated packages: {}. {note}", plan.upgrade.len()).trim().into())
    }

    fn fetch(&mut self, address: &str, to: &Path, most: &str) -> io::Result<()> {
        let to = to.to_str().unwrap_or_default();
        let args = ["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "2", "--connect-timeout", "30"];
        let more = ["--max-time", "1800", "--max-filesize", most, "-o", to, "--", address];
        self.must("curl", &[&args[..], &more].concat(), &format!("{address} could not be fetched."))
    }

    /// Fails unless the file has our signature.
    fn verify(&mut self, file: &Path) -> io::Result<()> {
        let key = release_key();
        let signature = PathBuf::from(format!("{}.sig", file.display()));
        let (key, file, signature) = (key.to_string_lossy(), file.to_string_lossy(), signature.to_string_lossy());
        let args = ["pkeyutl", "-verify", "-pubin", "-inkey", &key, "-rawin", "-in", &file, "-sigfile", &signature];
        self.must("openssl", &args, "The signature does not fit. The file is damaged or not from us.")
    }

    fn look(&mut self) -> io::Result<Releases> {
        let Some(address) = release_address().filter(|_| release_key().exists()) else {
            return failed("This panel was built without an address for new versions, or without a key to check them.");
        };
        let work = Folder::new()?;
        let list = work.0.join("releases.json");
        self.say("Asking for new versions");
        self.fetch(&format!("{address}/releases.json"), &list, "1000000")?;
        self.fetch(&format!("{address}/releases.json.sig"), &work.0.join("releases.json.sig"), "10000")?;
        self.verify(&list)?;
        let mut found: Releases = serde_json::from_slice(&fs::read(&list)?)?;
        if Releases::known().is_some_and(|k| k.written > found.written) {
            return failed("The list of versions is older than the one from the last look, so it was not used.");
        }
        found.looked =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        put(&folder().join("releases.json"), &serde_json::to_vec(&found)?)?;
        Ok(found)
    }

    fn update_panel(&mut self, tier: Tier) -> io::Result<String> {
        let found = self.look()?;
        let Some(release) = found.of(tier) else { return failed("There is no version of this kind yet.") };
        let now = Command::new("panelkeel").arg("version").envs(ENVIRONMENT).stdin(Stdio::null()).output()?;
        let now = String::from_utf8_lossy(&now.stdout).trim().to_owned();
        if !is_newer(&release.version, &now) {
            return Ok(format!("Version {now} is the newest."));
        }
        // The files for the two kinds of packages have other names for the same processor.
        let (program, arg) = if here().is_red_hat() { ("uname", "-m") } else { ("dpkg", "--print-architecture") };
        let processor = Command::new(program).arg(arg).envs(ENVIRONMENT).output()?;
        let processor = String::from_utf8_lossy(&processor.stdout).trim().to_owned();
        let Some(file) = release.files.get(&processor) else {
            return failed(format!("Version {} is not there for {processor}.", release.version));
        };
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        if !file.name.bytes().all(plain) || !file.name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return failed("The list of versions names a file in a way that the panel does not accept.");
        }
        let address = release_address().unwrap_or_default();
        let work = Folder::new()?;
        let new = work.0.join(&file.name);
        self.say(&format!("Fetching version {}", release.version));
        self.fetch(&format!("{address}/{}", file.name), &new, "500000000")?;
        self.fetch(&format!("{address}/{}.sig", file.name), &work.0.join(format!("{}.sig", file.name)), "10000")?;
        let sum = Command::new("sha256sum").arg("--").arg(&new).envs(ENVIRONMENT).output()?;
        if String::from_utf8_lossy(&sum.stdout).split(' ').next() != Some(file.sha256.as_str()) {
            return failed("The file is not the one that the list of versions names.");
        }
        self.say(&format!("Updating from {now} to {}. The panel is away for a moment", release.version));
        // Checks the signature again, and puts the old version back if the new one does not start.
        self.must(
            "panelkeel",
            &["update", new.to_str().unwrap_or_default()],
            "The update was undone. The log says why.",
        )?;
        Ok(format!("The panel has version {} now.", release.version))
    }
}

/// Away when the work ends.
struct Folder(PathBuf);

impl Folder {
    fn new() -> io::Result<Self> {
        let place = folder().join("download");
        // Left by a job that was interrupted. Only one runs at a time.
        let _ = fs::remove_dir_all(&place);
        fs::create_dir(&place)?;
        Ok(Self(place))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
