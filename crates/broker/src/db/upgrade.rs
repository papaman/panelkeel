//! Newer versions of this machine's database server. The work is done by
//! `files/database-upgrade.sh` in a service of its own, which has a network.

use super::servers::LOCAL;
use crate::system::run as program;
use crate::{Inner, internal, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::db::{Progress, Reply};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Long-term versions that MariaDB's own packages have. Others end after a few months.
const VERSIONS: &[&str] = &["10.11", "11.4", "11.8", "12.3"];
/// Systems that both the panel and those packages support.
const SYSTEMS: &[(&str, &str)] = &[("ubuntu", "noble"), ("debian", "bookworm")];
const UNIT: &str = "panelkeel-database-upgrade.service";
/// Documented as the beginning of the names.
const PREFIX: &str = "mysql_upgrade.";
const MOST_LOG: usize = 1 << 19;

#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub progress: Progress,
    pub log: String,
    pub errors: String,
}

fn numbers(version: &str) -> Option<(u32, u32)> {
    let (major, minor) = version.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn series(version: &str) -> String {
    version.splitn(3, '.').take(2).collect::<Vec<_>>().join(".")
}

/// The installed version and the newer ones for this system.
fn offered(installed: &str, (name, release): (&str, &str)) -> Vec<String> {
    let known = SYSTEMS.contains(&(name, release));
    let newer = VERSIONS.iter().filter(|v| known && numbers(v) > numbers(installed));
    std::iter::once(installed.to_owned()).chain(newer.map(ToString::to_string)).collect()
}

fn is_id(id: &str) -> bool {
    let rest = id.strip_prefix(PREFIX).unwrap_or_default();
    rest.len() == 15 && rest.bytes().enumerate().all(|(n, c)| if n == 8 { c == b'-' } else { c.is_ascii_digit() })
}

impl<S: system::System> Inner<S> {
    fn installed(&mut self) -> Result<String, Failure> {
        let found = self.at_server(LOCAL, |p| p.system.db_server());
        let (version, _) = found
            .map_err(internal("read the record of the server"))?
            .map_err(super::failed("ask this machine's database server"))?;
        Ok(series(&version))
    }

    pub(super) fn database_versions(&mut self) -> Result<Reply, Failure> {
        let installed = self.installed()?;
        let (name, release) = self.system.db_far().system().map_err(internal("read the name of the system"))?;
        Ok(Reply::Versions { versions: offered(&installed, (&name, &release)), last: self.db().last_upgrade.clone() })
    }

    pub(super) fn upgrade_runs(&self) -> bool {
        let last = self.db().last_upgrade.as_ref();
        last.and_then(|id| self.system.db_far().upgrade(id).ok().flatten())
            .is_some_and(|f| f.progress == Progress::Running)
    }

    pub(super) fn start_upgrade(&mut self, version: Option<String>) -> Result<Reply, Failure> {
        if self.upgrade_runs() {
            return reject("An upgrade or a check of the database server is running already.");
        }
        if panelkeel_places::here().is_red_hat() {
            return reject("The panel can check and change the database server's version only on Debian and Ubuntu.");
        }
        let Reply::Versions { versions, .. } = self.database_versions()? else { return Err(Failure::AccessDenied) };
        let installed = versions[0].clone();
        if let Some(v) = &version {
            if numbers(v).is_none() {
                return reject("Name a version with one decimal, such as 11.8.");
            }
            if numbers(v) < numbers(&installed) {
                return reject(format!("MariaDB cannot go back from {installed} to {v}."));
            }
            if !versions.contains(v) {
                return reject(format!("The version {} is not one of those on offer.", v.escape_debug()));
            }
        }
        // Undocumented: the check has no version to look at. This one looks at the newest.
        let target = version.as_ref().or(versions.last()).filter(|v| **v != installed);
        let task = format!(
            "{}\n{}",
            if version.is_some() { "upgrade" } else { "check" },
            target.map_or("installed", String::as_str)
        );
        let id = format!("{PREFIX}{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
        let before = self.db().last_upgrade.clone();
        self.save_db(|s| s.last_upgrade = Some(id.clone())).map_err(internal("save the upgrade"))?;
        let far = self.system.db_far();
        match far.start_upgrade(&id, &task) {
            Ok(pid) => Ok(Reply::UpgradeStarted { id, pid }),
            Err(e) => {
                self.save_db(|s| s.last_upgrade = before).map_err(internal("save the upgrade"))?;
                Err(internal("start the upgrade")(e))
            }
        }
    }

    pub(super) fn upgrade_status(&self, id: &str) -> Result<Reply, Failure> {
        let found = if is_id(id) {
            self.system.db_far().upgrade(id).map_err(internal("read the log of the upgrade"))?
        } else {
            None
        };
        match found {
            Some(Found { progress, log, errors }) => Ok(Reply::Upgrade { progress, log, errors }),
            None => reject("There is no upgrade with this name."),
        }
    }
}

/// There while the server is replaced. Whatever would be changed then could be lost.
pub(super) fn is_busy() -> bool {
    Path::new("/run/panelkeel-database-upgrade").exists()
}

fn folder() -> PathBuf {
    std::env::var_os("PANELKEEL_DB_UPGRADE").map_or("/var/lib/panelkeel/database-upgrade".into(), PathBuf::from)
}

fn is_running() -> bool {
    let out = Command::new("systemctl").args(["is-active", UNIT]).env_clear().env("PATH", "/usr/bin:/bin").output();
    // A service that runs once is “activating” all the time.
    out.is_ok_and(|o| ["active", "activating"].contains(&String::from_utf8_lossy(&o.stdout).trim()))
}

pub(super) fn start(id: &str, task: &str) -> io::Result<u32> {
    if !Path::new("/run/systemd/system").exists() {
        return Err(io::Error::other("this needs systemd"));
    }
    let own = folder().join(id);
    DirBuilder::new().recursive(true).mode(0o700).create(&own)?;
    let request = folder().join("request");
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&request)?;
    writeln!(file, "{id}\n{task}")?;
    drop(file);
    if let Err(e) = program("systemctl", ["start", "--no-block", UNIT], None) {
        let _ = fs::remove_file(&request);
        return Err(e);
    }
    for _ in 0..100 {
        if let Some(pid) = fs::read_to_string(own.join("pid")).ok().and_then(|t| t.trim().parse().ok()) {
            return Ok(pid);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(&request);
    Err(io::Error::other("the service did not begin"))
}

pub(super) fn read(id: &str) -> io::Result<Option<Found>> {
    let own = folder().join(id);
    if !own.is_dir() {
        return Ok(None);
    }
    let text = |name: &str| -> io::Result<String> {
        let bytes = match fs::read(own.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
            bytes => bytes?,
        };
        // The end tells how it went.
        Ok(String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(MOST_LOG)..]).into_owned())
    };
    // Before the state, because it can end in between.
    let running = is_running();
    let progress = match text("state")?.trim() {
        "success" => Progress::Done,
        "" if running => Progress::Running,
        _ => Progress::Failed,
    };
    let mut errors = text("errors")?;
    if progress == Progress::Failed && errors.is_empty() {
        errors = "The work was interrupted.\n".into();
    }
    Ok(Some(Found { progress, log: text("log")?, errors }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_versions_are_offered() {
        assert_eq!(offered("10.11", ("ubuntu", "noble")), ["10.11", "11.4", "11.8", "12.3"]);
        assert_eq!(offered("11.8", ("debian", "bookworm")), ["11.8", "12.3"]);
        assert_eq!(offered("10.11", ("almalinux", "")), ["10.11"]);
        assert_eq!(series("10.11.14"), "10.11");
    }

    #[test]
    fn a_name_leads_to_no_other_folder() {
        assert!(is_id("mysql_upgrade.20261224-101500"));
        for bad in ["", "mysql_upgrade.", "mysql_upgrade.../../../etc", "../x", "mysql_upgrade.20261224-10150/"] {
            assert!(!is_id(bad), "{bad}");
        }
    }
}
