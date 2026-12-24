//! Backups of accounts: archives, schedules, places they are sent to, and restoring them.
//!
//! The work takes minutes or hours, so it runs beside the broker's lock: a
//! request only notes a job, and a thread takes the lock for short steps.

pub(crate) mod archive;
mod convert;
mod customer;
mod folder;
mod jobs;
mod pack;
mod plan;
mod remote;
pub(crate) use remote::private_key;
mod restore;
pub(crate) mod tools;
mod transfer;
pub(crate) use folder::{send as send_folder, take as take_folder};
pub(crate) use tools::open_safely;
pub(crate) use transfer::read_fingerprint;
pub(crate) use transfer::remote::{Remote, identify, line};
mod website;
pub(crate) use website::FOLDERS as SITE_BACKUPS;

pub use jobs::Lane;
pub use tools::{Fake, System, Tools};

use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, internal, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::net::Ipv6Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};

/// The kernel's scale: 0 is first at the disk, 7 is last.
const DISK_SERVER: Key = Key::main("ionice_cpbackup", KeyKind::Number(0, 7), "6", "backups");
const DISK_CUSTOMERS: Key = Key::main("ionice_userbackup", KeyKind::Number(0, 7), "7", "backups");
const QUIET_FAILURE: Key = Key::main("skipnotifyacctbackupfailure", KeyKind::Flag, "0", "backups");
pub const SETTINGS: &[Key] = &[DISK_SERVER, DISK_CUSTOMERS, QUIET_FAILURE];

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    settings: Settings,
    /// Accounts that take no part in scheduled backups.
    off: BTreeSet<String>,
    destinations: BTreeMap<String, Destination>,
    /// The oldest first.
    jobs: Vec<Stored>,
    transfers: Vec<Transfer>,
    /// Destination, account, and the sets that it holds, with whether each is compressed.
    sent: BTreeMap<String, BTreeMap<String, BTreeMap<String, bool>>>,
    /// Destination, and the sets that it holds without a gap.
    good: BTreeMap<String, BTreeSet<String>>,
    /// Day of the last scheduled backup.
    last_run: String,
    /// Accounts whose databases are being filled, so that one of their users has a second password.
    loading: BTreeSet<String>,
    /// Whether the queue of restores is being worked off.
    restoring: bool,
    /// Accounts that are moved here from other servers.
    moves: transfer::State,
    conversions: convert::State,
}

impl State {
    /// Whether something makes or fills databases in several steps right now, all on the server in use.
    pub(crate) fn changes_databases(&self) -> bool {
        let restores = |s: &Stored| {
            s.job.stage == Stage::Running && s.job.site.as_ref().is_some_and(|w| w.work == SiteWork::Restore)
        };
        !self.loading.is_empty() || self.jobs.iter().any(restores) || self.conversions.is_running()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    job: Job,
    /// Gone when the job has ended, because it can hold a password.
    task: Option<Task>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Task {
    Scheduled { force: bool },
    Pack { folder: PathBuf, compress: bool, skip: Skip },
    Customer { name: String, to: To, home: bool, email: String },
    Queued(Restore),
    Archive { path: PathBuf, options: Options, delete: bool },
    Site(website::Order),
}

/// What only this process knows.
#[derive(Default)]
pub(crate) struct Live {
    /// Bytes that running jobs have read, by job.
    bytes: BTreeMap<String, Arc<AtomicU64>>,
    /// What running jobs do at the moment, and how to stop them.
    steps: BTreeMap<String, (String, Arc<AtomicBool>)>,
    /// Restores and downloads that customers wait for, by account.
    busy: customer::Busy,
    remote: remote::Live,
    /// Accounts that have a scheduled backup, and when that was read.
    owners: Option<(Instant, BTreeSet<String>)>,
    moves: transfer::Live,
}

/// Where a restored account came from, and where it goes.
#[derive(Debug, Default)]
pub(crate) struct Move {
    pub old_user: String,
    pub user: String,
    pub old_home: String,
    pub home: String,
    pub old_ip: String,
    pub ip: String,
    pub old_ipv6: Option<Ipv6Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub options: Options,
}

/// What became of each part of a restore. Nothing is left out without a note.
#[derive(Debug, Default)]
pub(crate) struct Notes(pub Vec<Finding>);

impl Notes {
    pub fn add(&mut self, module: &str, result: Outcome, text: impl Into<String>) {
        self.0.push(Finding { module: module.into(), result, text: text.into() });
    }

    /// Passes a result on, and notes an error.
    pub fn failure<T>(&mut self, module: &str, what: &str, result: Result<T, Failure>) -> Option<T> {
        result.map_err(|e| self.add(module, Outcome::Failed, format!("{what}: {}", reason(&e)))).ok()
    }

    pub fn count(&self, result: Outcome) -> usize {
        self.0.iter().filter(|f| f.result == result).count()
    }
}

fn reason(f: &Failure) -> String {
    match f {
        Failure::Rejected(m) => m.clone(),
        Failure::AccessDenied => "This is not allowed.".into(),
        Failure::MissingPrivilege(p) => format!("The privilege “{p}” is missing."),
    }
}

/// An error whose text helps whoever asked for the backup. It names no secret, because no step here has one in it.
fn problem(what: &str) -> impl FnOnce(io::Error) -> Failure {
    move |e| {
        panelkeel_log::error!("backup: could not {what}: {e}");
        Failure::Rejected(format!("The server could not {what}: {e}"))
    }
}

/// A new file that only root can read.
fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)
}

impl<S: system::System> Inner<S> {
    /// How long one large copy may take, in seconds.
    pub(crate) fn longest_copy(&self) -> u64 {
        self.settings().backup_timeout
    }

    /// For logs and unfinished work. Only root can enter it.
    fn backup_folder(&self) -> PathBuf {
        self.store.folder().join("backup")
    }

    fn save_backup<T>(&mut self, change: impl FnOnce(&mut State) -> T) -> Result<T, Failure> {
        self.store.update(|s| change(&mut s.backup)).map_err(internal("save the change"))
    }

    fn settings(&self) -> &Settings {
        &self.store.state.backup.settings
    }

    pub(crate) fn takes_part(&self, user: &str) -> bool {
        !self.store.state.backup.off.contains(user)
    }

    pub(crate) fn has_backup(&mut self, user: &str) -> bool {
        // A list of accounts asks this once for each of them.
        if self.backup.owners.as_ref().is_none_or(|(at, _)| at.elapsed() > Duration::from_secs(30)) {
            let mut found: BTreeSet<String> = plan::sets(self.settings()).into_iter().flat_map(|s| s.users).collect();
            found.extend(self.store.state.backup.sent.values().flat_map(|users| users.keys().cloned()));
            self.backup.owners = Some((Instant::now(), found));
        }
        self.backup.owners.as_ref().is_some_and(|(_, found)| found.contains(user))
    }
}

/// Operations that end at once. The others are in `customer`.
pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // Undocumented privilege for all of these: archives hold every secret of an
    // account, and settings decide where they go.
    let administrator = || caller.need("all");
    let mine = |p: &Inner<S>, account: &str| {
        caller.may_use(account)?;
        p.account(account).map(|_| ())
    };
    match op {
        Op::Settings => {
            administrator()?;
            Ok(Reply::Settings(Box::new(p.settings().clone())))
        }
        Op::ChangeSettings(new) => {
            administrator()?;
            plan::check(p, &new)?;
            p.save_backup(|s| s.settings = *new)?;
            Ok(Reply::Done)
        }
        Op::Run { force } => {
            administrator()?;
            if !p.settings().enabled && !force {
                return reject("Scheduled backups are switched off.");
            }
            p.add_job(JobKind::Scheduled, "", Task::Scheduled { force })
        }
        Op::Accounts => {
            administrator()?;
            let s = &p.store.state;
            let all = s.whole_accounts().into_iter();
            Ok(Reply::Accounts(all.map(|u| (u.clone(), !s.backup.off.contains(&u))).collect()))
        }
        Op::SetAccount { user, enabled } => {
            administrator()?;
            let users: Vec<String> = match user {
                Some(u) => {
                    p.account(&u)?;
                    vec![u]
                }
                None => p.store.state.whole_accounts(),
            };
            p.save_backup(|s| {
                for u in &users {
                    if enabled.unwrap_or(s.off.contains(u)) {
                        s.off.remove(u);
                    } else {
                        s.off.insert(u.clone());
                    }
                }
            })?;
            let s = &p.store.state.backup;
            Ok(Reply::Accounts(users.into_iter().map(|u| (u.clone(), !s.off.contains(&u))).collect()))
        }
        Op::Sets => {
            administrator()?;
            Ok(Reply::Sets(plan::sets(p.settings())))
        }
        Op::Destinations => {
            administrator()?;
            let all = p.store.state.backup.destinations.values();
            Ok(Reply::Destinations(all.map(remote::without_secrets).collect()))
        }
        Op::AddDestination(new) => {
            administrator()?;
            remote::add(p, *new)
        }
        Op::ChangeDestination(new) => {
            administrator()?;
            remote::change(p, *new)
        }
        Op::RemoveDestination { id } => {
            administrator()?;
            remote::remove(p, &id)
        }
        Op::Transfers => {
            administrator()?;
            Ok(Reply::Transfers(p.store.state.backup.transfers.clone()))
        }
        Op::Sent => {
            administrator()?;
            let user = |(u, sets): (&String, &BTreeMap<String, bool>)| (u.clone(), sets.keys().cloned().collect());
            let sent = p.store.state.backup.sent.iter();
            Ok(Reply::Sent(sent.map(|(d, users)| (d.clone(), users.iter().map(user).collect())).collect()))
        }
        Op::Pack { user, folder, compress, skip } => {
            administrator()?;
            p.account(&user)?;
            let folder = PathBuf::from(folder.unwrap_or_else(|| "/home".into()));
            tools::safe_folder(&folder).map_err(Failure::Rejected)?;
            p.add_job(JobKind::Pack, &user, Task::Pack { folder, compress, skip })
        }
        Op::QueueRestore(restore) => {
            administrator()?;
            restore::check_queued(p, &restore)?;
            let user = restore.user.clone();
            p.add_job(JobKind::Queued, &user, Task::Queued(restore))
        }
        Op::StartRestores => {
            administrator()?;
            p.save_backup(|s| s.restoring = true)?;
            Ok(Reply::Done)
        }
        Op::ClearRestores(which) => {
            administrator()?;
            p.clear_restores(which)
        }
        Op::RestoreArchive { path, options, delete } => {
            administrator()?;
            let path = PathBuf::from(path);
            tools::open_safely(&path).map_err(Failure::Rejected)?;
            // The name of the account is only known once the archive is read.
            let user = options.user.clone().unwrap_or_default();
            p.add_job(JobKind::Archive, &user, Task::Archive { path, options, delete })
        }
        Op::Jobs { kinds } => {
            administrator()?;
            let all = p.store.state.backup.jobs.iter().filter(|j| kinds.is_empty() || kinds.contains(&j.job.kind));
            Ok(Reply::Jobs(all.map(|j| p.shown(&j.job)).collect()))
        }
        Op::Log { id } => {
            administrator()?;
            p.log_of(&id).map(Reply::Log)
        }
        Op::BackUpAccount { account, to, home, email } => {
            mine(p, &account)?;
            if !email.is_empty() {
                crate::validate::email(&email).map_err(Failure::Rejected)?;
            }
            if let To::Place(place) = &to {
                remote::check_customer_place(p, place)?;
            }
            let running = |j: &&Stored| j.job.kind == JobKind::Customer && j.job.user == account && j.task.is_some();
            if p.store.state.backup.jobs.iter().any(|j| running(&j)) {
                return reject("A full backup of this account is being made already.");
            }
            let name = customer::archive_name(&account);
            p.add_job(JobKind::Customer, &account, Task::Customer { name, to, home, email })
        }
        Op::Progress { account } => {
            mine(p, &account)?;
            let mut all = p.store.state.backup.jobs.iter().rev();
            let last = all.find(|j| j.job.kind == JobKind::Customer && j.job.user == account);
            Ok(Reply::Progress(last.map(|j| Box::new(p.shown(&j.job)))))
        }
        Op::ForgetProgress { account } => {
            mine(p, &account)?;
            let gone = |j: &Stored| j.job.kind == JobKind::Customer && j.job.user == account && j.task.is_none();
            p.forget_jobs(gone)?;
            Ok(Reply::Done)
        }
        Op::SiteJobs { account } => {
            mine(p, &account)?;
            let mine =
                p.store.state.backup.jobs.iter().filter(|j| j.job.kind == JobKind::Site && j.job.user == account);
            Ok(Reply::Jobs(mine.map(|j| p.shown(&j.job)).collect()))
        }
        Op::StopSiteJob { account, id } => {
            mine(p, &account)?;
            p.stop_site_job(&account, &id)
        }
        Op::ForgetSiteJobs { account, ids } => {
            mine(p, &account)?;
            p.forget_jobs(|j| {
                j.job.kind == JobKind::Site && j.job.user == account && j.task.is_none() && ids.contains(&j.job.id)
            })?;
            Ok(Reply::Done)
        }
        Op::Convert(op) => convert::run(p, caller, op).map(Reply::Convert),
        // These wait for programs, so `Panel::handle` keeps them away from the lock.
        Op::ValidateDestination { .. }
        | Op::Archives { .. }
        | Op::RestorePart { .. }
        | Op::Folder { .. }
        | Op::Versions { .. }
        | Op::RestoreFile { .. }
        | Op::Download { .. }
        | Op::SiteBackups { .. }
        | Op::BackUpSite { .. }
        | Op::RestoreSite { .. }
        | Op::ExtractSite { .. }
        | Op::DeleteSiteBackups { .. }
        | Op::SiteSpace { .. }
        | Op::Agent(_) => Err(Failure::AccessDenied),
    }
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
/// Whether a backup or restore could be reading the account now, or waits for it.
pub(crate) fn at_work(state: &crate::store::State, user: &str) -> bool {
    let b = &state.backup;
    let busy = |j: &Stored| match j.job.stage {
        Stage::Running => true,
        Stage::Pending => j.job.user == user,
        _ => false,
    };
    b.jobs.iter().any(busy) || b.loading.contains(user) || b.restoring || b.conversions.at_work(user)
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    // Its backups stay: they are the way back.
    let mine = |j: &Stored| j.job.user == user && matches!(j.job.kind, JobKind::Customer | JobKind::Site);
    let running = p.store.state.backup.jobs.iter().filter(|j| mine(j)).filter_map(|j| p.backup.steps.get(&j.job.id));
    running.for_each(|(_, stop)| stop.store(true, std::sync::atomic::Ordering::Relaxed));
    p.forget_jobs(mine).map_err(|e| io::Error::other(reason(&e)))?;
    p.store.update(|s| {
        s.backup.off.remove(user);
    })
}

/// Whether a WordPress is being saved or restored, or waits for it.
pub(crate) fn has_site_job(s: &crate::store::State, user: &str, wordpress: u64) -> bool {
    s.backup.jobs.iter().any(|j| j.job.user == user && matches!(&j.task, Some(Task::Site(o)) if o.changes(wordpress)))
}

/// The time of day at which scheduled backups begin, on this server's clock. Undocumented.
const HOUR: u32 = 2;

fn today() -> String {
    chrono::Local::now().format(DATE).to_string()
}

#[cfg(test)]
mod tests;
