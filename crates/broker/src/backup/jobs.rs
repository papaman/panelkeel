//! The list of jobs, and the threads that work on it.

use super::tools::Tools;
use super::{HOUR, Notes, Stored, Task, customer, pack, plan, problem, reason, remote, restore, today, website};
use crate::{Inner, Panel, internal, now, random_text, reject, system};
use chrono::Timelike;
use panelkeel_proto::Failure;
use panelkeel_proto::backup::*;
use serde_json::json;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Ended jobs that are remembered.
const REMEMBERED: usize = 200;
/// A log is an answer of one message.
const LONGEST_LOG: u64 = 4 << 20;

/// Each lane works on one job at a time, so that a customer never waits for a
/// restore, nor the server's own backup for a customer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Lane {
    Server,
    Customers,
    Restores,
    /// Two at a time.
    Sites,
}

impl Lane {
    fn takes(self, kind: JobKind, restoring: bool) -> bool {
        match kind {
            JobKind::Scheduled | JobKind::Pack => self == Self::Server,
            JobKind::Customer => self == Self::Customers,
            JobKind::Queued => self == Self::Restores && restoring,
            JobKind::Archive => self == Self::Restores,
            JobKind::Site => self == Self::Sites,
        }
    }
}

/// One job at work, with everything that its steps need.
pub(super) struct Work<'a, S> {
    pub panel: &'a Panel<S>,
    pub tools: Arc<dyn Tools>,
    /// Empty at the beginning, and deleted at the end.
    pub folder: PathBuf,
    pub bytes: Arc<AtomicU64>,
    /// Becomes true when the customer wants the job to end.
    pub stop: Arc<AtomicBool>,
    pub until: Instant,
    /// The job's number, if it is one.
    id: String,
    log: Option<File>,
}

impl<'a, S: system::System> Work<'a, S> {
    pub fn new(panel: &'a Panel<S>, seconds: u64) -> Result<Self, Failure> {
        let (tools, base, staging) = {
            let p = panel.lock();
            (p.system.backup_tools(), p.backup_folder(), PathBuf::from(&p.settings().staging))
        };
        // The one for backups if it exists, because it has room for them.
        let base = if super::tools::safe_folder(&staging).is_ok() { staging.join(".work") } else { base.join("work") };
        let name = random_text(16, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("name a folder"))?;
        let folder = base.join(name);
        super::tools::make_folder(&folder).map_err(problem("make a folder for the work"))?;
        let until = Instant::now() + Duration::from_secs(seconds.max(1));
        Ok(Self {
            panel,
            tools,
            folder,
            bytes: Default::default(),
            stop: Default::default(),
            until,
            id: String::new(),
            log: None,
        })
    }

    /// One line. Nothing secret, because administrators and customers read it.
    pub fn log(&mut self, text: &str) {
        let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(2000).collect();
        if let Some(f) = &mut self.log {
            let _ = writeln!(f, "[{}] {line}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
        }
    }

    pub fn note(&mut self, notes: &Notes, since: usize) {
        for f in &notes.0[since..] {
            let word = match f.result {
                Outcome::Restored => "ok",
                Outcome::Altered => "changed",
                Outcome::Skipped => "left out",
                Outcome::Dangerous => "dangerous",
                Outcome::Failed => "failed",
            };
            self.log(&format!("{}: {word}: {}", f.module, f.text));
        }
    }

    /// What is left of the job's time. An error once it is over.
    pub fn seconds_left(&self) -> Result<u64, Failure> {
        if self.stop.load(Ordering::Relaxed) {
            return reject("It was stopped.");
        }
        match self.until.saturating_duration_since(Instant::now()).as_secs() {
            0 => reject("It took too long. The administrator can allow more time."),
            n => Ok(n),
        }
    }

    /// Writes to the end of this log, which only root can read.
    pub fn log_to(&mut self, path: &std::path::Path) -> Result<(), Failure> {
        super::tools::make_folder(path.parent().unwrap_or(path)).map_err(problem("write the log"))?;
        let file = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path);
        self.log = Some(file.map_err(problem("write the log"))?);
        Ok(())
    }

    /// A log for work that is not in the list of jobs. Returns its number.
    pub fn open_log(&mut self, kind: &str) -> Result<String, Failure> {
        let id = format!("{kind}-{}", self.folder.file_name().unwrap_or_default().to_string_lossy());
        let path = self.panel.lock().log_path(&id);
        let folder = path.parent().unwrap_or(&path);
        super::tools::make_folder(folder).map_err(problem("write the log"))?;
        // Nothing else forgets them.
        let old = Duration::from_secs(30 * 86400);
        for f in fs::read_dir(folder).into_iter().flatten().flatten() {
            let age = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if f.file_name().to_string_lossy().starts_with("part-") && age.is_some_and(|a| a > old) {
                let _ = fs::remove_file(f.path());
            }
        }
        self.log = Some(super::new_file(&path).map_err(problem("write the log"))?);
        Ok(id)
    }

    /// Tells whoever watches what is being done.
    pub fn step(&mut self, text: &str) {
        self.log(text);
        if let Some(s) = self.panel.lock().backup.steps.get_mut(&self.id) {
            s.0 = text.into();
        }
    }

    /// A step with a time of its own, which writes to the same log.
    pub fn part(&mut self, seconds: u64) -> Result<Self, Failure> {
        let mut own = Self::new(self.panel, seconds)?;
        (own.log, own.bytes, own.stop) = (self.log.take(), self.bytes.clone(), self.stop.clone());
        Ok(own)
    }

    pub fn take_log(&mut self, mut part: Self) {
        self.log = part.log.take();
    }
}

impl<S> Drop for Work<'_, S> {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.folder) {
            panelkeel_log::warn!("backup: unfinished work is left in {}: {e}", self.folder.display());
        }
    }
}

/// What a finished job has to say.
#[derive(Default)]
pub(super) struct Done {
    pub file: String,
    pub notes: Notes,
    /// Set if something is missing, although the job did its work.
    pub problem: String,
    /// The account, if it was not known before.
    pub user: String,
}

impl<S: system::System> Inner<S> {
    fn log_path(&self, id: &str) -> PathBuf {
        self.backup_folder().join("logs").join(format!("{id}.log"))
    }

    pub(super) fn add_job(&mut self, kind: JobKind, user: &str, task: Task) -> Result<Reply, Failure> {
        let waiting = |j: &&Stored| j.task.is_some() && j.job.kind == kind;
        if self.store.state.backup.jobs.iter().filter(waiting).count() >= 1000 {
            return reject("Too much work of this kind is waiting already.");
        }
        let digits = random_text(6, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("name the job"))?;
        let id = format!("{}{digits}", chrono::Utc::now().format("%Y%m%d%H%M%S"));
        let expected = match kind {
            // An estimate: what the home directory takes on the disk.
            JobKind::Customer | JobKind::Pack => {
                let a = self.account(user)?.clone();
                self.info(user, &a).disk_used_mb << 20
            }
            _ => match &task {
                Task::Site(order) => order.expected,
                _ => 0,
            },
        };
        let site = match &task {
            Task::Site(order) => Some(order.job.clone()),
            _ => None,
        };
        let restore = match &task {
            Task::Queued(r) => Some(r.clone()),
            _ => None,
        };
        let job = Job {
            id: id.clone(),
            kind,
            user: user.into(),
            stage: Stage::Pending,
            created: now(),
            started: 0,
            finished: 0,
            bytes: 0,
            expected,
            restore,
            findings: vec![],
            file: String::new(),
            problem: String::new(),
            site,
        };
        self.save_backup(|s| s.jobs.push(Stored { job, task: Some(task) }))?;
        Ok(Reply::Id(id))
    }

    /// With the bytes that a running job has read by now.
    pub(super) fn shown(&self, job: &Job) -> Job {
        let live = self.backup.bytes.get(&job.id).map(|b| b.load(Ordering::Relaxed));
        let mut job = Job { bytes: live.unwrap_or(job.bytes), ..job.clone() };
        if let (Some(site), Some((step, _))) = (&mut job.site, self.backup.steps.get(&job.id)) {
            site.step = step.clone();
        }
        job
    }

    pub(super) fn log_of(&self, id: &str) -> Result<String, Failure> {
        if !self.store.state.backup.jobs.iter().any(|j| j.job.id == id) {
            return reject("There is no job with this number.");
        }
        let mut text = Vec::new();
        match File::open(self.log_path(id)) {
            // It has not begun.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(internal("read the log")(e)),
            Ok(f) => std::io::Read::read_to_end(&mut std::io::Read::take(f, LONGEST_LOG), &mut text)
                .map_err(internal("read the log"))?,
        };
        Ok(String::from_utf8_lossy(&text).into_owned())
    }

    /// Forgets jobs that do not run, and deletes their logs.
    pub(super) fn forget_jobs(&mut self, which: impl Fn(&Stored) -> bool) -> Result<usize, Failure> {
        let gone = |j: &Stored| j.job.stage != Stage::Running && which(j);
        let jobs = self.store.state.backup.jobs.iter();
        let ids: Vec<String> = jobs.filter(|j| gone(j)).map(|j| j.job.id.clone()).collect();
        if !ids.is_empty() {
            self.save_backup(|s| s.jobs.retain(|j| !gone(j)))?;
            ids.iter().for_each(|id| drop(fs::remove_file(self.log_path(id))));
        }
        Ok(ids.len())
    }

    pub(super) fn clear_restores(&mut self, which: Clear) -> Result<Reply, Failure> {
        let missing = matches!(which, Clear::PendingOf(_) | Clear::CompletedOf { .. });
        let count = self.forget_jobs(|j| {
            let (pending, ended) = (j.job.stage == Stage::Pending, matches!(j.job.stage, Stage::Done | Stage::Failed));
            j.job.kind == JobKind::Queued
                && match &which {
                    Clear::All => true,
                    Clear::Pending => pending,
                    Clear::Completed => ended,
                    Clear::Failed => j.job.stage == Stage::Failed,
                    Clear::PendingOf(user) => pending && j.job.user == *user,
                    Clear::CompletedOf { user, started } => ended && j.job.user == *user && j.job.started == *started,
                }
        })?;
        if missing && count == 0 { reject("There is no such task.") } else { Ok(Reply::Done) }
    }
}

impl<S: system::System> Panel<S> {
    /// Runs the next job of this kind. False if there is none.
    pub fn run_next_job(&self, lane: Lane) -> bool {
        let (id, user, task, seconds) = {
            let mut p = self.lock();
            let s = &p.store.state.backup;
            let restoring = s.restoring;
            let next = s.jobs.iter().find(|j| j.job.stage == Stage::Pending && lane.takes(j.job.kind, restoring));
            let Some(Stored { job, task: Some(task) }) = next.cloned() else {
                if lane == Lane::Restores && restoring {
                    // Later additions wait until somebody starts the queue again.
                    let _ = p.save_backup(|s| s.restoring = false);
                }
                return false;
            };
            let slow = lane == Lane::Restores || matches!(&task, Task::Site(o) if o.job.work == SiteWork::Restore);
            let time = if slow { s.settings.restore_timeout } else { s.settings.backup_timeout };
            let started = p.save_backup(|s| {
                for j in s.jobs.iter_mut().filter(|j| j.job.id == job.id) {
                    (j.job.stage, j.job.started) = (Stage::Running, now());
                }
            });
            if started.is_err() {
                return false;
            }
            (job.id, job.user, task, time)
        };
        let of_customers = matches!(lane, Lane::Customers | Lane::Sites);
        let place = if of_customers { &super::DISK_CUSTOMERS } else { &super::DISK_SERVER };
        super::tools::at_the_disk(self.lock().store.state.settings.number(place));
        // Its own name in the panel's log, because no request stands behind it.
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("backup job"));
        panelkeel_log::info!("job {id} begins: {}", kind_of(&task));
        let backs_up = matches!(&task, Task::Scheduled { .. } | Task::Customer { .. });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.work_on(&id, &user, task, seconds)));
        let result = result.unwrap_or_else(|_| reject("The server made a mistake. The panel's log has the details."));
        let wrong = match &result {
            Ok(d) if d.problem.is_empty() => None,
            Ok(d) => Some(d.problem.clone()),
            Err(e) => Some(reason(e)),
        };
        self.finish(&id, result);
        if let Some(why) = wrong.filter(|_| backs_up && !self.lock().store.state.settings.flag(&super::QUIET_FAILURE)) {
            let (subject, whose) = match user.as_str() {
                "" => ("A backup has errors".to_owned(), "The scheduled backup".to_owned()),
                user => (format!("A backup of {user} has errors"), format!("A backup of the account “{user}”")),
            };
            let text = format!("{whose} is missing or not complete.\n\n{why}\n\nThe log has the number {id}.");
            self.send_notice(None, panelkeel_proto::server::Importance::High, &subject, &text);
        }
        true
    }

    fn work_on(&self, id: &str, user: &str, task: Task, seconds: u64) -> Result<Done, Failure> {
        // The whole schedule has no limit of its own, each account has.
        let all = if matches!(task, Task::Scheduled { .. }) { 7 * 86400 } else { seconds };
        let mut work = Work::new(self, all)?;
        let path = self.lock().log_path(id);
        super::tools::make_folder(path.parent().unwrap_or(&path)).map_err(problem("write the log"))?;
        work.log = Some(super::new_file(&path).map_err(problem("write the log"))?);
        work.id = id.into();
        {
            let mut p = self.lock();
            p.backup.bytes.insert(id.into(), work.bytes.clone());
            p.backup.steps.insert(id.into(), (String::new(), work.stop.clone()));
        }
        work.log(&format!("Begin: {}", kind_of(&task)));
        let result = match task {
            Task::Scheduled { force } => {
                // Documented without data.
                let hooked = self.event("System", "Backup", None, |_| json!({}));
                let _ = self.begin_stage(&hooked, "pre");
                let done = plan::run(&mut work, force, seconds);
                self.end_stage(hooked, "post", None);
                done
            }
            Task::Pack { folder, compress, skip } => {
                let file = folder.join(format!("cpmove-{}", plan::file_name(user, compress)));
                // Exclusions are for scheduled and customers' backups, as documented.
                let report = pack::pack_to_file(&mut work, user, &skip, true, &file, |_| ());
                report.map(|r| Done { file: file.display().to_string(), problem: gaps(&r), ..Done::default() })
            }
            Task::Customer { name, to, home, email } => customer::full_backup(&mut work, user, &name, to, home, &email),
            Task::Queued(r) => restore::queued(&mut work, r),
            Task::Archive { path, options, delete } => restore::archive(&mut work, &path, &options, delete),
            Task::Site(order) => website::run(&mut work, user, &order),
        };
        work.log(&match &result {
            Ok(d) if d.problem.is_empty() => "End: done.".into(),
            Ok(d) => format!("End: done, but not complete. {}", d.problem),
            Err(e) => format!("End: failed. {}", reason(e)),
        });
        result
    }

    fn finish(&self, id: &str, result: Result<Done, Failure>) {
        let mut p = self.lock();
        p.backup.owners = None;
        let bytes = p.backup.bytes.remove(id).map(|b| b.load(Ordering::Relaxed)).unwrap_or_default();
        p.backup.steps.remove(id);
        let level = if result.is_ok() { panelkeel_log::Level::Info } else { panelkeel_log::Level::Error };
        let text = result.as_ref().err().map(reason).unwrap_or_default();
        panelkeel_log::message(level, &format!("job {id} ended. {text}"));
        let saved = p.save_backup(|s| {
            for j in s.jobs.iter_mut().filter(|j| j.job.id == id) {
                (j.task, j.job.finished, j.job.bytes) = (None, now(), bytes);
                match &result {
                    Ok(d) => {
                        j.job.stage = Stage::Done;
                        (j.job.file, j.job.problem) = (d.file.clone(), d.problem.clone());
                        j.job.findings = d.notes.0.clone();
                        if !d.user.is_empty() {
                            j.job.user = d.user.clone();
                        }
                    }
                    Err(e) => (j.job.stage, j.job.problem) = (Stage::Failed, reason(e)),
                }
            }
        });
        if saved.is_err() {
            panelkeel_log::error!("backup: the end of job {id} could not be saved");
        }
        // Those of websites are counted for each account, when it starts one.
        let old = |j: &&Stored| j.task.is_none() && j.job.kind != JobKind::Site;
        let ended = p.store.state.backup.jobs.iter().filter(old).count();
        if let Some(more) = ended.checked_sub(REMEMBERED) {
            let old = p.store.state.backup.jobs.iter().filter(old).take(more);
            let old: Vec<String> = old.map(|j| j.job.id.clone()).collect();
            let _ = p.forget_jobs(|j| old.contains(&j.job.id));
        }
        drop(p);
        self.bell.notify_all();
    }

    /// At the start of the service: what a stop left half done has failed.
    fn recover_jobs(&self) {
        let mut p = self.lock();
        if let Err(e) = p.finish_creation() {
            panelkeel_log::error!("the rest of an account that was being created is still there: {e}");
        }
        let running = p.store.state.backup.jobs.iter().filter(|j| j.job.stage == Stage::Running);
        if running.count() > 0 {
            let _ = p.save_backup(|s| {
                for j in s.jobs.iter_mut().filter(|j| j.job.stage == Stage::Running) {
                    (j.task, j.job.stage, j.job.finished) = (None, Stage::Failed, now());
                    j.job.problem = "The panel was stopped in the middle.".into();
                }
            });
        }
        for user in p.store.state.backup.loading.clone() {
            if p.store.state.accounts.contains_key(&user) {
                crate::db::copy::repair(&mut p, &user);
                crate::pg::copy::repair(&mut p, &user);
            }
        }
        let _ = p.save_backup(|s| s.loading.clear());
        for base in [PathBuf::from(&p.settings().staging).join(".work"), p.backup_folder().join("work")] {
            if super::tools::safe_folder(&base).is_ok() {
                let _ = fs::remove_dir_all(&base);
            }
        }
        remote::recover(&mut p);
        drop(p);
        self.recover_transfers();
        self.recover_conversions();
    }

    /// Starts the threads for backups. They run as long as the service.
    pub fn start_backups(self: &Arc<Self>)
    where
        S: 'static,
    {
        self.recover_jobs();
        for lane in [Lane::Server, Lane::Customers, Lane::Restores, Lane::Sites, Lane::Sites] {
            let panel = self.clone();
            std::thread::spawn(move || {
                loop {
                    while panel.run_next_job(lane) {}
                    let guard = panel.lock();
                    // Woken by every request, so a new job begins at once.
                    let _ = panel.bell.wait_timeout(guard, Duration::from_secs(60));
                }
            });
        }
        self.start_transfers();
        let panel = self.clone();
        std::thread::spawn(move || {
            loop {
                while panel.convert_next() {}
                let guard = panel.lock();
                let _ = panel.bell.wait_timeout(guard, Duration::from_secs(60));
            }
        });
        let panel = self.clone();
        std::thread::spawn(move || {
            loop {
                panel.backup_tick();
                panel.forget_transfers();
                std::thread::sleep(Duration::from_secs(60));
            }
        });
    }

    /// Every minute: begins the day's backup.
    pub fn backup_tick(&self) {
        let clock = chrono::Local::now();
        let mut p = self.lock();
        let s = &p.store.state.backup;
        if s.settings.enabled && s.last_run != today() && clock.hour() >= HOUR {
            let _ = p.save_backup(|s| s.last_run = today());
            if !plan::due(p.settings(), clock.date_naive()).is_empty() {
                let _ = p.add_job(JobKind::Scheduled, "", Task::Scheduled { force: false });
            }
        }
        drop(p);
        self.bell.notify_all();
    }
}

fn kind_of(task: &Task) -> String {
    match task {
        Task::Scheduled { .. } => "the scheduled backup of the accounts".into(),
        Task::Pack { folder, .. } => format!("an archive in {}", folder.display()),
        Task::Customer { .. } => "a full backup that the customer asked for".into(),
        Task::Queued(r) => format!("restore of {} from {} ({})", r.user, r.set, r.from),
        Task::Archive { path, .. } => format!("restore of {}", path.display()),
        Task::Site(o) => format!("{} of {}", website::word(o.job.work), o.job.site),
    }
}

/// What an archive lacks, for whoever asked for it.
pub(super) fn gaps(r: &pack::Report) -> String {
    match r.failed.is_empty() {
        true => String::new(),
        false => format!("This content is missing: {}.", r.failed.join(", ")),
    }
}
