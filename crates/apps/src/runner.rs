//! The service. Only root, which means the broker, can talk to it.

use crate::{limits, runtimes, users};
use anyhow::Context;
use panelkeel_proto::apps::*;
use panelkeel_proto::webapps::{self, Report};
use panelkeel_proto::{read_message, write_message};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Jobs that run at the same time, for all accounts.
const AT_ONCE: usize = 8;
/// Jobs of one account that wait.
const WAITING: usize = 20;
const JOB_TIME: Duration = Duration::from_secs(20 * 60);
/// For a job that somebody waits for.
const SHORT: Duration = Duration::from_secs(45);
/// For getting a source, which comes from another server.
const FETCH: Duration = Duration::from_secs(150);
/// Of those, how many one account can have.
const SHORT_AT_ONCE: usize = 2;
const OUTPUT: u64 = 4 << 20;

/// What a worker writes to its output, one per line.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    Step(String),
    End(Box<Result<Found, String>>),
}

/// What a worker reads.
#[derive(Serialize, Deserialize)]
pub struct Task {
    pub job: Job,
    /// In the home directory. Empty for short jobs.
    pub log: String,
}

struct Entry {
    who: Who,
    /// Until it starts.
    task: Option<Task>,
    status: JobStatus,
    group: Option<Pid>,
}

struct Running {
    socket: PathBuf,
    spec: AppSpec,
    status: Arc<Mutex<Report>>,
    /// What `limits::killed` said when it started.
    killed: Option<u64>,
    stop: Arc<AtomicBool>,
    /// The other end of the app's keeper. Closing it ends the app.
    line: Arc<Mutex<Option<UnixStream>>>,
}

#[derive(Default)]
struct Inner {
    jobs: BTreeMap<u64, Entry>,
    /// Per user id.
    short: HashMap<u32, usize>,
    short_groups: Vec<(u32, Pid)>,
    apps: BTreeMap<u64, Running>,
    /// When each user was last stopped. What was asked before that must not start after it.
    stopped: HashMap<u32, u64>,
}

struct Runner {
    instance: String,
    sockets: PathBuf,
    inner: Mutex<Inner>,
}

fn env(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| default.into(), PathBuf::from)
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn serve() -> anyhow::Result<()> {
    panelkeel_log::init("apps");
    if rustix::process::geteuid().is_root() {
        anyhow::bail!("this service must have a user of its own, not root");
    }
    limits::prepare();
    let socket = env("PANELKEEL_APPS_SOCKET", RUNNER_SOCKET);
    let sockets = env("PANELKEEL_APPS_SITES", SITE_SOCKETS);
    // Its group is the web server's. Accounts can neither look nor go inside.
    if !sockets.is_dir() {
        fs::DirBuilder::new().mode(0o710).create(&sockets).context("making the folder for sockets")?;
    }
    if let Some(gid) = web_server_group()? {
        std::os::unix::fs::chown(&sockets, None, Some(gid)).context("giving the folder to the web server's group")?;
    }
    for old in fs::read_dir(&sockets)?.flatten() {
        let _ = fs::remove_file(old.path());
    }
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).context("opening the socket")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    panelkeel_log::info!("listening on {}", socket.display());
    let instance = format!("{}-{}", std::process::id(), now());
    let runner = Arc::new(Runner { instance, sockets, inner: Mutex::default() });
    for stream in listener.incoming().flatten() {
        // The mode keeps others out already.
        let root = rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.is_root());
        if root {
            let runner = runner.clone();
            std::thread::spawn(move || {
                if let Err(e) = runner.answer(&stream) {
                    panelkeel_log::warn!("a connection of the broker: {}", e.kind());
                }
            });
        }
    }
    Ok(())
}

fn web_server_group() -> io::Result<Option<u32>> {
    let name =
        std::env::var("PANELKEEL_WEB_SERVER_GROUP").unwrap_or_else(|_| panelkeel_places::here().apache_user.into());
    let groups = fs::read_to_string("/etc/group")?;
    let find = |l: &str| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&name.as_str())).then(|| f.get(2)?.parse().ok()).flatten()
    };
    Ok(groups.lines().find_map(find))
}

fn end_group(group: Pid) {
    // Fails if everything has ended already.
    let _ = kill_process_group(group, Signal::KILL);
}

impl Runner {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn answer(self: &Arc<Self>, stream: &UnixStream) -> io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let ask: Ask = read_message(stream, 16 << 20)?;
        write_message(stream, &self.handle(ask))
    }

    fn handle(self: &Arc<Self>, ask: Ask) -> Answer {
        let refuse = |e: io::Error| Answer::Refused(e.to_string());
        match ask {
            Ask::Run { epoch, who, job } => match self.run_now(epoch, &who, job) {
                Ok(result) => Answer::Finished(result),
                Err(e) => refuse(e),
            },
            Ask::Start { id, who, log, job } => match users::check(&who) {
                Err(e) => refuse(e),
                Ok(()) => {
                    let mut inner = self.lock();
                    let waiting = inner.jobs.values().filter(|e| e.who.uid == who.uid && e.task.is_some()).count();
                    if waiting >= WAITING {
                        return Answer::Refused("The account has too many jobs waiting.".into());
                    }
                    let task = Some(Task { job, log });
                    inner.jobs.insert(id, Entry { who, task, status: JobStatus::default(), group: None });
                    drop(inner);
                    self.next();
                    Answer::Done
                }
            },
            Ask::Status { ids } => {
                let mut inner = self.lock();
                // Results are kept until somebody has had a day to ask for them.
                inner.jobs.retain(|_, e| e.status.ended.is_none_or(|t| t > now() - 86400.0));
                Answer::Status {
                    instance: self.instance.clone(),
                    jobs: ids.iter().filter_map(|id| Some((*id, inner.jobs.get(id)?.status.clone()))).collect(),
                    apps: inner.apps.iter().map(|(id, a)| (*id, a.report())).collect(),
                }
            }
            Ask::Cancel { id } => {
                let mut inner = self.lock();
                if let Some(entry) = inner.jobs.get_mut(&id) {
                    cancel(entry);
                }
                Answer::Done
            }
            Ask::Apps(specs) => {
                self.set_apps(specs);
                Answer::Done
            }
            Ask::Runtimes => Answer::Runtimes(runtimes::all()),
            Ask::Stop { epoch, uid } => {
                self.stop(epoch, uid);
                Answer::Done
            }
        }
    }

    // ---- jobs ----

    fn run_now(self: &Arc<Self>, epoch: u64, who: &Who, job: Job) -> io::Result<Result<Found, String>> {
        {
            let mut inner = self.lock();
            let mine = inner.short.entry(who.uid).or_default();
            if *mine >= SHORT_AT_ONCE {
                return Ok(Err("The account is busy with other requests. Try again in a moment.".into()));
            }
            *mine += 1;
        }
        let time = match &job {
            Job::WebApp(webapps::Job::Stage { .. } | webapps::Job::Pull { .. }) | Job::FindLibraries { .. } => FETCH,
            _ => SHORT,
        };
        let mut group = None;
        let result = work(
            who,
            Task { job, log: String::new() },
            time,
            |pid| {
                group = Some(pid);
                let mut inner = self.lock();
                inner.short_groups.push((who.uid, pid));
                if inner.stopped.get(&who.uid).is_some_and(|s| *s >= epoch) {
                    end_group(pid);
                }
            },
            |_| {},
        );
        let mut inner = self.lock();
        inner.short_groups.retain(|(_, g)| Some(*g) != group);
        if let Some(n) = inner.short.get_mut(&who.uid) {
            *n -= 1;
        }
        inner.short.retain(|_, n| *n > 0);
        result
    }

    /// Starts the jobs that may run now: one for each account, in their order.
    fn next(self: &Arc<Self>) {
        let mut inner = self.lock();
        loop {
            let active: Vec<u32> = inner.jobs.values().filter(|e| e.active()).map(|e| e.who.uid).collect();
            let free = |e: &Entry| e.task.is_some() && !active.contains(&e.who.uid);
            if active.len() >= AT_ONCE {
                return;
            }
            let Some((id, entry)) = inner.jobs.iter_mut().find(|(_, e)| free(e)) else { return };
            let Some(task) = entry.task.take() else { return };
            entry.status.active = Some(now());
            let (id, who, runner) = (*id, entry.who.clone(), self.clone());
            std::thread::spawn(move || runner.run_job(id, &who, task));
        }
    }

    fn run_job(self: &Arc<Self>, id: u64, who: &Who, task: Task) {
        let started = |pid| {
            let mut inner = self.lock();
            if let Some(e) = inner.jobs.get_mut(&id) {
                e.group = Some(pid);
                // Canceled between its turn and its start.
                if e.status.canceled {
                    end_group(pid);
                }
            }
        };
        let step = |text| {
            if let Some(e) = self.lock().jobs.get_mut(&id) {
                e.status.step = text;
            }
        };
        let result = work(who, task, JOB_TIME, started, step).unwrap_or_else(|e| {
            panelkeel_log::error!("a job of {} did not start: {e}", who.user);
            Err("The job could not be started.".into())
        });
        if let Some(e) = self.lock().jobs.get_mut(&id) {
            e.status.ended = Some(now());
            e.status.result = Some(result);
            e.group = None;
        }
        self.next();
    }

    // ---- apps ----

    fn set_apps(self: &Arc<Self>, specs: Vec<AppSpec>) {
        let mut wanted: BTreeMap<u64, AppSpec> = specs.into_iter().map(|s| (s.id, s)).collect();
        let mut inner = self.lock();
        inner.apps.retain(|id, running| {
            let same = wanted.get(id).is_some_and(|w| same(w, &running.spec));
            if same {
                wanted.remove(id);
            } else {
                running.end();
            }
            same
        });
        for (id, spec) in wanted {
            match self.start_app(&spec) {
                Ok(running) => {
                    inner.apps.insert(id, running);
                }
                Err(e) => panelkeel_log::error!("app {id} of {} did not start: {e}", spec.who.user),
            }
        }
    }

    fn start_app(&self, spec: &AppSpec) -> io::Result<Running> {
        users::check(&spec.who)?;
        // Everybody can see the path that a socket was opened with, in /proc/net/unix.
        let open = self.sockets.join(format!("{}.new", spec.id));
        let path = self.sockets.join(format!("{}.sock", spec.socket.0));
        let _ = fs::remove_file(&open);
        let listener = UnixListener::bind(&open)?;
        fs::rename(&open, &path)?;
        let group = fs::metadata(&self.sockets).map(|m| std::os::unix::fs::MetadataExt::gid(&m))?;
        std::os::unix::fs::chown(&path, None, Some(group))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
        let running = Running {
            socket: path,
            spec: spec.clone(),
            status: Arc::new(Mutex::new(Report {
                generation: spec.generation,
                status: AppStatus::Starting,
                ..Report::default()
            })),
            killed: limits::killed(spec.who.uid),
            stop: Arc::default(),
            line: Arc::default(),
        };
        let (spec, status, stop, line) =
            (running.spec.clone(), running.status.clone(), running.stop.clone(), running.line.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Err(e) = keep(&spec, &listener, &status, &stop, &line) {
                    panelkeel_log::error!("app {} of {}: {e}", spec.id, spec.who.user);
                }
                // Its keeper ends only when it is told to, or when the customer ends it.
                if !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(5));
                }
            }
        });
        Ok(running)
    }

    /// Ends everything of a user, whoever started it.
    fn stop(&self, epoch: u64, uid: u32) {
        let mut inner = self.lock();
        inner.stopped.insert(uid, epoch);
        inner.apps.retain(|_, a| {
            if a.spec.who.uid == uid {
                a.end();
            }
            a.spec.who.uid != uid
        });
        inner.jobs.values_mut().filter(|e| e.who.uid == uid).for_each(cancel);
        inner.short_groups.iter().filter(|(u, _)| *u == uid).for_each(|(_, g)| end_group(*g));
        drop(inner);
        // What left its group. Asked as the user itself, so nobody else's processes can be hit.
        let user = users::find(uid).and_then(|who| users::as_user(&who, &["/bin/bash", "-c", "kill -KILL -1"]));
        match user {
            Ok(mut kill) => drop(kill.stdin(Stdio::null()).stdout(Stdio::null()).status()),
            // Gone already, or not an account.
            Err(e) => panelkeel_log::debug!("nobody to stop with user id {uid}: {e}"),
        }
        limits::forget(uid);
    }
}

impl Entry {
    fn active(&self) -> bool {
        self.task.is_none() && self.status.ended.is_none()
    }
}

fn cancel(entry: &mut Entry) {
    if entry.status.ended.is_some() {
        return;
    }
    entry.status.canceled = true;
    if entry.task.take().is_some() {
        entry.status.ended = Some(now());
    } else if let Some(group) = entry.group {
        end_group(group);
    }
}

fn same(a: &AppSpec, b: &AppSpec) -> bool {
    // `Secret` cannot be compared, on purpose; the bytes can.
    serde_json::to_vec(a).ok() == serde_json::to_vec(b).ok()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Running {
    fn report(&self) -> Report {
        // The group is made with the account's first program, and counts from zero then.
        let now = limits::killed(self.spec.who.uid);
        let out_of_memory = now.map(|n| n.saturating_sub(self.killed.unwrap_or(0)));
        Report { out_of_memory, ..lock(&self.status).clone() }
    }

    fn end(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = fs::remove_file(&self.socket);
        if let Some(line) = lock(&self.line).take() {
            let _ = line.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Starts a program of the customer in a process group of its own.
fn start(mut command: Command, uid: u32) -> io::Result<(Child, Pid)> {
    let mut child = command.process_group(0).spawn()?;
    let pid = Pid::from_child(&child);
    // It waits for its input, so nothing escapes the limits.
    if let Err(e) = limits::confine(uid, child.id()) {
        end_group(pid);
        let _ = child.wait();
        return Err(e);
    }
    Ok((child, pid))
}

/// Runs one job. The outer error is ours, the inner one the job's.
fn work(
    who: &Who,
    task: Task,
    time: Duration,
    started: impl FnOnce(Pid),
    mut step: impl FnMut(String),
) -> io::Result<Result<Found, String>> {
    let mut command = users::become_user(who, "work")?;
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let (mut child, group) = start(command, who.uid)?;
    started(group);
    if let Some(mut input) = child.stdin.take() {
        // Fails if it has ended, which shows below.
        let _ = serde_json::to_writer(&mut input, &task).map_err(io::Error::from).and_then(|()| input.flush());
    }
    let (done, over) = mpsc::channel::<()>();
    let watch = std::thread::spawn(move || {
        let late = matches!(over.recv_timeout(time), Err(mpsc::RecvTimeoutError::Timeout));
        if late {
            end_group(group);
        }
        late
    });
    let mut result = None;
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out.take(OUTPUT)).lines().map_while(Result::ok) {
            match serde_json::from_str(&line) {
                Ok(Line::Step(text)) => step(text.chars().take(200).collect()),
                Ok(Line::End(r)) => {
                    result = Some(r);
                    break;
                }
                Err(_) => {}
            }
        }
    }
    drop(done);
    let late = watch.join().unwrap_or(false);
    // Programs that the job left behind. Before `wait`, while the number still belongs to it.
    end_group(group);
    child.wait()?;
    Ok(result
        .map_or_else(|| Err(if late { TOO_LONG } else { "The job was ended before it had finished." }.into()), |r| *r))
}

/// Starts an app's keeper and follows it until it ends.
fn keep(
    spec: &AppSpec,
    listener: &UnixListener,
    status: &Mutex<Report>,
    stop: &AtomicBool,
    line: &Mutex<Option<UnixStream>>,
) -> io::Result<()> {
    let (ours, theirs) = UnixStream::pair()?;
    let mut command = users::become_user(&spec.who, "app")?;
    command.stdin(OwnedFd::from(listener.try_clone()?)).stdout(OwnedFd::from(theirs));
    let (mut child, group) = start(command, spec.who.uid)?;
    *lock(line) = Some(ours.try_clone()?);
    if !stop.load(Ordering::Relaxed) {
        write_message(&ours, spec)?;
        for text in BufReader::new(&ours).lines().map_while(Result::ok) {
            if let Ok(mut new) = serde_json::from_str::<Report>(&text) {
                if let AppStatus::Failed(why) = &mut new.status {
                    *why = why.chars().take(300).collect();
                }
                // The customer's process does not decide which start this is.
                new.generation = spec.generation;
                *lock(status) = new;
            }
        }
    }
    drop(ours);
    *lock(line) = None;
    // It ends its app by itself. What is left after that is ended here.
    for _ in 0..80 {
        // Only looks, so that the number of the group stays taken until it is ended.
        let look = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        if waitid(WaitId::Pid(group), look)?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    end_group(group);
    child.wait().map(|_| ())
}
