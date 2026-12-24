//! Keeps one app running, as the customer.
//!
//! Standard input is the app's socket, already open. Standard output is a line
//! to the service: it brings the settings, takes the state, and its end means stop.

use crate::{forward, limits, users, webapp, work};
use panelkeel_proto::apps::{AppFolder, AppSpec, AppStatus};
use panelkeel_proto::webapps::{self, Program, Report};
use panelkeel_proto::write_message;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process, kill_process_group};
use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

const LOG_SIZE: u64 = 10 << 20;
/// An app that lives this long has started well.
const GOOD_START: Duration = Duration::from_secs(3);
/// For a web application to open its port.
const SLOWEST_START: Duration = Duration::from_secs(120);
const SLOWEST_RETRY: Duration = Duration::from_secs(60);

/// What is in an app's folder.
pub fn look(path: &Path) -> AppFolder {
    let runtime = match start_file(path) {
        Some((Runtime::Node, _)) => "node",
        Some((Runtime::Python, _)) => "python",
        None => "",
    };
    AppFolder {
        runtime: runtime.into(),
        npm: path.join("package.json").is_file(),
        pip: path.join("requirements.txt").is_file(),
    }
}

enum Runtime {
    Node,
    Python,
}

fn start_file(path: &Path) -> Option<(Runtime, PathBuf)> {
    let python = path.join("passenger_wsgi.py");
    if python.is_file() {
        return Some((Runtime::Python, python));
    }
    let main = || {
        let text = fs::read(path.join("package.json")).ok()?;
        let package: serde_json::Value = serde_json::from_slice(&text).ok()?;
        Some(path.join(package.get("main")?.as_str()?))
    };
    let node = Some(path.join("app.js")).filter(|p| p.is_file()).or_else(main).filter(|p| p.is_file())?;
    Some((Runtime::Node, node))
}

pub fn main() {
    let run = || -> io::Result<()> {
        let home = users::check_changed()?;
        limits::apply()?;
        let socket = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
        let line = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
        let mut reader = BufReader::new(line.try_clone()?);
        let mut text = Vec::new();
        reader.read_until(b'\n', &mut text)?;
        let spec: AppSpec = serde_json::from_slice(&text)?;
        let stop = Arc::new(AtomicBool::new(false));
        let end = stop.clone();
        std::thread::spawn(move || {
            let _ = io::copy(&mut reader, &mut io::sink());
            end.store(true, Ordering::Relaxed);
        });
        if let Some(program) = &spec.program {
            let (socket, to) = (socket.try_clone()?, PathBuf::from(&program.socket));
            std::thread::spawn(move || {
                if forward::run(&socket, &to).is_err() {
                    // The service starts all of it again.
                    std::process::exit(1);
                }
            });
        }
        Keeper { home, socket, line, spec, stop, report: RefCell::default() }.keep()
    };
    if run().is_err() {
        // The service starts it again after a while.
        std::process::exit(1);
    }
}

struct Keeper {
    home: PathBuf,
    socket: UnixListener,
    line: UnixStream,
    spec: AppSpec,
    stop: Arc<AtomicBool>,
    report: RefCell<Report>,
}

/// How an app stopped running.
enum End {
    ByItself(ExitStatus),
    /// Ended here, because it never took visitors.
    NotListening,
}

impl Keeper {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn tell(&self, status: AppStatus) {
        let mut report = self.report.borrow_mut();
        report.answered |= status == AppStatus::Running;
        report.status = status;
        let _ = write_message(&self.line, &*report);
    }

    /// Changed by customers who want a restart.
    fn restart_wish(&self) -> Option<SystemTime> {
        fs::metadata(Path::new(&self.spec.path).join("tmp/restart.txt")).and_then(|m| m.modified()).ok()
    }

    fn keep(&self) -> io::Result<()> {
        let mut wait = Duration::from_secs(1);
        let mut failed = false;
        while !self.stopped() {
            let wish = self.restart_wish();
            let started = Instant::now();
            // After a failure, that is what the customer should see until it runs.
            if !failed {
                self.tell(AppStatus::Starting);
            }
            let why = match self.start() {
                Err(why) => why,
                Ok(mut child) => match self.watch(&mut child, wish)? {
                    None => {
                        wait = Duration::from_secs(1);
                        failed = false;
                        continue;
                    }
                    Some(End::ByItself(status)) => {
                        let mut report = self.report.borrow_mut();
                        report.restarts += 1;
                        // A shell reports a signal as 128 and its number.
                        let by_shell = status.code().filter(|c| (129..160).contains(c)).map(|c| c - 128);
                        (report.exit, report.signal) = (status.code(), status.signal().or(by_shell));
                        format!("The app ended by itself ({status}). Its log may say why.")
                    }
                    Some(End::NotListening) => format!(
                        "The application did not open port {} within {} seconds.",
                        webapps::PORT,
                        SLOWEST_START.as_secs()
                    ),
                },
            };
            failed = true;
            self.note(&why);
            if started.elapsed() > SLOWEST_RETRY {
                wait = Duration::from_secs(1);
            }
            self.tell(AppStatus::Failed(why));
            self.apologize(wait, wish)?;
            wait = (wait * 2).min(SLOWEST_RETRY);
        }
        Ok(())
    }

    fn start(&self) -> Result<Child, String> {
        if let Some(program) = &self.spec.program {
            return self.start_program(program);
        }
        let path = Path::new(&self.spec.path);
        let (runtime, file) =
            start_file(path).ok_or("The folder has neither passenger_wsgi.py nor app.js to start.")?;
        let mut command = match runtime {
            Runtime::Node => {
                let mut c = Command::new("/usr/bin/node");
                c.arg("--require").arg(users::files().join("listen.cjs")).arg(&file);
                c
            }
            Runtime::Python => {
                let python =
                    work::environment(path).map_or_else(|| "/usr/bin/python3".into(), |e| e.join("bin/python"));
                let mut c = Command::new(python);
                c.arg(users::files().join("wsgi.py")).arg(&file).arg(&self.spec.base_uri);
                c
            }
        };
        let mode = if self.spec.production { "production" } else { "development" };
        let log = self.log().map_err(work::say("write the log"))?;
        let copy = log.try_clone().map_err(work::say("write the log"))?;
        let socket = self.socket.as_fd().try_clone_to_owned().map_err(work::say("pass on the socket"))?;
        command
            .current_dir(path)
            .stdin(Stdio::from(socket))
            .stdout(log)
            .stderr(copy)
            .env("NODE_ENV", mode)
            .env("PASSENGER_APP_ENV", mode)
            .env("PYTHONUNBUFFERED", "1")
            .envs(self.spec.environment.iter().map(|(n, v)| (n, &v.0)));
        command.spawn().map_err(work::say("start the app"))
    }

    fn start_program(&self, program: &Program) -> Result<Child, String> {
        let path = Path::new(&self.spec.path);
        // One that is left of the last run would keep it from opening its own.
        let _ = fs::remove_file(&program.socket);
        let log = self.log().map_err(work::say("write the log"))?;
        let copy = log.try_clone().map_err(work::say("write the log"))?;
        let mode = if self.spec.production { "production" } else { "development" };
        let own = webapp::environment(path)?;
        let options = own.get("NODE_OPTIONS").map(|o| format!("{} {}", webapp::preload(), o.0));
        webapp::shell(&program.command)
            .current_dir(path)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(copy)
            // With everything it starts, because the command is often a script that starts the program.
            .process_group(0)
            .envs(own.iter().map(|(n, v)| (n, &v.0)))
            .envs(self.spec.environment.iter().map(|(n, v)| (n, &v.0)))
            .env("PATH", webapp::search_path(&program.tag)?)
            .env("NODE_ENV", mode)
            .env("NODE_OPTIONS", options.unwrap_or_else(webapp::preload))
            .env("PORT", webapps::PORT.to_string())
            .env("PANELKEEL_SOCKET", &program.socket)
            .env("COREPACK_ENABLE_STRICT", "0")
            .env("npm_config_manage_package_manager_versions", "false")
            .spawn()
            .map_err(work::say("start the application"))
    }

    /// Whether a web application takes visitors. Of others, only their life is known.
    fn is_ready(&self, started: Instant) -> bool {
        match &self.spec.program {
            Some(p) => forward::reach(Path::new(&p.socket)).is_ok(),
            None => started.elapsed() > GOOD_START,
        }
    }

    fn end(&self, child: &mut Child) -> io::Result<()> {
        end(child, self.spec.program.is_some())
    }

    /// Follows the app until it ends, or ends it. Returns how it ended by itself.
    fn watch(&self, child: &mut Child, wish: Option<SystemTime>) -> io::Result<Option<End>> {
        let started = Instant::now();
        let mut told = false;
        loop {
            if let Some(status) = child.try_wait()? {
                if self.spec.program.is_some() {
                    let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
                }
                return Ok(Some(End::ByItself(status)));
            }
            if self.stopped() || self.restart_wish() != wish {
                self.end(child)?;
                return Ok(None);
            }
            if !told && self.is_ready(started) {
                told = true;
                self.tell(AppStatus::Running);
            }
            if !told && self.spec.program.is_some() && started.elapsed() > SLOWEST_START {
                self.end(child)?;
                return Ok(Some(End::NotListening));
            }
            self.limit_log();
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Answers visitors while the app is down.
    fn apologize(&self, time: Duration, wish: Option<SystemTime>) -> io::Result<()> {
        const PAGE: &str = "The app of this website is not running at the moment. Please try again later.\n";
        let until = Instant::now() + time;
        while !self.stopped() && self.restart_wish() == wish && Instant::now() < until {
            if self.spec.program.is_some() {
                // The other thread answers them.
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }
            // Changing the socket itself to not waiting would change it for the app too.
            let mut wait = [PollFd::new(&self.socket, PollFlags::IN)];
            if poll(&mut wait, Some(&Timespec { tv_sec: 0, tv_nsec: 300_000_000 }))? == 0 {
                continue;
            }
            let (mut visitor, _) = self.socket.accept()?;
            let limit = Some(Duration::from_millis(500));
            let answer = visitor
                .set_read_timeout(limit)
                .and_then(|()| visitor.set_write_timeout(limit))
                .and_then(|()| visitor.read(&mut [0; 16384]))
                .and_then(|_| {
                    write!(
                        visitor,
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nRetry-After: 60\r\nConnection: close\r\n\r\n{PAGE}",
                        PAGE.len()
                    )
                });
            // The visitor can have gone.
            drop(answer);
        }
        Ok(())
    }

    fn log_path(&self) -> PathBuf {
        self.home.join(&self.spec.log)
    }

    fn log(&self) -> io::Result<File> {
        let path = self.log_path();
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder)?;
        }
        OpenOptions::new().create(true).append(true).mode(0o600).open(path)
    }

    fn note(&self, text: &str) {
        if let Ok(mut log) = self.log() {
            let _ = writeln!(log, "[PanelKeel] {text}");
        }
    }

    /// The app keeps its log open, so the file is emptied, not replaced.
    fn limit_log(&self) {
        let path = self.log_path();
        if fs::metadata(&path).is_ok_and(|m| m.len() > LOG_SIZE) {
            let old = path.with_extension("log.1");
            let _ = fs::copy(&path, old).and_then(|_| OpenOptions::new().write(true).open(&path)?.set_len(0));
        }
    }
}

/// Gives the app time to finish what it is doing.
fn end(child: &mut Child, group: bool) -> io::Result<()> {
    let pid = Pid::from_child(child);
    // Once it has ended and was waited for, its number could belong to others. Its group's cannot,
    // as long as something is left in it.
    let all = |signal| if group { kill_process_group(pid, signal) } else { kill_process(pid, signal) };
    let _ = all(Signal::TERM);
    for _ in 0..50 {
        if child.try_wait()?.is_some() {
            if group {
                let _ = all(Signal::KILL);
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = all(Signal::KILL);
    child.wait().map(|_| ())
}
