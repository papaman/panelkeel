//! One job, as the customer. Reads it from standard input and answers on
//! standard output, one JSON line at a time.

use crate::runner::{Line, Task};
use crate::{app, git, history, keyring, libraries, limits, users, webapp, wordpress};
use panelkeel_proto::apps::{Found, Job, Packages};
use panelkeel_proto::write_message;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Results of jobs, with a message for the customer.
pub type Done<T = ()> = Result<T, String>;

/// How much of a log is shown.
const TAIL: u64 = 64 << 10;

const LOG_LIFE: Duration = Duration::from_secs(30 * 86400);

pub struct Out {
    pub home: PathBuf,
    log: Option<File>,
    log_path: Option<PathBuf>,
}

pub fn main() {
    let result = users::check_changed()
        .and_then(|home| limits::apply().map(|()| home))
        .map_err(|e| e.to_string())
        .and_then(|home| {
            let task: Task = serde_json::from_reader(io::stdin().lock()).map_err(|e| e.to_string())?;
            let log = if task.log.is_empty() {
                None
            } else {
                Some(open_log(&home.join(&task.log)).map_err(say("write the log"))?)
            };
            let log_path = log.is_some().then(|| home.join(&task.log));
            let out = Out { home, log, log_path };
            let result = run(&out, task.job);
            if let Err(e) = &result {
                out.note(e);
            }
            result
        });
    let _ = write_message(io::stdout(), &Line::End(Box::new(result)));
}

fn run(out: &Out, job: Job) -> Done<Found> {
    match job {
        Job::CreateRepository { root, source } => {
            git::create(out, Path::new(&root), source.as_ref()).map(|()| Found::Nothing)
        }
        Job::ReadRepositories { roots } => {
            Ok(Found::Repositories(roots.iter().map(|r| git::state(out, Path::new(r))).collect()))
        }
        Job::UpdateRepository { root, branch, rename_source, source } => {
            git::update(out, Path::new(&root), branch.as_deref(), rename_source.as_ref(), source.as_deref())
                .map(|()| Found::Nothing)
        }
        Job::Deploy { root } => {
            git::deploy(out, Path::new(&root)).map(|(branch, commit)| Found::Deployed { branch, commit })
        }
        Job::ReadRepository { root, ask } => {
            history::read(out, Path::new(&root), &ask).map(|h| Found::History(Box::new(h)))
        }
        Job::Libraries { language } => libraries::list(out, language).map(Found::Libraries),
        Job::FindLibraries { language, text } => libraries::find(out, language, &text).map(Found::Libraries),
        Job::ChangeLibrary { language, name, remove } => {
            libraries::change(out, language, &name, remove).map(|()| Found::Nothing)
        }
        Job::LookAtApps { paths } => Ok(Found::Apps(paths.iter().map(|p| app::look(Path::new(p))).collect())),
        Job::InstallPackages { path, kind } => install_packages(out, Path::new(&path), kind).map(|()| Found::Nothing),
        Job::ReadLog { path } => read_log(&out.home.join(path)).map(Found::Text),
        Job::WebApp(job) => webapp::run(out, job).map(Found::WebApp),
        Job::Keys(work) => keyring::run(out, work).map(Found::Keys),
        other => wordpress::run(out, other),
    }
}

/// Turns an error of the system into a message.
pub fn say(what: &str) -> impl Fn(io::Error) -> String + '_ {
    move |e| format!("Could not {what}: {e}.")
}

fn open_log(path: &Path) -> io::Result<File> {
    if let Some(folder) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
        for old in fs::read_dir(folder)?.flatten() {
            let age = old.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > LOG_LIFE) {
                let _ = fs::remove_file(old.path());
            }
        }
    }
    OpenOptions::new().create(true).append(true).mode(0o600).open(path)
}

fn read_log(path: &Path) -> Done<String> {
    let read = || -> io::Result<Vec<u8>> {
        // Anything else could keep us waiting.
        if !fs::metadata(path)?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(TAIL)))?;
        let mut text = Vec::new();
        file.take(TAIL).read_to_end(&mut text)?;
        Ok(text)
    };
    match read() {
        Ok(text) => Ok(String::from_utf8_lossy(&text).into_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(say("read the log")(e)),
    }
}

impl Out {
    #[cfg(test)]
    pub fn silent(home: &Path) -> Self {
        Self { home: home.into(), log: None, log_path: None }
    }

    /// Tells the customer what happens now.
    pub fn step(&self, text: &str) {
        let _ = write_message(io::stdout(), &Line::Step(text.into()));
        self.note(text);
    }

    pub fn note(&self, text: &str) {
        if let Some(mut log) = self.log.as_ref() {
            let _ = writeln!(log, "{text}");
        }
    }

    /// How long the log is, to read later what comes after that.
    pub fn log_size(&self) -> u64 {
        self.log.as_ref().and_then(|l| l.metadata().ok()).map_or(0, |m| m.len())
    }

    pub fn log_from(&self, start: u64) -> Option<String> {
        let mut text = Vec::new();
        // The log is only open for writing.
        let mut log = File::open(self.log_path.as_ref()?).ok()?;
        log.seek(SeekFrom::Start(start)).ok()?;
        log.take(16 * TAIL).read_to_end(&mut text).ok()?;
        Some(String::from_utf8_lossy(&text).into_owned())
    }

    /// Where the output of programs goes. Never to our own output, which the service reads.
    pub fn sink(&self) -> Stdio {
        self.log.as_ref().and_then(|l| l.try_clone().ok()).map_or_else(Stdio::null, Stdio::from)
    }

    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command.stdin(Stdio::null()).stdout(self.sink()).stderr(self.sink());
        command
    }

    pub fn run(&self, command: &mut Command, failed: &str) -> Done {
        let name = command.get_program().to_string_lossy().into_owned();
        match command.status() {
            Ok(s) if s.success() => Ok(()),
            Ok(_) => Err(failed.into()),
            Err(e) => Err(format!("{name} could not be started: {e}.")),
        }
    }
}

/// The folder of Python packages that belongs to an app.
pub fn environment(app: &Path) -> Option<PathBuf> {
    ["venv", ".venv"].iter().map(|n| app.join(n)).find(|p| p.join("bin/python").exists())
}

fn install_packages(out: &Out, path: &Path, kind: Packages) -> Done {
    match kind {
        Packages::Npm => {
            if !path.join("package.json").is_file() {
                return Err("The folder has no package.json.".into());
            }
            out.step("Installing the packages of package.json");
            out.run(
                out.command("/usr/bin/npm").args(["install", "--no-fund", "--no-audit"]).current_dir(path),
                "npm could not install the packages. The log says why.",
            )
        }
        Packages::Pip => {
            if !path.join("requirements.txt").is_file() {
                return Err("The folder has no requirements.txt.".into());
            }
            let packages = match environment(path) {
                Some(p) => p,
                None => {
                    out.step("Making a folder for the app's Python packages");
                    let new = path.join("venv");
                    out.run(
                        out.command("/usr/bin/python3").args(["-m", "venv"]).arg(&new),
                        "Python could not make a folder for packages. The log says why.",
                    )?;
                    new
                }
            };
            out.step("Installing the packages of requirements.txt");
            out.run(
                out.command(packages.join("bin/python"))
                    .args(["-m", "pip", "install", "--disable-pip-version-check", "-r", "requirements.txt"])
                    .current_dir(path),
                "pip could not install the packages. The log says why.",
            )
        }
    }
}
