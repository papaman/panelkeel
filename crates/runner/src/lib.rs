//! Starts the programs of others for the broker: hooks, and pages of plugins.
//!
//! The broker has no network and little access to the system, and these
//! programs may need both. So a small service of its own starts them. It
//! takes a path and arguments, never the text of a command, and only programs
//! that nobody but root can change.

mod path;
mod run;

pub use path::{trusted, trusted_program};
pub use run::run;

use panelkeel_proto::{next_message, write_message};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SOCKET: &str = "/run/panelkeel-runner/runner.sock";
const MAX_HEAD: u64 = 4 << 20;
const MAX_INPUT: u64 = 64 << 20;
/// Nothing runs longer than this, whatever the job says.
pub const LONGEST: Duration = Duration::from_secs(290);
/// For each of the two outputs.
pub const MOST_OUTPUT: u64 = 32 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// All of it: nothing comes from the service's own environment.
    pub env: BTreeMap<String, String>,
    pub folder: PathBuf,
    /// Runs as root without one.
    pub user: Option<User>,
    pub time_limit: Duration,
    /// For each of the two outputs. The program is stopped when it writes more.
    pub most_output: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// Nothing if a signal ended the program.
    pub code: Option<i32>,
    /// Why the program was stopped.
    pub stopped: Option<Stopped>,
    pub output: Vec<u8>,
    pub errors: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stopped {
    TimeLimit,
    TooMuchOutput,
    /// The runner went away. The program may have run in part.
    Lost,
}

/// Both directions send a line of JSON and then plain bytes, because input and output need not be text.
#[derive(Serialize, Deserialize)]
struct Head {
    job: Job,
    input: u64,
}

#[derive(Serialize, Deserialize)]
struct Tail {
    code: Option<i32>,
    stopped: Option<Stopped>,
    output: u64,
    errors: u64,
}

/// What the broker needs from this part. Tests have their own.
pub trait Runner: Send + Sync {
    /// The real path of a program that may run.
    fn check(&self, program: &Path) -> io::Result<PathBuf>;
    /// The real path of another file that only root can change.
    fn check_file(&self, file: &Path) -> io::Result<PathBuf>;
    /// Fails only if the program did not start.
    fn run(&self, job: &Job, input: &[u8]) -> io::Result<Done>;
}

/// The service on this machine.
pub struct Service(pub PathBuf);

impl Runner for Service {
    fn check(&self, program: &Path) -> io::Result<PathBuf> {
        trusted_program(program)
    }

    fn check_file(&self, file: &Path) -> io::Result<PathBuf> {
        trusted(file)
    }

    fn run(&self, job: &Job, input: &[u8]) -> io::Result<Done> {
        let mut stream = UnixStream::connect(&self.0)?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.set_read_timeout(Some(job.time_limit.min(LONGEST) + Duration::from_secs(10)))?;
        write_message(&mut stream, &Head { job: job.clone(), input: input.len() as u64 })?;
        stream.write_all(input)?;
        stream.shutdown(Shutdown::Write)?;
        // From here on it may have started.
        match answer(&stream) {
            Ok(done) => done.map_err(io::Error::other),
            Err(_) => Ok(Done { code: None, stopped: Some(Stopped::Lost), output: vec![], errors: vec![] }),
        }
    }
}

/// The inner error is the runner's own: it did not start the program.
fn answer(stream: &UnixStream) -> io::Result<Result<Done, String>> {
    let mut from = BufReader::new(stream);
    let tail = match next_message::<Result<Tail, String>>(&mut from, MAX_HEAD)? {
        Ok(tail) => tail,
        Err(why) => return Ok(Err(why)),
    };
    Ok(Ok(Done {
        code: tail.code,
        stopped: tail.stopped,
        output: exactly(&mut from, tail.output)?,
        errors: exactly(&mut from, tail.errors)?,
    }))
}

fn exactly(from: impl Read, length: u64) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    from.take(length).read_to_end(&mut all)?;
    if all.len() as u64 == length { Ok(all) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

/// Handles one request. The caller made sure that root is at the other end.
pub fn serve(stream: &UnixStream) -> io::Result<()> {
    let mut from = BufReader::new(stream);
    let Head { job, input } = next_message(&mut from, MAX_HEAD)?;
    if input > MAX_INPUT {
        return write_message(stream, &Err::<Tail, _>("the input is too long"));
    }
    let input = exactly(&mut from, input)?;
    let (program, user) = (job.program.display().to_string(), job.user.map_or(0, |u| u.uid));
    match run(&job, &input) {
        Ok(done) => {
            // Without its arguments and output, which can hold what a customer typed.
            panelkeel_log::info!("{program:?} ran as uid {user}: code {:?}, stopped {:?}", done.code, done.stopped);
            let tail = Tail {
                code: done.code,
                stopped: done.stopped,
                output: done.output.len() as u64,
                errors: done.errors.len() as u64,
            };
            write_message(stream, &Ok::<_, String>(tail))?;
            let mut to = stream;
            to.write_all(&done.output)?;
            to.write_all(&done.errors)
        }
        Err(e) => {
            panelkeel_log::error!("{program:?} did not start: {e}");
            write_message(stream, &Err::<Tail, _>(format!("{program:?} did not start: {e}")))
        }
    }
}
