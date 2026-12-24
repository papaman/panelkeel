//! The open socket: every local user may ask for an API function, for the
//! account they run as. A program without rights works on the function, and
//! only its operations reach the broker.

use anyhow::Context as _;
use nix::unistd::{Uid, User};
use panelkeel_broker::{Panel, record::Record, system::Linux};
use panelkeel_log::Context;
use panelkeel_proto::customer::{Answer, Ask, Function, MAX_ANSWER, PROGRAM, Refusal, Start, Step, TIME_LIMIT};
use panelkeel_proto::{Auth, Failure, MAX_MESSAGE, Op, Outcome, Reply, Request, next_message, read_message, session};
use panelkeel_proto::{customer, write_message};
use std::io::{self, BufReader, Read};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct Customers {
    program: PathBuf,
    uid: u32,
    gid: u32,
}

/// Ends with whatever needs it, so that nothing keeps running for a customer who left.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Customers {
    /// `others` are users that must not share anything with this program.
    pub fn new(uid: u32, others: &[u32]) -> anyhow::Result<Self> {
        if uid == 0 || others.contains(&uid) {
            anyhow::bail!("PANELKEEL_FUNCTION_UID must be a user of its own");
        }
        let user = User::from_uid(Uid::from_raw(uid))?.context("PANELKEEL_FUNCTION_UID is not a user")?;
        let program = std::env::current_exe()?.with_file_name(PROGRAM);
        Ok(Self { program, uid, gid: user.gid.as_raw() })
    }

    pub fn serve(&self, panel: &Panel<Linux>, stream: &UnixStream, uid: u32) -> io::Result<()> {
        let answer = match read_message(stream, MAX_MESSAGE) {
            Ok(Ask::WhoAmI) => {
                let _request = panelkeel_log::enter(Context::new(""));
                who(panel, uid)
            }
            Ok(Ask::Function(function)) => {
                let _request = panelkeel_log::enter(Context::new(&name(&function)));
                match self.run(panel, function, stream, uid) {
                    // The answer is on its way already.
                    Ok(None) => return Ok(()),
                    Ok(Some(refusal)) => Err(refusal),
                    Err(e) => {
                        panelkeel_log::error!("a function for uid {uid} did not finish: {e}");
                        Err(Refusal::Failed("The function did not finish. It may have been done in part.".into()))
                    }
                }
            }
            Err(e) => {
                write_message(stream, &Answer::Err(Refusal::AccessDenied))?;
                return Err(e);
            }
        };
        write_message(stream, &answer)
    }

    /// Without a refusal, the answer went to the customer.
    fn run(
        &self,
        panel: &Panel<Linux>,
        function: Function,
        customer: &UnixStream,
        uid: u32,
    ) -> io::Result<Option<Refusal>> {
        let user = match who(panel, uid) {
            Ok(user) => user.as_str().unwrap_or_default().to_owned(),
            Err(refusal) => return Ok(Some(refusal)),
        };
        let until = Instant::now() + TIME_LIMIT;
        let (ours, theirs) = UnixStream::pair()?;
        ours.set_write_timeout(Some(Duration::from_secs(10)))?;
        let started = Command::new(&self.program)
            .env_clear()
            .current_dir("/")
            .stdin(OwnedFd::from(theirs))
            .stdout(Stdio::null())
            // Without `gid` and `uid` it would run as root. Extra groups go with them.
            .gid(self.gid)
            .uid(self.uid)
            .spawn();
        let _program = match started {
            Ok(program) => Running(program),
            Err(e) => {
                panelkeel_log::error!("{} could not be started: {e}", self.program.display());
                return Ok(Some(Refusal::Failed("The function could not be started. Nothing was done.".into())));
            }
        };
        write_message(&ours, &Start { user, function })?;
        let mut from = BufReader::new(&ours);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            ours.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            match next_message(&mut from, MAX_MESSAGE)? {
                Step::Run(op) => write_message(&ours, &operation(panel, *op, uid))?,
                // Passed on as it is, so that root does not work on it.
                Step::Done => {
                    ours.shutdown(Shutdown::Write)?;
                    io::copy(&mut from.take(MAX_ANSWER), &mut &*customer)?;
                    return Ok(None);
                }
            }
        }
    }
}

/// What the log calls the request. Other names than real ones are left out.
fn name(f: &Function) -> String {
    let good = |s: &str| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let command = if f.older { "cpapi2" } else { "uapi" };
    if good(&f.module) && good(&f.function) { format!("{command} {} {}", f.module, f.function) } else { command.into() }
}

fn operation(panel: &Panel<Linux>, op: Op, uid: u32) -> Outcome {
    let request = Request { auth: Auth::LocalUser, op };
    let record = Record::begin(panel, &request, uid, panelkeel_log::current());
    let outcome = panel.handle_local_user(request, uid);
    record.end(&outcome);
    outcome
}

fn who(panel: &Panel<Linux>, uid: u32) -> Answer {
    match operation(panel, Op::Session(session::Op::WhoAmI), uid) {
        Ok(Reply::Session(session::Reply::User(user))) => Ok(user.into()),
        Err(Failure::Rejected(why)) => Err(Refusal::Failed(why)),
        _ => Err(Refusal::AccessDenied),
    }
}

/// Said to a user with too many open requests, without waiting for the question.
pub fn busy(stream: &UnixStream) {
    if stream.set_nonblocking(true).is_ok() {
        let _ = write_message(stream, &customer::Answer::Err(Refusal::Busy));
    }
}
