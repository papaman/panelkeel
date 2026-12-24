//! Work on the customers' files. This part checks who asks and for which
//! account, and starts a program that becomes the account's user before it
//! looks at the home directory. Nothing here opens a file in one.

use crate::security::{strength, twofactor};
use crate::settings::{Key, KeyKind};
use crate::{Caller, FakeSystem, Inner, Panel, access, internal, record, reject, session, system};
use panelkeel_proto::security::Use;
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Reply as AnyReply, Request, files::*, write_message};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Less than the panel's own programs wait for an answer.
const LONGEST: Duration = Duration::from_secs(100);
/// How long a transfer may stand still.
const STILL: Duration = Duration::from_secs(60);
/// The longest transfer.
const LONGEST_TRANSFER: Duration = Duration::from_secs(6 * 3600);
const MOST_ANSWER: u64 = 60 << 20;

/// At the same time, for one account and for all. So one customer cannot take
/// every connection to the broker.
const WORK: (usize, usize) = (6, 48);
const TRANSFERS: (usize, usize) = (4, 32);

/// Whose home, and as whom to work there.
#[derive(Debug, Clone)]
pub struct Who {
    pub user: String,
    pub home: String,
    pub uid: u32,
    pub gid: u32,
}

const TRASH_DAYS: Key = Key::main("empty_trash_days", KeyKind::NumberOr(0, 3650, "disabled"), "disabled", "files");
pub const SETTINGS: &[Key] = &[TRASH_DAYS];

type Answer = Result<Reply, String>;

/// What this part does to the operating system. It runs without the broker's
/// lock, because it can take long.
pub trait Worker: Send + Sync {
    fn run(&self, who: &Who, work: Work) -> io::Result<Answer>;
    /// Passes a file between a connection and the program. An error means
    /// that the connection is of no more use.
    fn transfer(&self, who: &Who, work: Work, with: &UnixStream) -> io::Result<Answer>;
}

pub trait System {
    fn worker(&self) -> Arc<dyn Worker>;
}

pub(crate) struct Program;

/// The program at work. It ends together with this.
struct Running {
    child: Arc<Mutex<Child>>,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    note: record::Command,
    /// Dropped at the end, which stops the watch.
    _watch: mpsc::Sender<()>,
}

fn program() -> io::Result<PathBuf> {
    match std::env::var_os("PANELKEEL_FILES") {
        Some(path) => Ok(path.into()),
        None => Ok(std::env::current_exe()?.with_file_name("panelkeel-files")),
    }
}

impl Running {
    fn start(who: &Who, work: &Work, longest: Duration) -> io::Result<Self> {
        if who.uid < system::MIN_UID || who.gid < system::MIN_UID {
            return Err(io::Error::other("not an account's user"));
        }
        let program = program()?;
        let mut args = vec![who.home.clone(), who.uid.to_string(), who.gid.to_string()];
        if matches!(work, Work::Scan { .. }) {
            args.push(crate::protection::viruses::socket().into());
        }
        let note = record::Command::new(&program.to_string_lossy(), &args);
        let mut child = Command::new(&program)
            .args(&args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .inspect_err(|e| note.failed(&e.to_string()))?;
        let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::Error::other("no pipes"));
        };
        let child = Arc::new(Mutex::new(child));
        let (watch, end) = mpsc::channel::<()>();
        let watched = child.clone();
        std::thread::spawn(move || {
            if end.recv_timeout(longest) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = watched.lock().unwrap_or_else(|e| e.into_inner()).kill();
            }
        });
        let mut line = serde_json::to_vec(work)?;
        line.push(b'\n');
        // If it ended already, its answer says more than this error.
        let _ = input.write_all(&line);
        Ok(Self { child, input: Some(input), output: BufReader::new(output), note, _watch: watch })
    }

    fn answer(&mut self) -> io::Result<Answer> {
        let mut line = Vec::new();
        (&mut self.output).take(MOST_ANSWER).read_until(b'\n', &mut line)?;
        if line.last() == Some(&b'\n') {
            return Ok(serde_json::from_slice(&line)?);
        }
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = child.kill();
        let status = child.wait()?;
        let mut why = String::new();
        if let Some(errors) = child.stderr.take() {
            errors.take(4096).read_to_string(&mut why)?;
        }
        self.note.failed(&format!("{status}: {why}"));
        if std::os::unix::process::ExitStatusExt::signal(&status) == Some(9) {
            return Ok(Err("This took too long and was stopped. A part of it may be done.".into()));
        }
        Err(io::Error::other(format!("the program for files ended without an answer ({status}): {}", why.trim())))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.input.take();
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        // After its answer there is nothing left to do.
        let _ = child.kill();
        let _ = child.wait();
        self.note.tool(true, "");
    }
}

impl Worker for Program {
    fn run(&self, who: &Who, work: Work) -> io::Result<Answer> {
        Running::start(who, &work, LONGEST)?.answer()
    }

    fn transfer(&self, who: &Who, work: Work, with: &UnixStream) -> io::Result<Answer> {
        let mut running = Running::start(who, &work, LONGEST_TRANSFER)?;
        let first = running.answer()?;
        let Ok(reply) = &first else { return Ok(first) };
        with.set_read_timeout(Some(STILL))?;
        with.set_write_timeout(Some(STILL))?;
        let size = match reply {
            Reply::Entry(entry) => entry.size,
            Reply::Dav(dav::Reply::Sending { length, .. }) => *length,
            // Nothing follows.
            Reply::Dav(dav::Reply::Refused(_)) => return Ok(first),
            _ => 0,
        };
        let begin: Outcome = first.clone().map(AnyReply::Files).map_err(Failure::Rejected);
        write_message(with, &begin)?;
        let mut stream = with;
        if matches!(work, Work::Send { .. } | Work::Dav(dav::Work { act: dav::Act::Send { .. }, .. })) {
            let sent = io::copy(&mut (&mut running.output).take(size), &mut stream)?;
            // An answer now would look like a part of the file.
            return if sent == size { Ok(Ok(Reply::Done)) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
        }
        let copied = match &mut running.input {
            Some(input) => io::copy(&mut stream, input),
            None => Ok(0),
        };
        match copied {
            // The program stopped reading, and says why.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                let _ = with.shutdown(Shutdown::Read);
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        running.input.take();
        running.answer()
    }
}

impl System for system::Linux {
    fn worker(&self) -> Arc<dyn Worker> {
        Arc::new(Program)
    }
}

/// The tests' homes: folders in a temporary one, and no other user.
pub struct Fake(pub Arc<Homes>);

pub struct Homes {
    pub root: PathBuf,
}

impl Default for Fake {
    fn default() -> Self {
        let name = crate::random_text(16, b"abcdefghijklmnopqrstuvwxyz").unwrap_or_default();
        Self(Arc::new(Homes { root: std::env::temp_dir().join(format!("panelkeel-test-{name}")) }))
    }
}

impl Drop for Homes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Homes {
    pub fn home(&self, user: &str, shown: &str) -> panelkeel_files::Home {
        let root = self.root.join(user);
        let _ = std::fs::create_dir_all(root.join("public_html"));
        panelkeel_files::Home {
            root,
            shown: shown.into(),
            uid: rustix::process::getuid().as_raw(),
            zone: *chrono::Local::now().offset(),
            users: HashMap::new(),
            groups: HashMap::new(),
            scanner: panelkeel_files::viruses::pretend().ok(),
        }
    }
}

impl Worker for Homes {
    fn run(&self, who: &Who, work: Work) -> io::Result<Answer> {
        Ok(self.home(&who.user, &who.home).run(work))
    }
    fn transfer(&self, _: &Who, _: Work, _: &UnixStream) -> io::Result<Answer> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl System for FakeSystem {
    fn worker(&self) -> Arc<dyn Worker> {
        self.files.0.clone()
    }
}

/// How much is going on now.
#[derive(Default)]
pub(crate) struct Busy(Mutex<HashMap<(String, bool), usize>>);

pub(crate) struct Place<'a>(&'a Busy, (String, bool));

impl Busy {
    pub(crate) fn enter(&self, user: &str, transfer: bool) -> Result<Place<'_>, Failure> {
        let (most, most_together) = if transfer { TRANSFERS } else { WORK };
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let together: usize = all.iter().filter(|((_, t), _)| *t == transfer).map(|(_, n)| n).sum();
        let key = (user.to_owned(), transfer);
        let mine = all.entry(key.clone()).or_default();
        if *mine >= most || together >= most_together {
            return reject("Too much is going on with files at the same time. Try again in a moment.");
        }
        *mine += 1;
        Ok(Place(self, key))
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut all = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        match all.get_mut(&self.1) {
            Some(n) if *n > 1 => *n -= 1,
            _ => drop(all.remove(&self.1)),
        }
    }
}

/// Whether the operation needs `Panel::transfer`.
pub fn is_transfer(op: &AnyOp) -> bool {
    match op {
        AnyOp::Files(op) => op.work.is_transfer(),
        AnyOp::Dav { act, .. } => act.is_transfer(),
        _ => false,
    }
}

pub(crate) type Ready = (Arc<dyn Worker>, Who);

/// Whom to become for work on an account's files.
pub(crate) fn who<S: system::System>(p: &Inner<S>, user: &str) -> Result<Ready, Failure> {
    if p.account(user)?.suspension.is_some() {
        return reject("The account is suspended.");
    }
    who_ever(p, user)
}

/// Also for suspended accounts.
pub(crate) fn who_ever<S: system::System>(p: &Inner<S>, user: &str) -> Result<Ready, Failure> {
    let a = p.account(user)?;
    let gid = p.system.group_id(user).map_err(internal("look up the group"))?;
    Ok((p.system.worker(), Who { user: user.into(), home: a.home.clone(), uid: a.uid, gid }))
}

fn outcome(answer: io::Result<Answer>) -> Outcome {
    let answer = answer.map_err(internal("work on the files"))?;
    answer.map(AnyReply::Files).map_err(Failure::Rejected)
}

impl<S: system::System> Panel<S> {
    /// Deletes from every account's trash what is too old. Runs once a day, as the account's user.
    pub fn empty_old_trash(&self) {
        let (days, all) = {
            let p = self.lock();
            let Some(days) = p.store.state.settings.maybe(&TRASH_DAYS) else { return };
            let all: Vec<Ready> = p.store.state.accounts.keys().filter_map(|u| who_ever(&p, u).ok()).collect();
            (days as u32, all)
        };
        for (worker, who) in all {
            let wrong = match worker.run(&who, Work::EmptyTrash { older_than: days }) {
                Ok(Ok(_)) => continue,
                Ok(Err(why)) => why,
                Err(e) => e.to_string(),
            };
            panelkeel_log::warn!("the trash of {} was not emptied: {wrong}", who.user);
        }
    }

    /// Checks the caller under the lock, and gives it back before the work.
    pub(crate) fn work_on_files(
        &self,
        inner: std::sync::MutexGuard<'_, Inner<S>>,
        caller: &Caller,
        op: AnyOp,
    ) -> Outcome {
        session::gate(caller, &op)?;
        access::check(&inner, caller, &op)?;
        let AnyOp::Files(Op { account, work }) = op else { return Err(Failure::AccessDenied) };
        caller.may_use(&account)?;
        match &work {
            // Its folder comes from the broker: `dav`.
            Work::Dav(_) => return Err(Failure::AccessDenied),
            Work::Folder(folders::Work::AddUser { password, .. }) => {
                strength::require(&inner, Use::Htaccess, &password.0)?;
            }
            Work::Key(keys::Work::Make { passphrase: Some(p), .. }) => strength::require(&inner, Use::Sshkey, &p.0)?,
            _ => {}
        }
        let (worker, who) = who(&inner, &account)?;
        drop(inner);
        let _place = self.busy.enter(&account, false)?;
        outcome(worker.run(&who, work))
    }

    /// Sends or receives a file. Both directions begin with an answer. Then
    /// comes the file, and then the answer that this returns.
    pub fn transfer(&self, request: Request, peer_is_root: bool, with: &UnixStream) -> io::Result<Outcome> {
        if matches!(request.op, AnyOp::Dav { .. }) {
            return self.transfer_for_dav(request, with);
        }
        let ready = || {
            let verified = self.check_password(&request.auth)?;
            let mut inner = self.lock();
            let caller = inner.authenticate(&request.auth, peer_is_root, verified)?;
            crate::session::was_used(&mut inner, &caller);
            twofactor::gate(&inner, &caller, &request.op)?;
            session::gate(&caller, &request.op)?;
            access::check(&inner, &caller, &request.op)?;
            let AnyOp::Files(op) = &request.op else { return Err(Failure::AccessDenied) };
            if matches!(op.work, Work::Dav(_)) {
                return Err(Failure::AccessDenied);
            }
            caller.may_use(&op.account)?;
            who(&inner, &op.account)
        };
        let (worker, who) = match ready() {
            Ok(ready) => ready,
            Err(e) => return Ok(Err(e)),
        };
        let AnyOp::Files(op) = request.op else { return Ok(Err(Failure::AccessDenied)) };
        let _place = match self.busy.enter(&op.account, true) {
            Ok(place) => place,
            Err(e) => return Ok(Err(e)),
        };
        worker.transfer(&who, op.work, with).map(|answer| outcome(Ok(answer)))
    }
}
