//! Shells in the browser. This part decides who gets one, and connects the web
//! service with `panelkeel-apps terminals`. The broker itself never sees what
//! goes through a terminal.

use crate::security::jail;
use crate::{Caller, FakeSystem, Inner, Panel, session::How, system};
use crate::{access, internal, reject};
use panelkeel_proto::apps::Who;
use panelkeel_proto::security::Shell;
use panelkeel_proto::terminal::{Answer, Ask, Op, SOCKET, Size};
use panelkeel_proto::{Failure, Op as AnyOp, Reply, write_message};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The way to the service that starts shells.
pub trait Door: Send + Sync {
    fn open(&self, ask: &Ask) -> io::Result<Result<File, String>>;
}

/// What this part does to the operating system.
pub trait System {
    /// Shared, because it is used without the broker's lock.
    fn terminals(&self) -> Arc<dyn Door>;
}

struct Socket;

impl Door for Socket {
    fn open(&self, ask: &Ask) -> io::Result<Result<File, String>> {
        let path = std::env::var_os("PANELKEEL_TERMINAL_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from);
        let stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        write_message(&stream, ask)?;
        // One byte at a time: what follows the line is what the shell prints. All of it in one time,
        // because the customer could send it slowly.
        let end = Instant::now() + Duration::from_secs(15);
        let mut line = Vec::new();
        let mut byte = [0];
        while line.len() < 4096 {
            let left = end.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            (&stream).read_exact(&mut byte)?;
            if byte == *b"\n" {
                break;
            }
            line.push(byte[0]);
        }
        // The customer's side writes the answer, so nothing depends on it except this terminal.
        let answer: Answer = serde_json::from_slice(&line)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(answer.map(|()| File::from(OwnedFd::from(stream))))
    }
}

impl System for system::Linux {
    fn terminals(&self) -> Arc<dyn Door> {
        Arc::new(Socket)
    }
}

/// Opens an empty file and remembers for whom.
#[derive(Default)]
pub struct FakeDoor(pub std::sync::Mutex<Vec<(String, Size)>>);

#[derive(Default)]
pub struct Fake(pub Arc<FakeDoor>);

impl Door for FakeDoor {
    fn open(&self, ask: &Ask) -> io::Result<Result<File, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push((ask.who.user.clone(), ask.size));
        File::open("/dev/null").map(Ok)
    }
}

impl System for FakeSystem {
    fn terminals(&self) -> Arc<dyn Door> {
        self.terminal.0.clone()
    }
}

/// Asked when a terminal opens, and again and again while it is open.
fn may_have_one<S: system::System>(inner: &Inner<S>, caller: &Caller, account: &str) -> Result<Who, Failure> {
    // Only the person in front of the panel. A token or a stolen password for the API must not become a shell, and
    // who manages the account opens a session in it, which the log shows.
    if !matches!(caller.how, How::Session(_)) || caller.user != account || caller.program {
        return Err(Failure::AccessDenied);
    }
    let who = inner.who(account)?;
    match jail::of(inner, account)? {
        Shell::None => reject("The account has no shell. The provider of the server can open one."),
        Shell::Restricted | Shell::Full => Ok(who),
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn terminal(&self, caller: &Caller, op: AnyOp) -> Result<(Reply, Option<File>), Failure> {
        let (ask, door) = {
            let inner = self.lock();
            crate::session::gate(caller, &op)?;
            access::check(&inner, caller, &op)?;
            crate::accounts::moving::not_moving(&inner, &op)?;
            let AnyOp::Terminal(op) = op else { return Err(Failure::AccessDenied) };
            let who = may_have_one(&inner, caller, op.account())?;
            match op {
                Op::StillOpen { .. } => return Ok((Reply::Done, None)),
                Op::Open { size, .. } => (Ask { who, size: size.sound() }, inner.system.terminals()),
            }
        };
        let file = door.open(&ask).map_err(internal("open a terminal"))?.map_err(Failure::Rejected)?;
        Ok((Reply::Done, Some(file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{HERE, Pair, alice, ask, pair, panel, session, shift_all};
    use panelkeel_proto::security::Op as Security;
    use panelkeel_proto::{Auth, Request, session as sessions};

    const SIZE: Size = Size { columns: 80, rows: 24 };

    fn set_shell(p: &Panel<FakeSystem>, set: Shell) {
        let op = AnyOp::Security(Security::Shell { user: "alice".into(), set: Some(set) });
        p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
    }

    fn open(p: &Panel<FakeSystem>, auth: Auth, account: &str) -> Result<bool, Failure> {
        let op = AnyOp::Terminal(Op::Open { account: account.into(), size: SIZE });
        let (outcome, file) = p.handle_with_file(Request { auth, op }, false);
        outcome.map(|_| file.is_some())
    }

    #[test]
    fn only_a_person_with_a_session_and_a_shell_gets_one() {
        let (p, _d) = panel();
        let mine: Pair = pair(ask(&p, alice(), AnyOp::Session(sessions::Op::SignIn)));
        let me = || session(&mine, HERE);
        let still = |used| ask(&p, me(), AnyOp::Terminal(Op::StillOpen { account: "alice".into(), used }));
        assert!(matches!(open(&p, me(), "alice"), Err(Failure::Rejected(m)) if m.contains("no shell")));
        set_shell(&p, Shell::Restricted);
        assert_eq!(open(&p, me(), "alice"), Ok(true));
        assert!(still(true).is_ok());
        // The password itself, somebody else's account, and the administrator without a session of the account.
        assert_eq!(open(&p, alice(), "alice"), Err(Failure::AccessDenied));
        assert!(open(&p, me(), "bob").is_err());
        let op = AnyOp::Terminal(Op::Open { account: "alice".into(), size: SIZE });
        assert!(p.handle(Request { auth: Auth::LocalRoot, op }, true).is_err());
        set_shell(&p, Shell::None);
        assert!(still(true).is_err(), "an open one ends with the shell");
        assert_eq!(p.lock().system.terminal.0.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn an_open_terminal_does_not_keep_the_session_alive_by_itself() {
        let (p, _d) = panel();
        set_shell(&p, Shell::Full);
        let mine: Pair = pair(ask(&p, alice(), AnyOp::Session(sessions::Op::SignIn)));
        let still = |used| {
            ask(&p, session(&mine, HERE), AnyOp::Terminal(Op::StillOpen { account: "alice".into(), used })).is_ok()
        };
        shift_all(&p, 10 * 60);
        assert!(still(false));
        shift_all(&p, 10 * 60);
        assert!(!still(false), "nobody typed for 20 minutes");
        let mine: Pair = pair(ask(&p, alice(), AnyOp::Session(sessions::Op::SignIn)));
        let still = |used| {
            ask(&p, session(&mine, HERE), AnyOp::Terminal(Op::StillOpen { account: "alice".into(), used })).is_ok()
        };
        shift_all(&p, 10 * 60);
        assert!(still(true));
        shift_all(&p, 10 * 60);
        assert!(still(false), "typing is use");
    }
}
