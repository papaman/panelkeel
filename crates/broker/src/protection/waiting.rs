//! Mailboxes where mail from unknown senders waits until they confirm it.
//!
//! The broker says which mailboxes, for Exim. Everything else is in the home
//! directory, and a program that runs as the account works on it.

use super::Panel;
use crate::mail::Owner;
use crate::{Caller, FakeSystem, Inner, files, record, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::protection::{Op, Reply};
use panelkeel_proto::verify::{self, Work};
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const LONGEST: Duration = Duration::from_secs(100);
const MOST_ANSWER: u64 = 16 << 20;

pub type Answer = Result<verify::Reply, String>;

/// Whose mailbox: the owner, its address, and whether it is the account's main one.
pub struct Mailbox {
    pub owner: Owner,
    pub address: String,
    pub main: bool,
}

/// Runs without the broker's lock, because it can take long.
pub trait Worker: Send + Sync {
    fn run(&self, mailbox: &Mailbox, work: Work) -> io::Result<Answer>;
}

struct Program;

impl Worker for Program {
    fn run(&self, m: &Mailbox, work: Work) -> io::Result<Answer> {
        if m.owner.uid < system::MIN_UID || m.owner.gid < system::MIN_UID {
            return Err(io::Error::other("not an account's user"));
        }
        let program = match std::env::var_os("PANELKEEL_VERIFY") {
            Some(path) => path.into(),
            None => std::env::current_exe()?.with_file_name(verify::PROGRAM),
        };
        let note = record::Command::new(&program.to_string_lossy(), &["work", &m.address]);
        let mut child = Command::new(&program)
            .arg("work")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .envs([("HOME", m.owner.home.as_str()), ("BOX", &m.address), ("BOX_MAIN", if m.main { "1" } else { "0" })])
            .current_dir("/")
            // This also gives up root's other groups.
            .uid(m.owner.uid)
            .gid(m.owner.gid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .inspect_err(|e| note.failed(&e.to_string()))?;
        let (Some(mut input), Some(output), Some(errors)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(io::Error::other("no pipes"));
        };
        // The program reads everything before it writes. If it ended already, its answer says more than this error.
        let _ = input.write_all(&serde_json::to_vec(&work)?);
        drop(input);
        let (send, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut text = vec![];
            let read = output.take(MOST_ANSWER).read_to_end(&mut text);
            let _ = send.send(read.map(|_| text));
        });
        let text = answer.recv_timeout(LONGEST);
        if text.is_err() {
            let _ = child.kill();
        }
        let mut why = String::new();
        let _ = errors.take(4096).read_to_string(&mut why);
        // Its output ended, or it was stopped.
        let _ = child.kill();
        let status = child.wait()?;
        note.tool(text.is_ok(), &why);
        let text = text.map_err(|_| io::Error::other("the program for waiting mail took too long"))??;
        serde_json::from_slice(&text).map_err(|e| io::Error::other(format!("{status}, {e}: {}", why.trim())))
    }
}

pub trait System {
    fn waiting_mail(&self) -> Arc<dyn Worker>;
}

impl System for system::Linux {
    fn waiting_mail(&self) -> Arc<dyn Worker> {
        Arc::new(Program)
    }
}

/// The real program's code, in the tests' homes, with a mail server that takes everything.
impl Worker for files::Homes {
    fn run(&self, m: &Mailbox, work: Work) -> io::Result<Answer> {
        let mut mailbox = panelkeel_verify::Mailbox::new(&self.root.join(&m.owner.user), &m.address, m.main, true)
            .map_err(io::Error::other)?;
        mailbox.exim = "/bin/true".into();
        Ok(mailbox.run(work))
    }
}

impl System for FakeSystem {
    fn waiting_mail(&self) -> Arc<dyn Worker> {
        self.files.0.clone()
    }
}

impl<S: system::System> Inner<S> {
    /// The mailbox as the state names it: an address, or the account's own name.
    fn waiting_mailbox(&self, account: &str, address: &str) -> Result<(String, Mailbox), Failure> {
        let Some(host) = self.system.mail_host() else {
            return reject("No mail server is set up on this server.");
        };
        let name = self.own_mailbox(account, address)?;
        let owner = self.mail_owner(account)?;
        let main = name == account;
        let address = if main { format!("{account}@{host}") } else { name.clone() };
        Ok((name, Mailbox { owner, address, main }))
    }
}

pub(crate) fn run<S: system::System>(p: &Panel<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::WaitingBoxes { account } => {
            let inner = p.lock();
            let m = inner.mail_of(&account);
            let own = |a: &&String| caller.mailbox.as_ref().is_none_or(|own| own == *a);
            let all = std::iter::once(&account).chain(m.boxes.keys()).filter(own);
            Ok(Reply::WaitingBoxes(all.map(|a| (a.clone(), m.waiting.contains(a))).collect()))
        }
        Op::SetWaiting { account, address, on } => {
            let mut inner = p.lock();
            let (name, _) = inner.waiting_mailbox(&account, &address)?;
            inner.change_mail(&account, |m| {
                if on {
                    m.waiting.insert(name);
                } else {
                    m.waiting.remove(&name);
                }
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::Waiting { account, address, work } => {
            let (worker, mailbox) = {
                let inner = p.lock();
                if inner.account(&account)?.suspension.is_some() {
                    return reject("The account is suspended.");
                }
                let (_, mailbox) = inner.waiting_mailbox(&account, &address)?;
                if let Work::Save(settings) = &work {
                    // Or questions could go out in the name of another customer.
                    for a in settings.from_addresses.iter().filter(|a| **a != mailbox.address) {
                        if caller.mailbox.is_some() {
                            return reject("Questions can go out only in the name of this mailbox.");
                        }
                        inner.own_address(&account, a)?;
                    }
                }
                (inner.system.waiting_mail(), mailbox)
            };
            let _place = p.busy.enter(&account, false)?;
            let answer = worker.run(&mailbox, work).map_err(crate::internal("work on the waiting mail"))?;
            answer.map(Reply::Waiting).map_err(Failure::Rejected)
        }
        _ => Err(Failure::AccessDenied),
    }
}
