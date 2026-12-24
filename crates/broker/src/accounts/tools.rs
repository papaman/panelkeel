//! What an administrator does with many accounts at once, or to an account
//! from outside: demo accounts, websites without traffic left, logs to
//! download, messages to everyone, and root's password.

use super::*;
use crate::security::strength;
use crate::{Panel, access, access::Reach, mail, security, server, stats, store::Account};
use flate2::{Compression, write::GzEncoder};
use panelkeel_proto::{Reply as AnyReply, security::Use};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};

/// Written by our FTP server, see deploy/panelkeel-ftp.service.
const FTP_LOG: &str = "/var/log/panelkeel-ftp/transfers.log";
/// A line of the FTP log has a path in it, which has at most 4096 bytes, and escapes.
const MOST_LINE: u64 = 64 * 1024;

pub(crate) type Stream = Box<dyn Read + Send>;

pub trait System {
    /// The parts of a website's log, the oldest first.
    fn visit_log(&self, website: &str) -> io::Result<Vec<Stream>>;
    fn ftp_log(&self) -> io::Result<Vec<Stream>>;
}

/// Those of the files that exist.
fn open(paths: &[String]) -> io::Result<Vec<Stream>> {
    let mut found: Vec<Stream> = Vec::new();
    for path in paths {
        match File::open(path) {
            Ok(file) => found.push(Box::new(file)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

impl System for system::Linux {
    fn visit_log(&self, website: &str) -> io::Result<Vec<Stream>> {
        let logs = stats::logs(website).map(|log| crate::sites::log_path(&log));
        open(&logs.iter().flat_map(|l| [stats::older(l), l.clone()]).collect::<Vec<_>>())
    }
    fn ftp_log(&self) -> io::Result<Vec<Stream>> {
        open(&[format!("{FTP_LOG}.1"), FTP_LOG.into()])
    }
}

impl System for FakeSystem {
    fn visit_log(&self, website: &str) -> io::Result<Vec<Stream>> {
        let logs = stats::logs(website);
        let found = logs.iter().filter_map(|l| self.stats.logs.get(l));
        Ok(found.map(|t| Box::new(io::Cursor::new(t.clone())) as Stream).collect())
    }
    fn ftp_log(&self) -> io::Result<Vec<Stream>> {
        Ok(vec![Box::new(io::Cursor::new(self.accounts.ftp_log.clone()))])
    }
}

/// Copies the log. `only` are the logins whose lines count, or everything counts.
fn copy(parts: Vec<Stream>, only: Option<&BTreeSet<String>>, to: &mut impl Write) -> io::Result<()> {
    for mut part in parts {
        let Some(only) = only else {
            io::copy(&mut part, to)?;
            continue;
        };
        let mut part = BufReader::new(part);
        loop {
            let mut line = Vec::new();
            if part.by_ref().take(MOST_LINE).read_until(b'\n', &mut line)? == 0 {
                break;
            }
            // Address, a hyphen, the login. A login has no spaces.
            let login = line.split(|b| *b == b' ').nth(2);
            if login.and_then(|l| std::str::from_utf8(l).ok()).is_some_and(|l| only.contains(l)) {
                to.write_all(&from_the_folder(&line))?;
            }
        }
    }
    Ok(())
}

/// The FTP server knows a login's folder only as "/proc/NUMBER/fd/0" or as a mount of its own, see `ftp::hold_folder`.
/// That says nothing to a customer.
fn from_the_folder(line: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(line);
    let inside = |start: &str, end: &str| {
        let (before, rest) = text.split_once(&format!(" {start}/"))?;
        let (name, rest) = rest.split_once(end)?;
        name.bytes().all(|b| b.is_ascii_alphanumeric()).then(|| format!("{before} /{rest}").into_bytes())
    };
    let short = || inside("/proc", "/fd/0/").or_else(|| inside(crate::ftp::FOLDERS, "/folder/"));
    short().unwrap_or_else(|| line.to_vec())
}

// ---- demo accounts ----

/// Whoever signs in to a demo account sees everything and changes nothing, whatever way they came.
pub(super) fn demo_gate<S>(inner: &Inner<S>, caller: &Caller, op: &AnyOp) -> Result<(), Failure> {
    let demos = &inner.store.state.account_part.demos;
    if caller.reach != Reach::Own || !demos.contains(&caller.user) {
        return Ok(());
    }
    use sessions::Op as Of;
    // Hooks are the administrator's. What they stand around comes here on its own.
    let open = session::only_reads(op)
        || matches!(op, AnyOp::Session(Of::SignIn | Of::SignOut) | AnyOp::Plugins(plugins::Op::Menu))
        || matches!(op, AnyOp::Hooks(panelkeel_proto::hooks::Op::Before(_) | panelkeel_proto::hooks::Op::After { .. }));
    if open { Ok(()) } else { reject("This is a demo account, so nothing can be changed here.") }
}

fn set_demo<S: system::System>(p: &mut Inner<S>, account: String, demo: bool) -> Result<Reply, Failure> {
    let a = p.account(&account)?;
    let (suspended, allowed) = (a.suspension.is_some(), a.limits.shell);
    if demo && resellers::is_active(&p.store.state, &account) {
        return reject("This account is a reseller. Demo accounts show only the customers' side.");
    }
    p.save(|s| {
        let all = &mut s.account_part.demos;
        if demo {
            all.insert(account.clone())
        } else {
            all.remove(&account)
        };
    })?;
    // Its password is no secret, so it must not open the shell or the mailbox. FTP asks us each time.
    let shell = security::jail::shell(p, &account, allowed);
    if !suspended {
        p.system.set_shell(&account, shell).map_err(internal("change the shell"))?;
    }
    if demo {
        session::end_all(p, &account);
    }
    mail::account_suspended(p, &account, demo || suspended).map_err(internal("change the sign-in for mail"))?;
    Ok(Reply::Done)
}

// ---- operations under the lock ----

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let mine = |all: &BTreeSet<String>| all.iter().filter(|u| caller.manages(u)).cloned().collect::<BTreeSet<_>>();
    match op {
        Op::Demos => {
            caller.need("demo-setup")?;
            Ok(Reply::Names(mine(&p.store.state.account_part.demos)))
        }
        Op::SetDemo { account, demo } => {
            caller.need("demo-setup")?;
            set_demo(p, account, demo)
        }
        Op::OverTraffic => {
            caller.need("show-bandwidth")?;
            Ok(Reply::Names(mine(&p.store.state.stats.over_limit)))
        }
        Op::ReopenWebsites => {
            caller.need("limit-bandwidth")?;
            let all = mine(&p.store.state.stats.over_limit);
            for user in &all {
                stats::reopen(p, user).map_err(internal("open the websites"))?;
            }
            Ok(Reply::Names(all))
        }
        Op::LogRetention => {
            let all = p.scope(caller, &None, "list-accts")?;
            let days = |user: &str| stats::archive_days(&p.store.state, user);
            let one = |(user, a): (String, Account)| Retention { days: days(&user), user, domain: a.domain };
            let default_days = crate::stats::server_days(&p.store.state);
            Ok(Reply::Retention { default_days, accounts: all.into_iter().map(one).collect() })
        }
        Op::SetRootPassword { password } => {
            caller.need("all")?;
            validate::password(&password.0).map_err(Failure::Rejected)?;
            // Undocumented which of the kinds of passwords it is. The strictest that fits is that of accounts.
            strength::require(p, Use::Passwd, &password.0)?;
            p.system.set_password("root", &password.0).map_err(internal("change the password"))?;
            // It is the system's own. The panel may have another one, see `session::set_root_password`.
            let opens_panel = p.store.state.session.root_password.is_none();
            if opens_panel {
                // A session is good only as long as the password that began it.
                session::end_all(p, "root");
            }
            Ok(Reply::RootPassword { opens_panel })
        }
        _ => Err(Failure::AccessDenied),
    }
}

// ---- operations that take long ----

/// Who gets a letter. Someone without an address stays in the list, so that the caller learns it.
fn readers<S>(p: &Inner<S>, caller: &Caller, to: Readers) -> Vec<Reader> {
    let state = &p.store.state;
    let own = |a: &Account, user: &str| a.owner == caller.user || a.owner == user;
    let wanted = |user: &str, a: &Account| match to {
        Readers::Own => own(a, user),
        Readers::All => true,
        Readers::Resellers => resellers::is_active(state, user),
    };
    let all = state.accounts.iter().filter(|(user, a)| wanted(user, a));
    all.map(|(user, a)| Reader { user: user.clone(), address: a.contact_email.clone(), sent: false }).collect()
}

fn check_letter(letter: &Letter) -> Result<(), Failure> {
    validate::line("name of the sender", &letter.sender_name, 100).map_err(Failure::Rejected)?;
    validate::line("subject", &letter.subject, 200).map_err(Failure::Rejected)?;
    if letter.sender.is_empty() || validate::email(&letter.sender).is_err() || !letter.sender.is_ascii() {
        return reject("The address of the sender is not valid.");
    }
    if letter.subject.trim().is_empty() || letter.text.trim().is_empty() {
        return reject("The message needs a subject and a text.");
    }
    let odd = |c: char| c.is_control() && !['\n', '\r', '\t'].contains(&c);
    if letter.text.len() > 200_000 || letter.text.chars().any(odd) {
        return reject("The message can have up to 200,000 characters of plain text.");
    }
    Ok(())
}

impl<S: system::System> Panel<S> {
    pub(crate) fn write_to(&self, caller: &Caller, to: Readers, letter: &Letter, send: bool) -> Result<Reply, Failure> {
        // Undocumented: it reaches people that the caller may not even see.
        caller.need("all")?;
        check_letter(letter)?;
        let (machine, host, mut all) = {
            let p = self.lock();
            (p.system.machine(), p.system.hostname(), readers(&p, caller, to))
        };
        if !send {
            return Ok(Reply::Readers(all));
        }
        if !machine.has_mail() {
            return reject("No mail server is set up on this server.");
        }
        for one in all.iter_mut().filter(|r| !r.address.is_empty()) {
            let text = server::letter(&host, &one.address, letter);
            // Exim keeps the messages and delivers them one after the other.
            match machine.send_message(&one.address, &text) {
                Ok(()) => one.sent = true,
                Err(e) => panelkeel_log::error!("the message to {} could not be sent: {e}", one.user),
            }
        }
        Ok(Reply::Readers(all))
    }

    /// Answers with the open end of a pipe.
    pub(crate) fn send_log(&self, caller: &Caller, op: AnyOp) -> Result<(AnyReply, Option<File>), Failure> {
        let (parts, only) = {
            let p = self.lock();
            session::gate(caller, &op)?;
            gate(&p, caller, &op)?;
            access::check(&p, caller, &op)?;
            let AnyOp::Accounts(Op::Log { account, what }) = op else { return Err(Failure::AccessDenied) };
            caller.may_use(&account)?;
            p.account(&account)?;
            match what {
                Log::Visits { domain } => {
                    let site = stats::website(&p, &account, &domain)?.name;
                    (p.system.visit_log(&site).map_err(internal("read the log"))?, None)
                }
                Log::Ftp => {
                    let mut logins: BTreeSet<String> = p.ftp_logins(&account);
                    logins.insert(account);
                    (p.system.ftp_log().map_err(internal("read the log"))?, Some(logins))
                }
            }
        };
        let (from, to) = io::pipe().map_err(internal("make a pipe"))?;
        std::thread::spawn(move || {
            let mut to = GzEncoder::new(to, Compression::default());
            // A browser that goes away closes the pipe, which ends this.
            if let Err(e) = copy(parts, only.as_ref(), &mut to).and_then(|()| to.finish().map(|_| ())) {
                panelkeel_log::warn!("a log was not sent to its end: {e}");
            }
        });
        Ok((AnyReply::AccountPart(Reply::Log), Some(File::from(std::os::fd::OwnedFd::from(from)))))
    }
}
