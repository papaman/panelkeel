//! FTP accounts. The FTP server asks this program about every login, so that
//! no password is kept twice and a suspension works at once.

pub(crate) mod copy;

use crate::files::{Who, Worker};
use crate::mail::{hash_password, rules};
use crate::security::{guard, strength};
use crate::session::{NOBODY, REFUSAL_TIME, password_fits};
use crate::{
    Caller, FakeSystem, Inner, Panel, features, internal, now, people, random_text, record, reject, store, system,
};
use panelkeel_proto::files::{Reply as FilesReply, Work};
use panelkeel_proto::ftp::{Login, Op, Reply, Session, State as Doing};
use panelkeel_proto::mail::NewPassword;
use panelkeel_proto::people::Service as Part;
use panelkeel_proto::security::{Service as Guarded, Use};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

const PROGRAM: &str = "pure-ftpd";
/// A question holds a name, a password and addresses.
const MOST_QUESTION: u64 = 8192;
/// Who has no password. This user and group own nothing, so they read only what everyone may read.
/// The number is reserved by Debian for nobody else, and high enough for the server's rule against system users.
pub(crate) const VISITOR: u32 = 65_533;
const VISITORS: &str = "anonymous";
const PUBLIC: &str = "public_ftp";

/// By account, then login.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub accounts: BTreeMap<String, BTreeMap<String, Stored>>,
    /// Accounts whose `public_ftp` is open to everyone.
    pub visitors: BTreeSet<String>,
}

impl State {
    pub(crate) fn has(&self, account: &str) -> bool {
        self.accounts.get(account).is_some_and(|all| !all.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    /// In the form of /etc/shadow.
    pub hash: Secret,
    pub dir: String,
    pub quota_mb: u64,
}

/// The folder that a session gets.
pub struct Wanted<'a> {
    pub home: &'a str,
    /// The account's.
    pub uid: u32,
    pub dir: &'a str,
    /// What the session works as.
    pub gid: u32,
    pub read_only: bool,
    /// The FTP server's process for this session.
    pub session: u32,
}

/// Gives a path that leads to this folder while the server needs it, whatever the customer does in between.
/// A function without the system, because it runs while others use the panel.
pub type Holder = fn(&Wanted) -> io::Result<String>;

pub trait System {
    /// Whether the server runs, and its port.
    fn ftp_server(&self) -> (bool, u16);
    /// Sessions of the processes that run as this user.
    fn ftp_sessions(&self, uid: u32) -> io::Result<Vec<Session>>;
    fn end_ftp_session(&mut self, session: &Session) -> io::Result<()>;
    fn holder(&self) -> Holder;
}

fn is_server(pid: &str) -> bool {
    fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|name| name.trim() == PROGRAM)
}

/// Whether this process of the server works for the user. A session has two
/// processes, and only the second one gave its rights up.
fn works_for(pid: u32, uid: u32) -> bool {
    if !is_server(&pid.to_string()) {
        return false;
    }
    let field = |pid: &str, name: &str| -> Option<u32> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        // The second number of `Uid` is the one that counts for rights.
        let line = status.lines().find_map(|l| l.strip_prefix(name))?.split_whitespace();
        line.take(2).last()?.parse().ok()
    };
    if field(&pid.to_string(), "Uid:") == Some(uid) {
        return true;
    }
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
    children.split_whitespace().any(|c| is_server(c) && field(c, "Uid:") == Some(uid))
}

/// `pid|account|seconds|state|file|peer|local|port|current|total|%|bandwidth`
fn session(line: &str, now: i64) -> Option<Session> {
    let mut start = line.splitn(5, '|');
    let (pid, login, seconds, state, rest) =
        (start.next()?, start.next()?, start.next()?, start.next()?, start.next()?);
    // The name of a file can hold the separator.
    let mut end = rest.rsplitn(8, '|');
    let (from, file) = (end.nth(6)?, end.next()?);
    Some(Session {
        pid: pid.trim().parse().ok()?,
        login: login.into(),
        since: now - seconds.trim().parse::<i64>().ok()?,
        state: match state.trim() {
            "DL" => Doing::Download,
            "UL" => Doing::Upload,
            _ => Doing::Idle,
        },
        file: file.trim().into(),
        from: from.trim().into(),
    })
}

/// The same folder through a mount of its own, in which nobody can change anything.
fn read_only(folder: &File) -> io::Result<File> {
    use rustix::mount::{MountFlags, UnmountFlags, mount_bind, mount_remount, unmount};
    let place = format!("/run/panelkeel-visitor.{}", random_text(16, b"abcdefghijklmnopqrstuvwxyz0123456789")?);
    fs::DirBuilder::new().mode(0o700).create(&place)?;
    let entered = (|| {
        // Leads to the open folder, not to whatever has its name now.
        mount_bind(format!("/proc/self/fd/{}", folder.as_raw_fd()), &place)?;
        let flags = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        let opened = match mount_remount(&place, MountFlags::BIND | flags, "") {
            Ok(()) => File::open(&place),
            Err(e) => Err(e.into()),
        };
        // It lives on for those who have it open.
        unmount(&place, UnmountFlags::DETACH)?;
        opened
    })();
    fs::remove_dir(&place)?;
    entered
}

/// Where the folders of sessions are, for an FTP server that finds each file by its whole path.
pub(crate) const FOLDERS: &str = "/run/panelkeel/ftp-folders";

/// $1 the folder, $2 which one it must be, $3 where to, $4 the process of the session, $5 whether it is only for reading.
/// The mount is made by a name that the customer can exchange, so it is compared with the open folder afterwards.
const MOUNT: &str = r#"
end() { umount -l "$3" 2>/dev/null; rmdir "$3" "${3%/*}"; }
trap 'end "$@"' EXIT
mount --bind -- "$1" "$3" && [ "$(stat -c %d:%i "$3")" = "$2" ] || exit 1
[ "$5" = false ] || mount -o remount,bind,ro,nosuid,nodev,noexec,nosymfollow "$3" || exit 1
echo ready
exec >/dev/null
tail --pid="$4" -f /dev/null
"#;

/// Some systems build the FTP server so that it does not lock a session into its folder with the kernel's means. It then
/// uses whole paths with the rights of the account, for which the way through another process is closed. So the folder
/// is mounted where this session finds it, and only among the mounts of the FTP server, with which it goes away.
fn mount_folder(folder: &File, wanted: &Wanted) -> io::Result<String> {
    let name = random_text(16, b"abcdefghijklmnopqrstuvwxyz0123456789")?;
    let place = format!("{FOLDERS}/{name}");
    fs::DirBuilder::new().mode(0o711).recursive(true).create(FOLDERS)?;
    // Everyone can read the list of mounts, so the door is closed to all but this account.
    fs::DirBuilder::new().mode(0o710).create(&place)?;
    std::os::unix::fs::chown(&place, None, Some(wanted.gid))?;
    let place = format!("{place}/folder");
    fs::create_dir(&place)?;
    let which = folder.metadata()?;
    let mut holder = Command::new("nsenter")
        .arg(format!("--mount=/proc/{}/ns/mnt", wanted.session))
        .args(["--", "sh", "-c", MOUNT, "sh"])
        .arg(format!("{}/{}", wanted.home, wanted.dir))
        .arg(format!("{}:{}", which.dev(), which.ino()))
        .args([&place, &wanted.session.to_string(), &wanted.read_only.to_string()])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut line = [0];
    let ready = holder.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?.read_exact(&mut line);
    std::thread::spawn(move || holder.wait());
    ready.map(|()| place)
}

fn hold_folder(wanted: &Wanted) -> io::Result<String> {
    let mut folder = crate::web::open_own(wanted.home, wanted.uid, wanted.dir)?;
    if !folder.metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    if panelkeel_places::here().ftp_folders == "mounted" {
        return mount_folder(&folder, wanted);
    }
    if wanted.read_only {
        folder = read_only(&folder)?;
    }
    // The kernel lets the FTP server follow an open file of another process only if that process has no right that
    // the server lacks. So this one has none. It says when it got there.
    let mut holder = Command::new("setpriv")
        .args(["--no-new-privs", "--bounding-set", "-all", "--inh-caps", "-all", "--ambient-caps", "-all"])
        .args(["sh", "-c", "echo; exec sleep 10"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(folder)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut line = [0];
    let ready = holder.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?.read_exact(&mut line);
    let path = format!("/proc/{}/fd/0", holder.id());
    std::thread::spawn(move || holder.wait());
    ready.map(|()| path)
}

impl System for system::Linux {
    fn ftp_server(&self) -> (bool, u16) {
        // Other values than those of our service are for tests.
        let port = std::env::var("PANELKEEL_FTP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(21);
        let pid = std::env::var("PANELKEEL_FTP_PID").unwrap_or_else(|_| "/run/pure-ftpd/pure-ftpd.pid".into());
        let running = fs::read_to_string(pid).is_ok_and(|pid| is_server(pid.trim()));
        (running, port)
    }

    fn ftp_sessions(&self, uid: u32) -> io::Result<Vec<Session>> {
        let note = record::Command::new("pure-ftpwho", &["-s", "-n"]);
        let run = Command::new("/usr/sbin/pure-ftpwho").args(["-s", "-n"]).env_clear().stdin(Stdio::null()).output();
        let out = match run {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            out => out?,
        };
        // It fails if nobody was ever connected.
        note.tool(true, &String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        // A visitor chooses the names of files, and could write a line for somebody else with one.
        Ok(text.lines().filter_map(|l| session(l, now())).filter(|s| works_for(s.pid, uid)).collect())
    }

    fn end_ftp_session(&mut self, session: &Session) -> io::Result<()> {
        use rustix::process::{Pid, Signal, kill_process};
        let Some(pid) = Pid::from_raw(session.pid as i32).filter(|p| !p.is_init()) else { return Ok(()) };
        match kill_process(pid, Signal::TERM) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn holder(&self) -> Holder {
        hold_folder
    }
}

#[derive(Default)]
pub struct FakeFtp {
    pub sessions: Vec<(u32, Session)>,
}

impl System for FakeSystem {
    fn ftp_server(&self) -> (bool, u16) {
        (true, 21)
    }
    fn ftp_sessions(&self, uid: u32) -> io::Result<Vec<Session>> {
        Ok(self.ftp.sessions.iter().filter(|(u, _)| *u == uid).map(|(_, s)| s.clone()).collect())
    }
    fn end_ftp_session(&mut self, session: &Session) -> io::Result<()> {
        self.ftp.sessions.retain(|(_, s)| s != session);
        Ok(())
    }
    fn holder(&self) -> Holder {
        |wanted| Ok(format!("{}/{}", wanted.home, wanted.dir).trim_end_matches('/').into())
    }
}

/// Checks the name and that the domain belongs to the account.
fn check_login(state: &store::State, account: &str, login: &str) -> Result<(), Failure> {
    let Some((name, domain)) = login.split_once('@') else { return reject("The FTP login needs a domain.") };
    let good = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if name.is_empty() || name.len() > 64 || !name.bytes().all(good) || name.starts_with(['.', '-']) {
        return reject(format!("“{name}” is not a good name. Use letters, digits, dots, hyphens and underscores."));
    }
    if !crate::domains::names(state, account).iter().any(|d| d == domain) {
        return reject(format!("The domain “{domain}” does not belong to this account."));
    }
    Ok(())
}

/// The folder without what has no meaning. It must not lead out, and must fit in a line of the answer.
pub(crate) fn clean(dir: &str, home: &str) -> Result<String, Failure> {
    if dir.len() > 1024 || dir.chars().any(char::is_control) {
        return reject("This folder cannot be used.");
    }
    let dir = dir.strip_prefix(home).filter(|r| r.is_empty() || r.starts_with('/')).unwrap_or(dir);
    let parts: Vec<_> = dir.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.contains(&"..") {
        return reject("The folder must be in the home folder, without “..”.");
    }
    Ok(parts.join("/"))
}

/// Whether `inner` is `outer` or below it.
pub(crate) fn within(inner: &str, outer: &str) -> bool {
    inner.strip_prefix(outer).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let account = match &op {
        Op::Server => {
            let (running, port) = p.system.ftp_server();
            return Ok(Reply::Server { running, port });
        }
        Op::List { account }
        | Op::Add { account, .. }
        | Op::Delete { account, .. }
        | Op::Password { account, .. }
        | Op::Quota { account, .. }
        | Op::Dir { account, .. }
        | Op::Sessions { account }
        | Op::Visitors { account, .. }
        | Op::End { account, .. } => account.clone(),
    };
    caller.may_use(&account)?;
    let owner = p.account(&account)?.clone();
    let logins = p.store.state.ftp.accounts.get(&account).cloned().unwrap_or_default();
    let known = |login: &str| match logins.get(login) {
        Some(stored) => Ok(stored.clone()),
        None => reject(format!("There is no FTP account “{login}”.")),
    };
    let store = |p: &mut Inner<S>, login: String, stored: Option<Stored>| {
        p.store
            .update(|s| {
                let mine = s.ftp.accounts.entry(account.clone()).or_default();
                match stored {
                    Some(stored) => drop(mine.insert(login, stored)),
                    None => drop(mine.remove(&login)),
                }
            })
            .map_err(internal("save the FTP account"))
    };
    match op {
        Op::Server => {}
        Op::List { .. } => {
            let main = Login { login: account.clone(), dir: String::new(), quota_mb: 0, main: true };
            let others =
                logins.into_iter().map(|(login, s)| Login { login, dir: s.dir, quota_mb: s.quota_mb, main: false });
            return Ok(Reply::Logins(std::iter::once(main).chain(others).collect()));
        }
        Op::Add { login, password, dir, quota_mb, .. } => {
            check_login(&p.store.state, &account, &login)?;
            if login.starts_with(&format!("{VISITORS}@")) {
                return reject(format!(
                    "“{VISITORS}” is the name for visitors without a password. Choose another one."
                ));
            }
            if logins.contains_key(&login) {
                return reject(format!("The FTP account “{login}” already exists."));
            }
            if owner.limits.ftp_accounts.is_some_and(|most| logins.len() as u64 >= most) {
                return reject("Your package allows no more FTP accounts.");
            }
            let dir = clean(&dir, &owner.home)?;
            let hash = match password {
                NewPassword::Plain(s) => {
                    strength::require(p, Use::Ftp, &s.0)?;
                    hash_password(&s.0)?
                }
                NewPassword::Hash(s) => {
                    rules::password_hash(&s.0).map_err(Failure::Rejected)?;
                    s
                }
            };
            store(p, login, Some(Stored { hash, dir, quota_mb }))?;
        }
        Op::Delete { login, destroy, .. } => {
            let old = known(&login)?;
            if destroy {
                let others = logins.iter().filter(|(l, _)| **l != login).map(|(_, s)| s.dir.clone());
                let websites = crate::domains::websites(p, &account)
                    .into_iter()
                    .map(|w| w.docroot.trim_start_matches(&owner.home).trim_start_matches('/').to_owned());
                let kept = others.chain(websites).find(|d| within(d, &old.dir));
                if old.dir.is_empty() || kept.is_some() {
                    return reject(
                        "The folder was not deleted, and neither was the FTP account: a website or another FTP account uses it too.",
                    );
                }
            }
            store(p, login.clone(), None)?;
            people::service_gone(p, &account, &login, Part::Ftp);
            end(p, &account, Some(&login))?;
        }
        Op::Password { login, password, .. } => {
            let old = known(&login)?;
            strength::require(p, Use::Ftp, &password.0)?;
            store(p, login.clone(), Some(Stored { hash: hash_password(&password.0)?, ..old }))?;
            end(p, &account, Some(&login))?;
        }
        Op::Quota { login, quota_mb, .. } => {
            let old = known(&login)?;
            store(p, login, Some(Stored { quota_mb, ..old }))?;
        }
        Op::Dir { login, dir, .. } => {
            let old = known(&login)?;
            store(p, login, Some(Stored { dir: clean(&dir, &owner.home)?, ..old }))?;
        }
        Op::Sessions { .. } => return sessions(p, &account).map(Reply::Sessions),
        Op::End { login, .. } => return end(p, &account, login.as_deref()).map(Reply::Ended),
        Op::Visitors { set, .. } => {
            if let Some(open) = set {
                p.save(|s| {
                    if open {
                        s.ftp.visitors.insert(account.clone())
                    } else {
                        s.ftp.visitors.remove(&account)
                    };
                })?;
                if !open {
                    end_visitors(p, &account)?;
                }
            }
            return Ok(Reply::Visitors(p.store.state.ftp.visitors.contains(&account)));
        }
    }
    Ok(Reply::Done)
}

/// Those of the account's own user, and those of visitors who named a domain of the account.
fn sessions<S: system::System>(p: &Inner<S>, account: &str) -> Result<Vec<Session>, Failure> {
    let of = |uid| p.system.ftp_sessions(uid).map_err(internal("ask the FTP server for its sessions"));
    let mut all = of(p.account(account)?.uid)?;
    let strangers = of(VISITOR)?;
    all.extend(strangers.into_iter().filter(|s| visited(&p.store.state, &s.login).is_some_and(|a| a == account)));
    Ok(all)
}

/// The account that a visitor without a password asks for.
fn visited<'a>(state: &'a store::State, login: &str) -> Option<&'a str> {
    let domain = login.split_once('@').filter(|(name, _)| *name == VISITORS)?.1.to_ascii_lowercase();
    let accounts = state.accounts.keys().map(String::as_str);
    accounts.into_iter().find(|a| crate::domains::names(state, a).contains(&domain))
}

fn end<S: system::System>(p: &mut Inner<S>, account: &str, login: Option<&str>) -> Result<usize, Failure> {
    let open: Vec<_> = sessions(p, account)?.into_iter().filter(|s| login.is_none_or(|l| l == s.login)).collect();
    end_all(p, &open)
}

fn end_visitors<S: system::System>(p: &mut Inner<S>, account: &str) -> Result<usize, Failure> {
    let open = sessions(p, account)?;
    end_all(p, &open.into_iter().filter(|s| visited(&p.store.state, &s.login).is_some()).collect::<Vec<_>>())
}

fn end_all<S: system::System>(p: &mut Inner<S>, open: &[Session]) -> Result<usize, Failure> {
    for session in open {
        p.system.end_ftp_session(session).map_err(internal("end an FTP session"))?;
    }
    Ok(open.len())
}

/// For the password that a user of the account has for several services.
pub(crate) fn set_hash<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    login: &str,
    hash: &Secret,
) -> Result<(), Failure> {
    p.save(|s| {
        if let Some(stored) = s.ftp.accounts.get_mut(account).and_then(|a| a.get_mut(login)) {
            stored.hash = hash.clone();
        }
    })?;
    end_login(p, account, login)
}

pub(crate) fn end_login<S: system::System>(p: &mut Inner<S>, account: &str, login: &str) -> Result<(), Failure> {
    end(p, account, Some(login)).map(drop)
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| {
        s.ftp.accounts.remove(user);
        s.ftp.visitors.remove(user);
    })
}

/// Logins of a domain that is gone could not be changed any more.
pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, user: &str) -> Vec<String> {
    let names = crate::domains::names(&p.store.state, user);
    let stays = |login: &String| login.rsplit_once('@').is_some_and(|(_, d)| names.iter().any(|n| n == d));
    let logins = p.store.state.ftp.accounts.get(user).into_iter().flat_map(|l| l.keys());
    let gone: Vec<_> = logins.filter(|l| !stays(l)).cloned().collect();
    if gone.is_empty() {
        return vec![];
    }
    let saved = p.store.update(|s| {
        if let Some(all) = s.ftp.accounts.get_mut(user) {
            all.retain(|l, _| stays(l));
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("could not remove FTP accounts of a domain: {e}");
        return vec!["The FTP accounts of the domain could not be removed.".into()];
    }
    for login in &gone {
        people::service_gone(p, user, login, Part::Ftp);
        let _ = end(p, user, Some(login));
    }
    vec![format!("These FTP accounts are gone: {}. Their folders are still there.", gone.join(", "))]
}

/// What the server asks about a login, one `name:value` a line.
struct Question {
    login: String,
    password: Secret,
    from: IpAddr,
}

struct Grant {
    uid: u32,
    gid: u32,
    /// The server locks the session into what this leads to.
    dir: String,
    quota_mb: u64,
}

fn question(stream: &UnixStream) -> io::Result<Question> {
    let mut asked =
        Question { login: String::new(), password: Secret(String::new()), from: Ipv4Addr::LOCALHOST.into() };
    for line in BufReader::new(stream.take(MOST_QUESTION)).lines() {
        let line = line?;
        match line.split_once(':') {
            Some(("account", v)) => asked.login = v.into(),
            Some(("password", v)) => asked.password = Secret(v.into()),
            Some(("peer", v)) => asked.from = v.parse().map_err(|_| io::ErrorKind::InvalidData)?,
            None if line == "end" => return Ok(asked),
            _ => {}
        }
    }
    Err(io::ErrorKind::UnexpectedEof.into())
}

impl<S: system::System> Panel<S> {
    /// Answers the FTP server. Only root may be connected here.
    pub fn answer_ftp(&self, stream: &UnixStream) -> io::Result<()> {
        let _request = panelkeel_log::enter(panelkeel_log::Context::new("ftp sign-in"));
        let asked = question(stream)?;
        // The server's process for this visitor asks by itself.
        let session = rustix::net::sockopt::socket_peercred(stream)?.pid.as_raw_nonzero().get().unsigned_abs();
        let answer = match self.ftp_login(&asked, session) {
            Some(g) => {
                let quota = match g.quota_mb {
                    0 => String::new(),
                    mb => format!("user_quota_size:{}\n", mb.saturating_mul(1 << 20)),
                };
                // With "/./" the server enters the very path that it got, and not what the folder is called afterwards.
                format!(
                    "auth_ok:1\nuid:{}\ngid:{}\ndir:{}/./\nslow_tilde_expansion:1\n{quota}end\n",
                    g.uid, g.gid, g.dir
                )
            }
            // Not 0, which would try other ways to sign in.
            None => "auth_ok:-1\nend\n".into(),
        };
        (&*stream).write_all(answer.as_bytes())
    }

    fn ftp_login(&self, asked: &Question, session: u32) -> Option<Grant> {
        let (login, ip) = (&asked.login, asked.from);
        let started = Instant::now();
        if login.split_once('@').is_some_and(|(name, _)| name == VISITORS) {
            return self.visitor(login, ip, session);
        }
        let (blocked, found) = {
            let mut inner = self.lock();
            let may_try = guard::begin(&mut inner, Guarded::Ftp, login, ip, &asked.password.0);
            (!may_try, find(&inner, login))
        };
        // The answer and the work are the same for names that do not exist.
        let hash = found.as_ref().map_or(NOBODY, |f| &f.hash.0);
        let fits = !blocked && password_fits(&asked.password.0, hash);
        let refuse = |why: &str| {
            // Names that do not exist can be passwords that somebody typed too early.
            let name = found.as_ref().map_or("an unknown name", |_| login);
            panelkeel_log::warn!("FTP sign-in of {name} from {ip} refused: {why}");
            std::thread::sleep(REFUSAL_TIME.saturating_sub(started.elapsed()));
            None
        };
        let Some(found) = found.as_ref().filter(|_| fits) else {
            return refuse(if blocked { "too many attempts" } else { "wrong name or password" });
        };
        guard::succeeded(&mut self.lock(), Guarded::Ftp, login, ip);
        let (worker, who) = found.ready.as_ref()?;
        match self.enter(worker, who, &found.dir, false, session) {
            Ok(dir) => {
                panelkeel_log::info!("FTP sign-in of {login} from {ip}");
                Some(Grant { uid: who.uid, gid: who.gid, dir, quota_mb: found.quota_mb })
            }
            Err(why) => refuse(&why),
        }
    }

    /// Whoever has no password. There is nothing to guess, so nobody waits.
    fn visitor(&self, login: &str, ip: IpAddr, session: u32) -> Option<Grant> {
        let (worker, who) = {
            let inner = self.lock();
            let user = visited(&inner.store.state, login).filter(|a| {
                let state = &inner.store.state;
                state.ftp.visitors.contains(*a)
                    && features::has(state, a, "anonftp")
                    && !state.account_part.demos.contains(*a)
            })?;
            // Not for suspended accounts.
            crate::files::who(&inner, user).ok()?
        };
        match self.enter(&worker, &who, PUBLIC, true, session) {
            Ok(dir) => {
                panelkeel_log::info!("FTP visitor of {} from {ip}", who.user);
                Some(Grant { uid: VISITOR, gid: VISITOR, dir, quota_mb: 0 })
            }
            Err(why) => {
                panelkeel_log::warn!("FTP visitor of {} from {ip} refused: {why}", who.user);
                None
            }
        }
    }

    /// Makes the folder again if the customer deleted it, and gives the way to it. The server goes there as root, past
    /// the closed doors of other homes, so the customer must not be able to exchange the folder in between.
    fn enter(
        &self,
        worker: &Arc<dyn Worker>,
        who: &Who,
        dir: &str,
        read_only: bool,
        session: u32,
    ) -> Result<String, String> {
        let found = worker.run(who, Work::Prepare { dir: dir.into(), count: false });
        let found = found.map_err(|e| e.to_string())??;
        let FilesReply::Path(path) = found else { return Err("its folder could not be checked".into()) };
        let inside = path.strip_prefix(&who.home).ok_or("its folder is outside of the home directory")?;
        let hold = self.lock().system.holder();
        let gid = if read_only { VISITOR } else { who.gid };
        let dir = inside.trim_start_matches('/');
        hold(&Wanted { home: &who.home, uid: who.uid, dir, gid, read_only, session })
            .map_err(|e| format!("its folder could not be opened: {e}"))
    }
}

struct Found {
    hash: Secret,
    dir: String,
    quota_mb: u64,
    ready: Option<crate::files::Ready>,
}

impl<S> Inner<S> {
    /// Every login of an account beside its own name.
    pub(crate) fn ftp_logins(&self, account: &str) -> std::collections::BTreeSet<String> {
        self.store.state.ftp.accounts.get(account).into_iter().flat_map(|all| all.keys().cloned()).collect()
    }
}

/// Suspended accounts are found only if their suspension leaves FTP on.
fn find<S: system::System>(p: &Inner<S>, login: &str) -> Option<Found> {
    let state = &p.store.state;
    let demo = |user: &str| state.account_part.demos.contains(user);
    let open = |user: &str| {
        let suspension = &state.accounts.get(user)?.suspension;
        let allowed = suspension.as_ref().is_none_or(|s| s.ftp) && !demo(user) && !state.nodes.keeps(user);
        allowed.then_some(())
    };
    let Some(_) = login.find('@') else {
        open(login)?;
        let ready = crate::files::who_ever(p, login).ok()?;
        let mut hash = p.system.password_field(login).ok()??;
        if p.account(login).ok()?.suspension.is_some() {
            // The suspension put this in front, so that the password works nowhere else.
            hash = hash.strip_prefix('!').filter(|h| h.starts_with('$'))?.to_owned();
        }
        return Some(Found { hash: Secret(hash), dir: String::new(), quota_mb: 0, ready: Some(ready) });
    };
    let (user, stored) = state.ftp.accounts.iter().find_map(|(u, all)| Some((u, all.get(login)?)))?;
    if people::is_blocked(state, login, Part::Ftp) {
        return None;
    }
    open(user)?;
    let ready = crate::files::who_ever(p, user).ok()?;
    Some(Found { hash: stored.hash.clone(), dir: stored.dir.clone(), quota_mb: stored.quota_mb, ready: Some(ready) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, domains};

    const PASSWORD: &str = "a long pass:word";

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.10").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        for user in ["alice", "bob"] {
            let op = AnyOp::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: Some(Secret(format!("{user}-password"))),
                contact_email: String::new(),
                package: "default".into(),
            };
            p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
        }
        (p, dir)
    }

    fn ask(p: &Panel<FakeSystem>, op: Op) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Ftp(op) }, true)
    }

    fn add(p: &Panel<FakeSystem>, login: &str, dir: &str) -> Outcome {
        let password = NewPassword::Plain(Secret(PASSWORD.into()));
        ask(p, Op::Add { account: "alice".into(), login: login.into(), password, dir: dir.into(), quota_mb: 3 })
    }

    /// What the FTP server hears.
    fn sign_in(p: &Panel<FakeSystem>, login: &str, password: &str, peer: &str) -> String {
        let (mut server, ours) = UnixStream::pair().unwrap();
        let text = format!(
            "account:{login}\npassword:{password}\nlocalhost:192.0.2.10\nlocalport:21\npeer:{peer}\nencrypted:1\nend\n"
        );
        server.write_all(text.as_bytes()).unwrap();
        p.answer_ftp(&ours).unwrap();
        drop(ours);
        let mut answer = String::new();
        server.read_to_string(&mut answer).unwrap();
        answer
    }

    const NO: &str = "auth_ok:-1\nend\n";
    const HERE: &str = "192.0.2.77";

    #[test]
    fn a_login_gets_its_own_folder_and_nothing_else_works() {
        let (p, _d) = panel();
        add(&p, "web@alice.example", "/home/alice/public_html/").unwrap();
        let yes = sign_in(&p, "web@alice.example", PASSWORD, HERE);
        assert!(yes.starts_with("auth_ok:1\nuid:"), "{yes}");
        assert!(
            yes.contains("\ndir:/home/alice/public_html/./\n") && yes.contains("\nuser_quota_size:3145728\n"),
            "{yes}"
        );
        let main = sign_in(&p, "alice", "alice-password", HERE);
        assert!(main.contains("\ndir:/home/alice/./\n") && !main.contains("quota"), "{main}");
        for (login, password) in [
            ("web@alice.example", "wrong"),
            ("web@alice.example", ""),
            ("web@alice.example", "alice-password"),
            ("alice", PASSWORD),
            ("web", PASSWORD),
            ("web@bob.example", PASSWORD),
            ("root", ""),
            ("", ""),
        ] {
            p.lock().live = Default::default();
            assert_eq!(sign_in(&p, login, password, HERE), NO, "{login}");
        }
        // A folder that is not there is made, and what is no folder is not entered.
        add(&p, "new@alice.example", "new/one").unwrap();
        assert!(sign_in(&p, "new@alice.example", PASSWORD, HERE).contains("\ndir:/home/alice/new/one/./\n"));
        std::fs::write(p.lock().system.files.0.home("alice", "/home/alice").root.join("file"), "").unwrap();
        add(&p, "file@alice.example", "file").unwrap();
        assert_eq!(sign_in(&p, "file@alice.example", PASSWORD, HERE), NO);
        p.handle(
            Request {
                auth: Auth::LocalRoot,
                op: AnyOp::SuspendAccount {
                    user: "alice".into(),
                    reason: String::new(),
                    lock: false,
                    leave_ftp: false,
                },
            },
            true,
        )
        .unwrap();
        assert_eq!(sign_in(&p, "web@alice.example", PASSWORD, HERE), NO, "suspended");
        assert_eq!(sign_in(&p, "alice", "alice-password", HERE), NO, "suspended");
    }

    #[test]
    fn guessing_ends() {
        let (p, _d) = panel();
        add(&p, "web@alice.example", "public_html").unwrap();
        for n in 0..5 {
            assert_eq!(sign_in(&p, "web@alice.example", &format!("guess {n}"), "203.0.113.5"), NO);
        }
        assert_eq!(sign_in(&p, "web@alice.example", PASSWORD, "203.0.113.5"), NO);
        assert!(sign_in(&p, "web@alice.example", PASSWORD, HERE).starts_with("auth_ok:1\n"), "from elsewhere");
    }

    #[test]
    fn names_and_folders_are_checked() {
        let (p, _d) = panel();
        for login in
            ["web", "@alice.example", "a b@alice.example", "-x@alice.example", "a|b@alice.example", "x@bob.example"]
        {
            assert!(add(&p, login, "x").is_err(), "{login}");
        }
        for dir in ["../bob", "a/../../bob", "a\nauth_ok:1"] {
            assert!(add(&p, "x@alice.example", dir).is_err(), "{dir}");
        }
        assert_eq!(clean("//a/./b/", "/home/al").unwrap(), "a/b");
        assert_eq!(clean("/home/alice/x", "/home/al").unwrap(), "home/alice/x");
        add(&p, "x@alice.example", "x").unwrap();
        assert!(add(&p, "x@alice.example", "y").is_err(), "twice");
        // Another account cannot name it either.
        let other = Op::Quota { account: "bob".into(), login: "x@alice.example".into(), quota_mb: 0 };
        assert!(ask(&p, other).is_err());
        // The website needs its folder.
        add(&p, "web@alice.example", "public_html").unwrap();
        let all = |login: &str| Op::Delete { account: "alice".into(), login: login.into(), destroy: true };
        assert!(ask(&p, all("web@alice.example")).is_err());
        assert!(ask(&p, all("x@alice.example")).is_ok());
    }

    #[test]
    fn logins_go_with_their_domain_and_account() {
        let (p, _d) = panel();
        p.lock().store.update(|s| s.accounts.get_mut("alice").unwrap().limits.parked_domains = None).unwrap();
        let domain = |op| p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Domains(op) }, true).unwrap();
        domain(domains::Op::AddAlias { account: "alice".into(), domain: "more.example".into(), on: None });
        add(&p, "web@more.example", "public_html").unwrap();
        add(&p, "web@alice.example", "public_html").unwrap();
        let AnyReply::Domains(domains::Reply::Changed(done)) = domain(domains::Op::Remove {
            account: Some("alice".into()),
            domain: "more.example".into(),
            kind: Some(domains::Kind::Alias),
            subdomain: None,
        }) else {
            panic!()
        };
        assert!(done.notes.iter().any(|n| n.contains("web@more.example")), "{:?}", done.notes);
        assert_eq!(p.lock().store.state.ftp.accounts["alice"].len(), 1);
        p.handle(
            Request { auth: Auth::LocalRoot, op: AnyOp::RemoveAccount { user: "alice".into(), keep_dns: false } },
            true,
        )
        .unwrap();
        assert!(p.lock().store.state.ftp.accounts.is_empty());
    }

    #[test]
    fn visitors_read_one_folder_as_nobody() {
        let (p, _d) = panel();
        let open = |set| ask(&p, Op::Visitors { account: "alice".into(), set: Some(set) }).unwrap();
        assert_eq!(sign_in(&p, "anonymous@alice.example", "me@example.com", HERE), NO);
        open(true);
        let yes = sign_in(&p, "anonymous@alice.example", "me@example.com", HERE);
        assert!(yes.contains("uid:65533\ngid:65533\ndir:/home/alice/public_ftp/./\n"), "{yes}");
        for login in ["anonymous", "anonymous@bob.example", "anonymous@nowhere.example", "ftp@alice.example"] {
            assert_eq!(sign_in(&p, login, "", HERE), NO, "{login}");
        }
        assert!(add(&p, "anonymous@alice.example", "x").is_err(), "nobody can take the name");

        let session = |login: &str| Session {
            pid: 5,
            login: login.into(),
            since: 0,
            state: Doing::Idle,
            file: String::new(),
            from: HERE.into(),
        };
        for login in ["anonymous@alice.example", "anonymous@bob.example", "web@alice.example"] {
            p.lock().system.ftp.sessions.push((VISITOR, session(login)));
        }
        let Ok(AnyReply::Ftp(Reply::Sessions(all))) = ask(&p, Op::Sessions { account: "alice".into() }) else {
            panic!()
        };
        assert_eq!(all, [session("anonymous@alice.example")], "what a visitor cannot be called is not shown");
        open(false);
        assert_eq!(p.lock().system.ftp.sessions.len(), 2, "closing ends them");
        assert_eq!(sign_in(&p, "anonymous@alice.example", "", HERE), NO);
        open(true);
        let op = AnyOp::SuspendAccount { user: "alice".into(), reason: String::new(), lock: false, leave_ftp: true };
        p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
        assert_eq!(sign_in(&p, "anonymous@alice.example", "", HERE), NO);
    }

    #[test]
    fn sessions_are_read() {
        let line = "2113|web@a.example|65|DL|/a|b.zip|192.0.2.7|192.0.2.1|21|1024|4096|25|12";
        let s = session(line, 1000).unwrap();
        assert_eq!((s.pid, s.login.as_str(), s.since, s.state), (2113, "web@a.example", 935, Doing::Download));
        assert_eq!((s.file.as_str(), s.from.as_str()), ("/a|b.zip", "192.0.2.7"));
        assert!(session("no", 0).is_none());
    }
}
