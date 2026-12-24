//! The way to a database server on another machine.
//!
//! The broker has no network. The client programs talk to a socket of the
//! broker, which passes each connection on to `panelkeel-link`. That program
//! sees only what the client says, which is encrypted if the server can do it.

use super::mariadb::sql_at;
use super::{Fault, PRIVILEGES, upgrade};
use panelkeel_proto::link::{self, Answer, Errand, pass_on};
use panelkeel_proto::{Secret, read_message, write_message};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Another database server.
#[derive(Debug, Clone, PartialEq)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Secret,
    /// The host of this machine as that server knows it. Users of accounts sign in from there.
    pub seen_as: String,
}

/// What a test of a server found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Seen {
    pub version: String,
    pub seen_as: String,
    /// Why the panel cannot use it.
    pub problems: Vec<String>,
}

/// Work that waits for other machines or long programs, so it runs without the broker's lock.
pub trait Far: Send + Sync {
    fn test(&self, server: &Remote) -> Result<Seen, Fault>;
    fn ssh(&self, task: link::Ssh) -> io::Result<Answer>;
    /// Forgets the files that hold passwords of other servers.
    fn forget(&self);
    /// `task` has two lines: what to do, and the version.
    fn start_upgrade(&self, id: &str, task: &str) -> io::Result<u32>;
    fn upgrade(&self, id: &str) -> io::Result<Option<upgrade::Found>>;
    /// Name and version of the system, such as `ubuntu` and `noble`.
    fn system(&self) -> io::Result<(String, String)>;
}

pub struct Real;

static CURRENT: RwLock<Option<Remote>> = RwLock::new(None);

/// The active server, unless it is this machine's own.
pub(super) fn current() -> Option<Remote> {
    CURRENT.read().unwrap_or_else(PoisonError::into_inner).clone()
}

pub(super) fn set_current(server: Option<Remote>) {
    *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = server;
}

/// Not in the state folder, because the programs of accounts must not even see its name.
fn folder() -> PathBuf {
    let socket = std::env::var_os("PANELKEEL_SOCKET").map_or(panelkeel_proto::DEFAULT_SOCKET.into(), PathBuf::from);
    socket.parent().unwrap_or(Path::new("/run")).into()
}

type Place = (String, u16);

/// The sockets that lead to other servers. Each stays open as long as the broker runs.
static WAYS: Mutex<BTreeMap<Place, PathBuf>> = Mutex::new(BTreeMap::new());
/// The last failure for each server.
static FAILED: Mutex<BTreeMap<Place, (Instant, String)>> = Mutex::new(BTreeMap::new());
/// So long nobody waits again for a server that did not answer.
const REST: Duration = Duration::from_secs(10);

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn failure(place: &Place) -> Option<String> {
    locked(&FAILED).get(place).filter(|(at, _)| at.elapsed() < REST).map(|(_, why)| why.clone())
}

/// Why a server did not answer, for people.
pub(super) fn silence(server: &Remote) -> String {
    let why = failure(&(server.host.clone(), server.port)).map(|w| format!(": {w}")).unwrap_or_default();
    format!("The database server {} did not answer{why}.", server.host)
}

fn way(host: &str, port: u16) -> io::Result<PathBuf> {
    let place = (host.to_owned(), port);
    let mut ways = locked(&WAYS);
    if let Some(path) = ways.get(&place) {
        return Ok(path.clone());
    }
    let path = folder().join(format!("database-{}.sock", &crate::hash(&format!("{host}:{port}"))[..16]));
    let _ = fs::remove_file(&path);
    // Only root can write to it, because of the broker's umask.
    let listener = UnixListener::bind(&path)?;
    let to = place.clone();
    std::thread::Builder::new().name("way to a database server".into()).spawn(move || {
        for stream in listener.incoming().flatten() {
            if !rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.is_root()) {
                continue;
            }
            let to = to.clone();
            std::thread::spawn(move || carry(&stream, &to));
        }
    })?;
    ways.insert(place, path.clone());
    Ok(path)
}

fn link_socket() -> String {
    std::env::var("PANELKEEL_LINK_SOCKET").unwrap_or_else(|_| link::SOCKET.into())
}

fn carry(here: &UnixStream, place: &Place) {
    if failure(place).is_some() {
        return;
    }
    let opened = (|| {
        let there = UnixStream::connect(link_socket())?;
        there.set_read_timeout(Some(Duration::from_secs(20)))?;
        write_message(&there, &Errand::Connect { host: place.0.clone(), port: place.1 })?;
        // Byte by byte: what follows the answer is for the client.
        let mut line = vec![];
        let mut byte = [0];
        while !line.ends_with(b"\n") && line.len() < 1 << 12 {
            (&there).read_exact(&mut byte)?;
            line.push(byte[0]);
        }
        match serde_json::from_slice(&line)? {
            Answer::Connected => {
                there.set_read_timeout(None)?;
                Ok(there)
            }
            Answer::Problem(why) => Err(io::Error::other(why)),
            Answer::Ran { .. } => Err(io::Error::other("an unexpected answer")),
        }
    })();
    match opened {
        Ok(there) => {
            locked(&FAILED).remove(place);
            pass_on(here, &there);
        }
        Err(e) => {
            panelkeel_log::warn!("the database server {} did not answer: {e}", place.0);
            locked(&FAILED).insert(place.clone(), (Instant::now(), e.to_string()));
        }
    }
}

/// A value for a client's settings file.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// How a client program reaches the server and signs in. These come first on its command line.
pub(super) fn options(server: Option<&Remote>) -> io::Result<Vec<String>> {
    let Some(r) = server else {
        return Ok(vec![
            "--no-defaults".into(),
            format!("--socket={}", super::mariadb::socket()),
            "--user=root".into(),
        ]);
    };
    let way = way(&r.host, r.port)?;
    // Without a folder for plugins the client cannot load the one that sends the password as it is, which a false
    // server would ask for. It never sends files of this machine either.
    let text = format!(
        "[client]\nsocket={}\nuser={}\npassword={}\nplugin-dir=/nonexistent\n[mysql]\nlocal-infile=0\nconnect-timeout=10\n",
        way.display(),
        quoted(&r.user),
        quoted(&r.password.0),
    );
    // The name changes with the content, so a file is never written while a client reads it.
    let path = folder().join(format!("database-{}.cnf", &crate::hash(&text)[..32]));
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        file => file?.write_all(text.as_bytes())?,
    }
    Ok(vec![format!("--defaults-file={}", path.display())])
}

/// A way to the server for one program of an account. The broker and what it starts have no network.
#[derive(Debug)]
pub struct Loan(PathBuf);

impl Drop for Loan {
    fn drop(&mut self) {
        // Ends the wait for a program that never came.
        let _ = UnixStream::connect(&self.0);
        let _ = fs::remove_file(&self.0);
    }
}

/// Lets one connection of the user through, and gives the lines for a client's settings file.
pub(crate) fn lend(server: Option<&Remote>, uid: u32) -> io::Result<(String, Option<Loan>)> {
    let Some(r) = server else { return Ok((format!("socket={}", super::mariadb::socket()), None)) };
    let name = crate::random_text(20, b"abcdefghijklmnopqrstuvwxyz0123456789")?;
    let path = folder().join(format!("load-{name}.sock"));
    let listener = UnixListener::bind(&path)?;
    let loan = Loan(path);
    std::os::unix::fs::chown(&loan.0, Some(uid), None)?;
    let to = (r.host.clone(), r.port);
    std::thread::Builder::new().name("way for a restore".into()).spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            match rustix::net::sockopt::socket_peercred(&stream).map(|c| c.uid.as_raw()) {
                Ok(who) if who == uid => {
                    drop(listener);
                    return carry(&stream, &to);
                }
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })?;
    // A false server must not get the password as it is.
    Ok((format!("socket={}\nplugin-dir=/nonexistent", loan.0.display()), Some(loan)))
}

/// MariaDB from 10.5 on: older ones lack what the panel reads, and MySQL stores its users in another way.
fn is_supported(version: &str) -> bool {
    let mut numbers = version.split(['.', '-']).map_while(|n| n.parse::<u32>().ok());
    version.contains("MariaDB") && (numbers.next(), numbers.next()) >= (Some(10), Some(5))
}

impl Far for Real {
    fn test(&self, server: &Remote) -> Result<Seen, Fault> {
        locked(&FAILED).remove(&(server.host.clone(), server.port));
        let one = |query: &str| -> Result<Vec<String>, Fault> {
            Ok(sql_at(Some(server), query)?.into_iter().next().unwrap_or_default())
        };
        let Ok([version, from, me]) = <[String; 3]>::try_from(one("SELECT VERSION(), USER(), CURRENT_USER();")?) else {
            return Fault::say("The database server gave an unexpected answer.");
        };
        let mut seen = Seen { version: version.split('-').next().unwrap_or_default().into(), ..Seen::default() };
        if !is_supported(&version) {
            seen.problems.push("it is not MariaDB 10.5 or newer, the only kind that is supported".into());
            return Ok(seen);
        }
        let host = |who: &str| who.rsplit_once('@').map(|(_, h)| h.to_ascii_lowercase()).unwrap_or_default();
        // An address is better than a name, which the server must look up each time.
        let mine = host(&me);
        seen.seen_as = if mine.parse::<std::net::IpAddr>().is_ok() { mine } else { host(&from) };
        if seen.seen_as.is_empty() || seen.seen_as == "localhost" {
            seen.problems.push("it does not say from which address this machine connects".into());
        }
        let grantee = me.rsplit_once('@').map(|(u, h)| format!("'{u}'@'{h}'")).unwrap_or_default();
        let grantee = grantee.replace('\\', "\\\\").replace('\'', "''");
        let rows = sql_at(
            Some(server),
            &format!(
                "SELECT PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES \
                 WHERE IS_GRANTABLE = 'YES' AND GRANTEE = '{grantee}';"
            ),
        )?;
        let has = |p: &str| rows.iter().any(|r| r.first().is_some_and(|x| x == p));
        let wanted = PRIVILEGES.iter().copied().chain(["CREATE USER", "RELOAD", "PROCESS", "SHOW DATABASES"]);
        let mut missing: Vec<&str> = wanted.filter(|p| !has(p)).collect();
        if !has("SUPER") && !has("CONNECTION ADMIN") {
            missing.push("CONNECTION ADMIN");
        }
        if !missing.is_empty() {
            seen.problems.push(format!(
                "its user {} lacks these privileges on the whole server, or the right to give them on: {}",
                server.user,
                missing.join(", ")
            ));
            return Ok(seen);
        }
        let settings = one("SELECT @@have_symlink, @@lower_case_table_names, \
             (SELECT COUNT(*) FROM mysql.global_priv WHERE User = '' AND Host <> ''), \
             (SELECT COUNT(*) FROM mysql.db WHERE User = '' OR (User = 'PUBLIC' AND Db LIKE 'test%'));")?;
        let is = |n: usize, value: &str| settings.get(n).is_some_and(|v| v == value);
        // The same rules as for this machine's server: without them, customers could reach each other.
        if !is(0, "DISABLED") && !is(0, "NO") {
            seen.problems.push("it lets users place tables anywhere on its disk: set symbolic-links=0 there".into());
        }
        if !is(1, "0") {
            seen.problems
                .push("it does not tell capital letters in names apart: lower_case_table_names is not 0".into());
        }
        if !is(2, "0") || !is(3, "0") {
            let fix = "run mariadb-secure-installation there";
            seen.problems.push(format!("it has users without a name, or databases that everybody can change: {fix}"));
        }
        Ok(seen)
    }

    fn ssh(&self, task: link::Ssh) -> io::Result<Answer> {
        let there = UnixStream::connect(link_socket())?;
        there.set_read_timeout(Some(Duration::from_secs(60)))?;
        write_message(&there, &Errand::Ssh(task))?;
        read_message(&there, 1 << 18)
    }

    fn forget(&self) {
        let Ok(files) = fs::read_dir(folder()) else { return };
        for path in files.flatten().map(|f| f.path()) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with("database-") && name.ends_with(".cnf") {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn start_upgrade(&self, id: &str, task: &str) -> io::Result<u32> {
        upgrade::start(id, task)
    }

    fn upgrade(&self, id: &str) -> io::Result<Option<upgrade::Found>> {
        upgrade::read(id)
    }

    fn system(&self) -> io::Result<(String, String)> {
        let text = fs::read_to_string("/etc/os-release")?;
        let get = |key: &str| {
            let value = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
            value.unwrap_or_default().trim_matches('"').to_owned()
        };
        Ok((get("ID"), get("VERSION_CODENAME")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_mariadb_is_supported() {
        for good in ["10.5.1-MariaDB", "10.11.14-MariaDB-0ubuntu0.24.04.1", "12.3.3-MariaDB-log"] {
            assert!(is_supported(good), "{good}");
        }
        for bad in ["8.0.40", "10.4.34-MariaDB", "11.8.0", "", "MariaDB"] {
            assert!(!is_supported(bad), "{bad}");
        }
    }

    #[test]
    fn a_password_stays_one_value() {
        assert_eq!(quoted(r#"a"b\c#d"#), r#""a\"b\\c#d""#);
    }
}
