//! What backups do to the operating system. Everything here can take long, so it runs beside the broker's lock.

use super::archive::{Entry, Kind, Reader, Writer};
use crate::db::copy::Access;
use crate::mail::Owner;
use crate::{FakeSystem, record, system};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, chown};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// What this part needs from the operating system while the broker's lock is held.
pub trait System {
    /// The certificate that this panel shows on its own ports.
    fn panel_certificate(&self) -> io::Result<String> {
        let path = std::env::var("PANELKEEL_TLS_CERT").unwrap_or(crate::setup::PANEL_FILE.into());
        // The same file holds the private key, which goes nowhere.
        let blocks = pem::parse_many(fs::read_to_string(path)?).map_err(io::Error::other)?;
        Ok(blocks.iter().filter(|b| b.tag() == "CERTIFICATE").map(pem::encode).collect())
    }
    fn backup_tools(&self) -> Arc<dyn Tools>;
    /// The stored password of a user, also of one that is suspended. Nothing if none was set.
    fn stored_password(&self, user: &str) -> io::Result<Option<String>>;
    fn set_stored_password(&mut self, user: &str, hash: &str) -> io::Result<()>;
}

/// Programs that do the work. `seconds` limits each of them, even if its user stops it.
pub trait Tools: Send + Sync {
    /// A program that runs as the account's user, in the home directory. Links
    /// there lead only where that user may go anyway.
    fn as_owner(&self, owner: &Owner, seconds: u64, program: &str) -> io::Result<Command>;
    /// Writes the content of a database to its standard output. `server` are the client's first arguments.
    fn dump(&self, server: &[String], seconds: u64, database: &str) -> Command;
    /// Fills a database from its standard input, as the account's user. The file holds
    /// the password and must be deleted afterwards.
    fn load(&self, owner: &Owner, seconds: u64, access: &Access, database: &str) -> io::Result<(Command, Loading)>;
    /// Both as the account's user, whom PostgreSQL knows by its socket.
    fn dump_postgresql(&self, owner: &Owner, seconds: u64, database: &str) -> io::Result<Command>;
    fn load_postgresql(&self, owner: &Owner, seconds: u64, database: &str) -> io::Result<Command>;
}

thread_local! {
    /// How the programs of the job on this thread stand in line at the disk.
    static AT_THE_DISK: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(super) fn at_the_disk(place: u64) {
    AT_THE_DISK.set(Some(place));
}

/// `timeout` runs as root, because a customer could stop a program of their own and so hold everything up.
fn limited(seconds: u64) -> Command {
    let mut c = Command::new("/usr/bin/timeout");
    c.arg("--kill-after=5").arg(seconds.clamp(1, 7 * 86400).to_string()).args(["nice", "-n", "10"]);
    if let Some(place) = AT_THE_DISK.get() {
        c.args(["ionice", "-c2", &format!("-n{place}")]);
    }
    c.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL", "C").current_dir("/");
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    c
}

/// Not in the state folder, which the account's user could not enter.
fn runtime_folder() -> PathBuf {
    let socket = std::env::var_os("PANELKEEL_SOCKET").map_or(panelkeel_proto::DEFAULT_SOCKET.into(), PathBuf::from);
    socket.parent().unwrap_or(Path::new("/run")).into()
}

/// What a program that fills a database needs until it ends.
pub struct Loading {
    settings: PathBuf,
    _way: Option<crate::db::Loan>,
}

struct Programs;

impl Tools for Programs {
    fn as_owner(&self, owner: &Owner, seconds: u64, program: &str) -> io::Result<Command> {
        if owner.uid < system::MIN_UID || owner.gid < system::MIN_UID {
            return Err(io::Error::other("this is not an account's user id"));
        }
        let mut c = limited(seconds);
        c.arg("setpriv").arg(format!("--reuid={}", owner.uid)).arg(format!("--regid={}", owner.gid));
        c.args(["--clear-groups", "--no-new-privs", "--inh-caps=-all"]);
        // After the change of user: root itself never enters the home directory.
        c.args(["env", "-C"]).arg(&owner.home).arg(program);
        Ok(c)
    }

    fn dump(&self, server: &[String], seconds: u64, database: &str) -> Command {
        let mut c = limited(seconds);
        c.arg("mariadb-dump").args(server);
        c.args(["--default-character-set=utf8mb4", "--single-transaction", "--quick", "--routines"]);
        c.args(["--events", "--triggers", "--hex-blob", "--no-tablespaces", "--", database]);
        c
    }

    fn load(&self, owner: &Owner, seconds: u64, access: &Access, database: &str) -> io::Result<(Command, Loading)> {
        let (server, way) = crate::db::lend(access.server.as_ref(), owner.uid)?;
        let name = format!("load-{}", crate::random_text(20, b"abcdefghijklmnopqrstuvwxyz0123456789")?);
        let path = runtime_folder().join(name);
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        // The password has only letters and digits.
        writeln!(f, "[client]\nuser={}\npassword={}\n{}", access.user, access.password.0, server)?;
        chown(&path, Some(owner.uid), Some(owner.gid))?;
        let mut c = self.as_owner(owner, seconds, "mariadb")?;
        c.arg(format!("--defaults-file={}", path.display()));
        // Binary mode switches off the client's own commands, which could run programs.
        c.args(["--binary-mode", "--batch", "--local-infile=0", "--default-character-set=utf8mb4"]);
        c.arg(format!("--database={database}"));
        Ok((c, Loading { settings: path, _way: way }))
    }

    fn dump_postgresql(&self, owner: &Owner, seconds: u64, database: &str) -> io::Result<Command> {
        let mut c = self.as_owner(owner, seconds, "pg_dump")?;
        c.args(["--format=tar", "--no-owner", "--no-privileges", "--no-password", "--lock-wait-timeout=60s"]);
        postgresql(&mut c, owner, database);
        Ok(c)
    }

    fn load_postgresql(&self, owner: &Owner, seconds: u64, database: &str) -> io::Result<Command> {
        // Not `psql`, whose own commands could run programs.
        let mut c = self.as_owner(owner, seconds, "pg_restore")?;
        c.args(["--format=tar", "--no-owner", "--no-privileges", "--no-password", "--exit-on-error"]);
        // Otherwise it would write the statements to its standard output.
        c.arg(format!("--dbname={database}"));
        postgresql(&mut c, owner, database);
        Ok(c)
    }
}

fn postgresql(c: &mut Command, owner: &Owner, database: &str) {
    let from = |key, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
    c.env("PGHOST", from("PANELKEEL_PG_SOCKET", "/run/postgresql")).env("PGPORT", from("PANELKEEL_PG_PORT", "5432"));
    c.env("PGUSER", &owner.user).env("PGDATABASE", database);
}

impl System for system::Linux {
    fn backup_tools(&self) -> Arc<dyn Tools> {
        Arc::new(Programs)
    }

    fn stored_password(&self, user: &str) -> io::Result<Option<String>> {
        let text = fs::read("/etc/shadow")?;
        let text = String::from_utf8_lossy(&text);
        let field = text.lines().find_map(|l| l.strip_prefix(user)?.strip_prefix(':')?.split(':').next());
        // A lock is an exclamation mark before the password.
        let field = field.map(|f| f.trim_start_matches('!').to_owned());
        Ok(field.filter(|f| f.starts_with('$')))
    }

    fn set_stored_password(&mut self, user: &str, hash: &str) -> io::Result<()> {
        system::run("chpasswd", ["--encrypted"], Some(&format!("{user}:{hash}\n")))
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// Stands for `/`: home directories, and what was loaded into databases below `databases`.
    pub root: PathBuf,
    /// Databases whose dump fails.
    pub broken: Vec<String>,
    /// The certificate of the panel.
    pub certificate: String,
}

impl Fake {
    pub fn home(&self, user: &str) -> PathBuf {
        self.root.join("home").join(user)
    }
}

struct FakeTools(PathBuf, Vec<String>);

impl Tools for FakeTools {
    fn as_owner(&self, owner: &Owner, seconds: u64, program: &str) -> io::Result<Command> {
        if self.0.as_os_str().is_empty() {
            return Err(io::Error::other("the test has no folder for home directories"));
        }
        let home = self.0.join(owner.home.trim_start_matches('/'));
        fs::create_dir_all(&home)?;
        let mut c = limited(seconds);
        c.args(["env", "-C"]).arg(home).arg(program);
        Ok(c)
    }
    fn dump(&self, _: &[String], seconds: u64, database: &str) -> Command {
        let mut c = limited(seconds);
        match self.1.iter().any(|b| b == database) {
            true => c.arg("false"),
            false => c.args(["printf", "-- content of %s\n", database]),
        };
        c
    }
    fn load(&self, _: &Owner, seconds: u64, access: &Access, database: &str) -> io::Result<(Command, Loading)> {
        let folder = self.0.join("databases");
        fs::create_dir_all(&folder)?;
        let path = folder.join(format!("{}.password", access.user));
        fs::write(&path, &access.password.0)?;
        let mut c = limited(seconds);
        c.arg("dd").arg(format!("of={}", folder.join(database).display()));
        Ok((c, Loading { settings: path, _way: None }))
    }
    fn dump_postgresql(&self, _: &Owner, seconds: u64, database: &str) -> io::Result<Command> {
        const DUMP: &str = "d=$(mktemp -d); echo \"-- content of $1\" > $d/restore.sql; \
            tar -C $d --mtime=@0 -cf - restore.sql; rm -r $d";
        let mut c = limited(seconds);
        match self.1.iter().any(|b| b == database) {
            true => c.arg("false"),
            false => c.args(["sh", "-c", DUMP, "sh", database]),
        };
        Ok(c)
    }
    fn load_postgresql(&self, _: &Owner, seconds: u64, database: &str) -> io::Result<Command> {
        let mut c = limited(seconds);
        // Empty content stands for a dump that cannot be loaded.
        let to = self.0.join("databases");
        fs::create_dir_all(&to)?;
        c.args(["sh", "-c", "cat > \"$1\"; test -s \"$1\"", "sh"]).arg(to.join(database));
        Ok(c)
    }
}

impl System for FakeSystem {
    fn panel_certificate(&self) -> io::Result<String> {
        Ok(self.backup.certificate.clone())
    }
    fn backup_tools(&self) -> Arc<dyn Tools> {
        Arc::new(FakeTools(self.backup.root.clone(), self.backup.broken.clone()))
    }
    fn stored_password(&self, user: &str) -> io::Result<Option<String>> {
        Ok(self.users.get(user).map(|u| u.0.clone()).filter(|p| p.starts_with('$')))
    }
    fn set_stored_password(&mut self, user: &str, hash: &str) -> io::Result<()> {
        let u = self.users.get_mut(user).ok_or(io::ErrorKind::NotFound)?;
        (u.0, u.2) = (hash.into(), false);
        Ok(())
    }
}

// ---- running ----

/// A program at work. Its messages are read beside it, so that they cannot hold it up.
pub struct Running {
    child: Child,
    note: record::Command,
    messages: std::thread::JoinHandle<String>,
}

/// The end of a program.
pub struct Ended {
    pub code: Option<i32>,
    pub messages: String,
}

pub fn start(mut command: Command) -> io::Result<Running> {
    let args: Vec<_> = command.get_args().map(ToOwned::to_owned).collect();
    let note = record::Command::new(&command.get_program().to_string_lossy(), &args);
    let mut child = command.spawn().inspect_err(|e| note.failed(&e.to_string()))?;
    let mut pipe = child.stderr.take();
    let messages = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(pipe) = &mut pipe {
            let _ = pipe.take(1 << 16).read_to_end(&mut text);
            let _ = io::copy(pipe, &mut io::sink());
        }
        String::from_utf8_lossy(&text).into_owned()
    });
    Ok(Running { child, note, messages })
}

impl Running {
    pub fn input(&mut self) -> io::Result<ChildStdin> {
        self.child.stdin.take().ok_or_else(|| io::Error::other("the program has no input"))
    }

    pub fn output(&mut self) -> io::Result<ChildStdout> {
        self.child.stdout.take().ok_or_else(|| io::Error::other("the program has no output"))
    }

    pub fn wait(mut self) -> io::Result<Ended> {
        let status = self.child.wait()?;
        let messages = self.messages.join().unwrap_or_default();
        self.note.tool(status.success(), &messages);
        // `timeout` answers with 124, or 137 if it had to kill.
        let late = matches!(status.code(), Some(124 | 137)) || status.signal().is_some();
        Ok(Ended { code: if late { None } else { status.code() }, messages })
    }

    /// Waits, and makes everything but a clean end an error.
    pub fn succeed(self) -> io::Result<()> {
        let end = self.wait()?;
        match end.code {
            Some(0) => Ok(()),
            None => Err(io::Error::new(io::ErrorKind::TimedOut, "It took too long, or was stopped.")),
            Some(_) => Err(io::Error::other(last_line(&end.messages))),
        }
    }
}

/// The part of a program's messages that says what went wrong.
pub fn last_line(messages: &str) -> String {
    // PostgreSQL's programs repeat the statement after the reason.
    let reason = messages.lines().find(|l| l.starts_with("pg_") && l.contains(": error: "));
    let last = || messages.lines().rev().find(|l| !l.trim().is_empty());
    let line = reason.or_else(last).unwrap_or("The program gave no reason.");
    line.chars().filter(|c| !c.is_control()).take(400).collect()
}

/// Runs a small question as the account's user. Nothing if the answer is no.
pub fn ask(
    tools: &dyn Tools,
    owner: &Owner,
    program: &str,
    args: &[&std::ffi::OsStr],
    most: u64,
) -> io::Result<Option<Vec<u8>>> {
    let mut c = tools.as_owner(owner, 60, program)?;
    c.args(args).stdout(Stdio::piped());
    let mut running = start(c)?;
    let mut out = Vec::new();
    // Closed before the end if there is too much, which ends the program.
    running.output()?.take(most + 1).read_to_end(&mut out)?;
    let end = running.wait()?;
    if out.len() as u64 > most {
        return Err(io::Error::other("The file is too large for this."));
    }
    Ok((end.code == Some(0)).then_some(out))
}

/// Free and all bytes of the disk that holds a folder.
pub fn space(folder: &Path) -> io::Result<(u64, u64)> {
    let s = rustix::fs::statvfs(folder)?;
    Ok((s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
}

/// Counts what goes through, and stops before a disk is full.
pub struct Guarded<W> {
    to: W,
    folder: PathBuf,
    count: Option<Arc<AtomicU64>>,
    since: u64,
    stop: Arc<AtomicBool>,
}

pub fn stopped() -> io::Error {
    io::Error::other("It was stopped.")
}

/// Left free for everybody else, in bytes.
const RESERVE: u64 = 256 << 20;
const CHECK_EVERY: u64 = 32 << 20;

impl<W> Guarded<W> {
    pub fn new(to: W, folder: &Path, count: Option<Arc<AtomicU64>>) -> Self {
        Self { to, folder: folder.into(), count, since: CHECK_EVERY, stop: Arc::default() }
    }
    /// Also stops when this becomes true.
    pub fn until(self, stop: &Arc<AtomicBool>) -> Self {
        Self { stop: stop.clone(), ..self }
    }
    pub fn into_inner(self) -> W {
        self.to
    }
}

impl<W: Write> Write for Guarded<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        if self.since >= CHECK_EVERY {
            self.since = 0;
            if space(&self.folder)?.0 < RESERVE {
                return Err(io::Error::new(io::ErrorKind::StorageFull, "The disk is almost full."));
            }
        }
        let n = self.to.write(bytes)?;
        self.since += n as u64;
        if let Some(c) = &self.count {
            c.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

// ---- home directories ----

/// Puts a folder of the home directory, or all of it, in an archive, below `below`, or at its top.
/// Returns what was left out. `seen` hears of every entry.
#[allow(clippy::too_many_arguments)]
pub fn pack_home<W: Write>(
    tools: &dyn Tools,
    owner: &Owner,
    seconds: u64,
    folder: &Path,
    exclude: &[String],
    below: &str,
    to: &mut Writer<W>,
    mut seen: impl FnMut(&Entry),
) -> io::Result<Vec<String>> {
    read_home(tools, owner, seconds, folder, exclude, |mut e, from| {
        seen(&e);
        e.path = if e.path.as_os_str().is_empty() { below.into() } else { Path::new(below).join(&e.path) };
        if e.kind == Kind::HardLink {
            e.target = Path::new(below).join(&e.target);
        }
        to.put(&e, from)
    })
}

/// Reads a folder of the home directory, or all of it, as the account's user. `each` gets every entry with its content.
/// Returns what was left out.
pub fn read_home(
    tools: &dyn Tools,
    owner: &Owner,
    seconds: u64,
    folder: &Path,
    exclude: &[String],
    mut each: impl FnMut(Entry, &mut Reader<io::BufReader<ChildStdout>>) -> io::Result<()>,
) -> io::Result<Vec<String>> {
    let mut c = tools.as_owner(owner, seconds, "tar")?;
    c.args(["--create", "--file=-", "--format=gnu", "--one-file-system", "--ignore-failed-read", "--anchored"]);
    // Each name of a file gets its content, so that every file can be restored alone.
    c.args(["--wildcards", "--wildcards-match-slash", "--hard-dereference"]);
    c.args(exclude.iter().map(|e| format!("--exclude=./{e}")));
    c.arg("-C").arg(Path::new(".").join(folder)).args(["--", "."]).stdout(Stdio::piped());
    let mut running = start(c)?;
    let mut from = Reader::new(io::BufReader::with_capacity(1 << 16, running.output()?));
    let (mut count, mut left_out) = (0u64, Vec::new());
    let packed: io::Result<()> = (|| {
        while let Some(entry) = from.next_entry()? {
            let shown = entry.path.to_string_lossy().into_owned();
            match entry.for_home() {
                Ok(e) => {
                    count += 1;
                    each(e, &mut from)?;
                }
                Err(why) if left_out.len() < 1000 => left_out.push(format!("{shown}: {why}")),
                Err(_) => {}
            }
        }
        Ok(())
    })();
    let packed = packed.and_then(|()| from.finish());
    let end = running.wait()?;
    packed?;
    match end.code {
        Some(_) if count == 0 => return Err(io::Error::other(last_line(&end.messages))),
        // Files that nobody could read, or that changed meanwhile. The archive is good without them.
        Some(_) => left_out.extend(end.messages.lines().take(100).map(|l| l.chars().take(400).collect())),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Reading the home directory took too long, or was stopped.",
            ));
        }
    }
    Ok(left_out)
}

/// Unpacks entries into the home directory, as the account's user. `select` prepares each
/// one, or says why it is left out. Nothing for those that are not asked for.
/// Without `replace`, files that exist stay, and each is reported.
#[allow(clippy::too_many_arguments)]
pub fn unpack_home<R: Read>(
    tools: &dyn Tools,
    owner: &Owner,
    seconds: u64,
    from: &mut Reader<R>,
    count: &Arc<AtomicU64>,
    replace: bool,
    mut select: impl FnMut(Entry) -> io::Result<Option<Result<Entry, String>>>,
) -> io::Result<(u64, Vec<String>)> {
    let mut c = tools.as_owner(owner, seconds, "tar")?;
    c.args(["--extract", "--file=-", "--no-same-owner", "--preserve-permissions"]);
    // Folders that exist keep their permissions either way.
    c.arg(if replace { "--no-overwrite-dir" } else { "--keep-old-files" });
    // The account may have moved a folder elsewhere and left a link.
    c.args(["--keep-directory-symlink", "--warning=no-timestamp"]).stdin(Stdio::piped());
    let mut running = start(c)?;
    let home = if Path::new(&owner.home).exists() { PathBuf::from(&owner.home) } else { "/".into() };
    let input = io::BufWriter::with_capacity(1 << 16, running.input()?);
    let mut to = Writer::new(Guarded::new(input, &home, Some(count.clone())), "");
    let (mut files, mut left_out) = (0, Vec::new());
    let sent: io::Result<()> = (|| {
        while let Some(entry) = from.next_entry()? {
            match select(entry)? {
                Some(Ok(e)) => {
                    files += 1;
                    to.put(&e, from)?;
                }
                Some(Err(why)) if left_out.len() < 1000 => left_out.push(why),
                _ => {}
            }
        }
        Ok(())
    })();
    let sent = sent.and_then(|()| to.finish()?.into_inner().into_inner().map(drop).map_err(|e| e.into_error()));
    let end = running.wait()?;
    match (end.code, sent) {
        (Some(0), sent) => sent?,
        (None, _) => return Err(io::Error::new(io::ErrorKind::TimedOut, "Unpacking took too long, or was stopped.")),
        // It goes on after a file that could not be written, and reports each. Other numbers mean that it never began.
        (Some(1 | 2), Ok(())) => left_out
            .extend(end.messages.lines().filter(|l| !l.contains("Exiting with failure")).take(1000).map(last_line)),
        (Some(_), Ok(())) => return Err(io::Error::other(last_line(&end.messages))),
        (Some(_), Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
            return Err(io::Error::other(last_line(&end.messages)));
        }
        (Some(_), Err(e)) => return Err(e),
    }
    Ok((files, left_out))
}

// ---- databases ----

/// Removes what would keep a dump from loading as another user: who defined views and
/// programs, and a first line that only some versions of the client know.
pub struct WithoutDefiner<R> {
    from: R,
    line: Vec<u8>,
    at: usize,
    first: bool,
    /// Within a line whose beginning has been checked.
    inside: bool,
}

const BEGINNING: usize = 4096;

impl<R: io::BufRead> WithoutDefiner<R> {
    pub fn new(from: R) -> Self {
        Self { from, line: Vec::new(), at: 0, first: true, inside: false }
    }

    fn fill(&mut self) -> io::Result<()> {
        (self.at, self.line) = (0, Vec::new());
        // Lines can have many megabytes, so only their beginning is kept.
        while self.line.is_empty() {
            let n = self.from.by_ref().take(BEGINNING as u64).read_until(b'\n', &mut self.line)?;
            if n == 0 {
                return Ok(());
            }
            let starts = !std::mem::replace(&mut self.inside, self.line.last() != Some(&b'\n'));
            if starts && std::mem::take(&mut self.first) && self.line.starts_with(b"/*M!999999\\-") {
                while self.line.last() != Some(&b'\n') && n > 0 {
                    self.line.clear();
                    if self.from.by_ref().take(BEGINNING as u64).read_until(b'\n', &mut self.line)? == 0 {
                        break;
                    }
                }
                self.inside = false;
                self.line.clear();
                continue;
            }
            if starts && (self.line.starts_with(b"/*!50") || self.line.starts_with(b"CREATE ")) {
                self.line = without_definer(&self.line);
            }
        }
        Ok(())
    }
}

/// Cuts ``DEFINER=`user`@`host` `` out of a line.
fn without_definer(line: &[u8]) -> Vec<u8> {
    let find = |from: usize, what: &[u8]| line[from..].windows(what.len()).position(|w| w == what).map(|n| from + n);
    let cut = find(0, b"DEFINER=`").and_then(|start| {
        let at = find(start + 9, b"`@`")?;
        let end = find(at + 3, b"`")?;
        Some((start, end + 1))
    });
    match cut {
        Some((start, end)) => [&line[..start], line[end..].strip_prefix(b" ").unwrap_or(&line[end..])].concat(),
        None => line.into(),
    }
}

impl<R: io::BufRead> Read for WithoutDefiner<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.at == self.line.len() {
            self.fill()?;
        }
        let n = (&self.line[self.at..]).read(to)?;
        self.at += n;
        Ok(n)
    }
}

/// Fills a database. The error text is the server's.
pub fn load(
    tools: &dyn Tools,
    owner: &Owner,
    seconds: u64,
    access: &Access,
    database: &str,
    from: impl Read,
) -> io::Result<()> {
    let (mut c, loading) = tools.load(owner, seconds, access, database)?;
    c.stdin(Stdio::piped());
    let result = (|| {
        let mut running = start(c)?;
        let mut from = WithoutDefiner::new(io::BufReader::with_capacity(1 << 16, from));
        let mut to = running.input()?;
        let sent = io::copy(&mut from, &mut to);
        drop(to);
        let ended = running.succeed();
        match sent {
            // The program's own reason says more than a broken pipe.
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
            _ => ended,
        }
    })();
    fs::remove_file(&loading.settings)?;
    result
}

// ---- folders and files of root ----

/// Checks that only root can change the folder, or anything above it.
pub fn safe_folder(path: &Path) -> Result<(), String> {
    let mut at = PathBuf::from("/");
    let me = rustix::process::geteuid().as_raw();
    let parts: Vec<_> = path.components().skip(1).collect();
    if !path.is_absolute() || parts.iter().any(|p| !matches!(p, Component::Normal(_))) {
        return Err("The folder must be a complete path without “..”.".into());
    }
    for (n, part) in parts.iter().enumerate() {
        at.push(part);
        let m = fs::symlink_metadata(&at).map_err(|_| format!("There is no folder “{}”.", at.display()))?;
        let last = n + 1 == parts.len();
        // In a folder like /tmp nobody can move what belongs to root.
        let closed = m.mode() & 0o022 == 0 || !last && m.mode() & 0o1000 != 0;
        if !m.is_dir() || ![0, me].contains(&m.uid()) || !closed {
            return Err(format!("“{}” is not a folder that only root can change.", at.display()));
        }
    }
    Ok(())
}

/// Makes the folder, for root alone, below ones that only root can change.
pub fn make_folder(path: &Path) -> io::Result<()> {
    if let Some(above) = path.parent()
        && !path.exists()
    {
        make_folder(above)?;
        match std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    safe_folder(path).map_err(io::Error::other)
}

/// Opens an archive that an administrator put on the server.
pub fn open_safely(path: &Path) -> Result<File, String> {
    safe_folder(path.parent().unwrap_or(Path::new("/")))?;
    let mut options = OpenOptions::new();
    options.read(true).custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32);
    let file = options.open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("There is no file “{}”.", path.display()),
        _ => format!("“{}” cannot be opened.", path.display()),
    })?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || ![0, rustix::process::geteuid().as_raw()].contains(&m.uid()) || m.mode() & 0o022 != 0 {
        return Err(format!("“{}” must be a file that only root can change.", path.display()));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(text: &str) -> String {
        let mut out = String::new();
        WithoutDefiner::new(text.as_bytes()).read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn definers_go_and_data_stays() {
        assert_eq!(
            clean("/*!50013 DEFINER=`a``b`@`localhost` SQL SECURITY DEFINER */\n"),
            "/*!50013 DEFINER=`a``b`@`localhost` SQL SECURITY DEFINER */\n".replace("DEFINER=`a``b`@`localhost` ", "")
        );
        assert_eq!(
            clean("/*!50003 CREATE*/ /*!50017 DEFINER=`bob_x`@`localhost`*/ /*!50003 TRIGGER t"),
            "/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER t"
        );
        assert_eq!(clean("CREATE DEFINER=`x`@`%` PROCEDURE `p`()\n"), "CREATE PROCEDURE `p`()\n");
        // Text that a customer wrote is not touched, however long its line is.
        let data = format!("INSERT INTO t VALUES ('{}/*!50013 DEFINER=`a`@`b` */');\nnext", "x".repeat(BEGINNING * 3));
        assert_eq!(clean(&data), data);
        assert_eq!(clean("/*M!999999\\- enable the sandbox mode */ \n-- dump\n"), "-- dump\n");
        assert_eq!(clean(""), "");
    }

    #[test]
    fn folders_of_others_are_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("a/b");
        make_folder(&folder).unwrap();
        assert!(safe_folder(&folder).is_ok());
        let file = folder.join("x");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_safely(&file).is_ok());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(open_safely(&file).is_err());
        symlink("/etc/passwd", folder.join("link")).unwrap();
        assert!(open_safely(&folder.join("link")).is_err());
        symlink(&folder, dir.path().join("way")).unwrap();
        assert!(safe_folder(&dir.path().join("way")).is_err());
        assert!(safe_folder(&dir.path().join("a/../a")).is_err() && safe_folder(Path::new("a")).is_err());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(safe_folder(&folder).is_err() && make_folder(&folder.join("c")).is_err());
    }
}
