//! What customers do with their own backups. All of it waits for programs, so it runs beside the broker's lock.

use super::archive::{self, Entry, Kind, Reader, Writer};
use super::jobs::{Done, Work, gaps};
use super::pack::{self, Sink};
use super::{Move, Notes, Stored, Task, plan, problem, reason, remote, restore, tools, website};
use crate::mail::Owner;
use crate::{Caller, Panel, access, db, mail, reject, session, system};
use panelkeel_proto::backup::*;
use panelkeel_proto::{Failure, Op as AnyOp, Reply as AnyReply};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::{Arc, Mutex};

/// Programs that run for customers who wait: for one account, and together.
const MOST_WAITING: (usize, usize) = (2, 16);
/// Forwarders or filters of one account.
const LONGEST_TEXT: u64 = 8 << 20;
/// A download that takes longer than this has been given up.
const LONGEST_DOWNLOAD: u64 = 6 * 3600;

type Counts = Arc<Mutex<BTreeMap<String, usize>>>;

#[derive(Default)]
pub(super) struct Busy(Counts);

/// One place in the count. It is given back when this goes.
struct Place(Counts, String);

impl Busy {
    fn enter(&self, account: &str) -> Result<Place, Failure> {
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mine = counts.get(account).copied().unwrap_or(0);
        if mine >= MOST_WAITING.0 || counts.values().sum::<usize>() >= MOST_WAITING.1 {
            return reject("Other work on backups is running. Try again when it has ended.");
        }
        counts.insert(account.into(), mine + 1);
        Ok(Place(self.0.clone(), account.into()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&self.1) {
            *n -= 1;
        }
        counts.retain(|_, n| *n > 0);
    }
}

impl<S: system::System> Panel<S> {
    /// Runs an operation on backups. The caller has proved who they are.
    pub(crate) fn run_backup(&self, caller: Caller, op: AnyOp) -> Result<(AnyReply, Option<File>), Failure> {
        session::gate(&caller, &op)?;
        access::check(&self.lock(), &caller, &op)?;
        let AnyOp::Backup(op) = op else { return Err(Failure::AccessDenied) };
        let account = match &op {
            Op::ValidateDestination { id, disable } => {
                caller.need("all")?;
                return remote::validate(self, id, *disable).map(|r| (AnyReply::Backup(r), None));
            }
            Op::Archives { account }
            | Op::RestorePart { account, .. }
            | Op::Folder { account, .. }
            | Op::Versions { account, .. }
            | Op::RestoreFile { account, .. }
            | Op::Download { account, .. }
            | Op::SiteBackups { account }
            | Op::BackUpSite { account, .. }
            | Op::RestoreSite { account, .. }
            | Op::ExtractSite { account, .. }
            | Op::DeleteSiteBackups { account, .. }
            | Op::SiteSpace { account, .. } => account.clone(),
            _ => {
                let done = self.lock().run(caller, AnyOp::Backup(op));
                // There may be a new job.
                self.bell.notify_all();
                return done.map(|r| (r, None));
            }
        };
        caller.may_use(&account)?;
        let (owner, tools, place) = {
            let p = self.lock();
            if p.account(&account)?.suspension.is_some() && caller.user == account {
                return reject("The account is suspended.");
            }
            (p.mail_owner(&account)?, p.system.backup_tools(), p.backup.busy.enter(&account)?)
        };
        let mut file = None;
        let reply = match op {
            Op::Archives { .. } => Reply::Archives(self.archives(&owner, &*tools)?),
            Op::Folder { path, .. } => Reply::Folder(self.folder(&owner, &*tools, &path)?),
            Op::Versions { path, .. } => Reply::Versions(self.versions(&owner, &*tools, &path)?),
            Op::RestoreFile { path, set, overwrite, .. } => self.restore_file(&owner, &path, &set, overwrite)?,
            Op::RestorePart { part, into, files, timeout, .. } => {
                self.restore_part(&owner, part, into.as_deref(), &files, timeout)?
            }
            Op::Download { what, .. } => {
                let (name, from) = self.download(&owner, tools, what, place)?;
                file = Some(from);
                Reply::Download { name }
            }
            Op::SiteBackups { .. } => Reply::SiteBackups(website::list(&owner, &*tools)?),
            Op::BackUpSite { site, databases, email, .. } => {
                self.ask_backup(&owner, &*tools, site, databases, email)?
            }
            Op::RestoreSite { site, from, clean, databases, .. } => {
                self.ask_restore(&owner, &*tools, site, from, clean, databases)?
            }
            Op::ExtractSite { from, path, .. } => self.ask_extract(&owner, &*tools, from, &path)?,
            Op::DeleteSiteBackups { ids, .. } => website::delete(&owner, &*tools, &ids)?,
            Op::SiteSpace { site, .. } => {
                let (available, estimated) = self.site_space(&owner, &*tools, &site)?;
                Reply::Space { available, estimated }
            }
            _ => return Err(Failure::AccessDenied),
        };
        // There may be a new job.
        self.bell.notify_all();
        Ok((AnyReply::Backup(reply), file))
    }

    /// Full backups in the home directory, and the one that is being made.
    fn archives(&self, owner: &Owner, tools: &dyn tools::Tools) -> Result<Vec<Archive>, Failure> {
        let mut out = Vec::new();
        let pattern = format!("backup-*_{}.tar.gz", owner.user);
        let args = [".", "-maxdepth", "1", "-type", "f", "-name", &pattern, "-printf", "%s %T@ %f\\0"].map(OsStr::new);
        let found = tools::ask(tools, owner, "find", &args, 1 << 20).map_err(problem("read the home directory"))?;
        for line in found.unwrap_or_default().split(|b| *b == 0) {
            let Ok(line) = std::str::from_utf8(line) else { continue };
            let mut parts = line.splitn(3, ' ');
            let (Some(size), Some(time), Some(name)) = (parts.next(), parts.next(), parts.next()) else { continue };
            if !is_archive(name, &owner.user) {
                continue;
            }
            let time = time.split('.').next().and_then(|t| t.parse().ok()).unwrap_or(0);
            out.push(Archive { name: name.into(), bytes: size.parse().unwrap_or(0), time, started: None });
        }
        out.sort_by_key(|a| a.time);
        let p = self.lock();
        let unfinished = p.store.state.backup.jobs.iter().filter(|j| j.job.user == owner.user);
        for Stored { job, task } in unfinished {
            if let Some(Task::Customer { name, to: To::Home, .. }) = task {
                let time = if job.started > 0 { job.started } else { job.created };
                out.push(Archive {
                    name: format!("{name}.tar.gz"),
                    bytes: p.shown(job).bytes,
                    time,
                    started: Some(time),
                });
            }
        }
        Ok(out)
    }

    /// Every set that this account is in. Older ones than the account are of
    /// somebody else, who had the same name before.
    fn sets_of(&self, user: &str) -> Result<(Settings, Vec<Set>), Failure> {
        let (s, since) = {
            let p = self.lock();
            (p.settings().clone(), p.account(user)?.created_at)
        };
        let mut sets = plan::sets(&s);
        sets.retain(|x| x.started >= since && x.users.iter().any(|u| u == user));
        Ok((s, sets))
    }

    /// What the backups have in one folder, whatever became of it.
    fn folder(&self, owner: &Owner, tools: &dyn tools::Tools, path: &str) -> Result<Vec<Found>, Failure> {
        let folder = inside(owner, path)?;
        let (s, sets) = self.sets_of(&owner.user)?;
        let mut found: BTreeMap<String, FileKind> = BTreeMap::new();
        // The newest decides what something is.
        for set in &sets {
            plan::listed(&s, &set.id(), &owner.user, |l| {
                let at = Path::new(&l.0);
                if at.parent() == Some(&folder)
                    && let Some(name) = at.file_name()
                {
                    found.insert(name.to_string_lossy().into_owned(), l.1);
                }
            })
            .map_err(problem("read the list of files"))?;
        }
        let place = Path::new(".").join(&folder);
        let args = [place.as_os_str(), "-mindepth".as_ref(), "1".as_ref(), "-maxdepth".as_ref(), "1".as_ref()];
        let args = [&args[..], &["-printf".as_ref(), "%y%f\\0".as_ref()]].concat();
        let there = tools::ask(tools, owner, "find", &args, 32 << 20).map_err(problem("read the home directory"))?;
        let there = there.unwrap_or_default();
        let there: BTreeMap<&str, FileKind> = there
            .split(|b| *b == 0)
            .filter_map(|l| std::str::from_utf8(l).ok()?.split_at_checked(1))
            .map(|(kind, name)| (name, kind_of(kind)))
            .collect();
        let found = found.into_iter();
        Ok(found.map(|(name, kind)| Found { now: there.get(name.as_str()).copied(), name, kind }).collect())
    }

    fn versions(&self, owner: &Owner, tools: &dyn tools::Tools, path: &str) -> Result<Vec<Version>, Failure> {
        let wanted = inside(owner, path)?;
        let exists = exists(tools, owner, &wanted)?;
        let (s, sets) = self.sets_of(&owner.user)?;
        let mut out = Vec::new();
        for set in sets {
            let mut found = None;
            plan::listed(&s, &set.id(), &owner.user, |l| {
                if Path::new(&l.0) == wanted {
                    found = Some(l);
                }
            })
            .map_err(problem("read the list of files"))?;
            out.extend(found.map(|l| Version { set, kind: l.1, bytes: l.2, time: l.3, exists }));
        }
        out.reverse();
        Ok(out)
    }

    fn restore_file(&self, owner: &Owner, path: &str, set: &str, overwrite: bool) -> Result<Reply, Failure> {
        let wanted = inside(owner, path)?;
        if wanted.as_os_str().is_empty() || plan::NOT_LISTED.iter().any(|n| wanted.starts_with(n)) {
            return reject("This cannot be restored alone. Restore the whole account.");
        }
        let (settings, sets) = self.sets_of(&owner.user)?;
        if !sets.iter().any(|s| s.id() == set) {
            return reject("There is no such backup of this account.");
        }
        let archive = plan::file_of(&settings, set, &owner.user)?;
        let mut work = Work::new(self, settings.restore_timeout)?;
        if !overwrite && exists(&*work.tools, owner, &wanted)? {
            return reject("It exists. Allow overwriting it.");
        }
        let file = tools::open_safely(&archive).map_err(Failure::Rejected)?;
        let mut notes = Notes::default();
        let count =
            restore::files(&mut work, &file, &owner.user, &mut notes, |p| p.starts_with(&wanted).then_some(()))?;
        if count == 0 {
            return reject("The backup does not have it.");
        }
        finish(&notes, String::new())
    }

    fn restore_part(
        &self,
        owner: &Owner,
        part: Part,
        into: Option<&str>,
        files: &[String],
        timeout: u64,
    ) -> Result<Reply, Failure> {
        if files.is_empty() || files.len() > 100 {
            return reject("Name from 1 to 100 files.");
        }
        let most = self.lock().settings().restore_timeout;
        let mut work = Work::new(self, if timeout == 0 { most } else { timeout.min(most) })?;
        let id = work.open_log("part")?;
        let mut notes = Notes::default();
        for path in files {
            let since = notes.0.len();
            let done = self.restore_one(&mut work, owner, part, into, path, &mut notes);
            if let Err(e) = done {
                notes.add("", Outcome::Failed, format!("{}: {}", path.escape_debug(), reason(&e)));
            }
            work.note(&notes, since);
        }
        finish(&notes, id)
    }

    fn restore_one(
        &self,
        work: &mut Work<S>,
        owner: &Owner,
        part: Part,
        into: Option<&str>,
        path: &str,
        notes: &mut Notes,
    ) -> Result<(), Failure> {
        let real = real_path(&*work.tools, owner, path)?;
        let name = Path::new(&real).file_name().and_then(OsStr::to_str).unwrap_or_default().to_owned();
        let mut c = work.tools.as_owner(owner, work.seconds_left()?, "cat").map_err(problem("read the file"))?;
        c.arg("--").arg(&real).stdout(Stdio::piped());
        let mut running = tools::start(c).map_err(problem("read the file"))?;
        let output = running.output().map_err(problem("read the file"))?;
        let from = archive::open(output).map_err(problem("read the file"))?;
        let done = match part {
            Part::Files => files_from(work, owner, into, from, notes),
            Part::Databases => database_from(work, owner, into.unwrap_or_else(|| database_name(&name)), from, notes),
            Part::Forwarders | Part::Filters => {
                let mut text = String::new();
                from.take(LONGEST_TEXT + 1).read_to_string(&mut text).map_err(problem("read the file"))?;
                if text.len() as u64 > LONGEST_TEXT {
                    return reject("The file is too large.");
                }
                let mut p = self.lock();
                mail::copy::import_text(&mut p, &owner.user, part == Part::Forwarders, &text, notes)
            }
        };
        // It ends by itself, because nobody reads from it any more.
        let _ = running.wait();
        done?;
        notes.add("", Outcome::Restored, format!("The backup “{}” was read.", name.escape_debug()));
        Ok(())
    }

    fn download(
        &self,
        owner: &Owner,
        tools: Arc<dyn tools::Tools>,
        what: Download,
        place: Place,
    ) -> Result<(String, File), Failure> {
        let broken = "prepare the download";
        let user = &owner.user;
        let day = super::today();
        let (from, to) = io::pipe().map_err(problem(broken))?;
        let file = File::from(OwnedFd::from(from));
        let name = match what {
            Download::Archive(name) => {
                if !is_archive(&name, user) {
                    return reject("There is no such backup.");
                }
                let test = [
                    format!("./{name}"),
                    "-maxdepth".into(),
                    "0".into(),
                    "-type".into(),
                    "f".into(),
                    "-printf".into(),
                    "x".into(),
                ];
                let test: Vec<&OsStr> = test.iter().map(OsStr::new).collect();
                if tools::ask(&*tools, owner, "find", &test, 10).map_err(problem(broken))?.is_none_or(|x| x.is_empty())
                {
                    return reject("There is no such backup.");
                }
                let mut c = tools.as_owner(owner, LONGEST_DOWNLOAD, "cat").map_err(problem(broken))?;
                c.arg("--").arg(format!("./{name}")).stdout(to);
                let running = tools::start(c).map_err(problem(broken))?;
                std::thread::spawn(move || {
                    let _place = place;
                    running.wait()
                });
                name
            }
            Download::Site(id) => {
                let Some(found) = website::list(owner, &*tools)?.into_iter().find(|b| b.id == id) else {
                    return reject("There is no such backup.");
                };
                let mut c = tools.as_owner(owner, LONGEST_DOWNLOAD, "cat").map_err(problem(broken))?;
                c.arg("--").arg(format!("./{}", found.path)).stdout(to);
                let running = tools::start(c).map_err(problem(broken))?;
                std::thread::spawn(move || {
                    let _place = place;
                    running.wait()
                });
                format!("{id}.tar.gz")
            }
            Download::Home => {
                let owner = owner.clone();
                std::thread::spawn(move || {
                    let _place = place;
                    let mut to = Writer::new(Sink::new(io::BufWriter::with_capacity(1 << 16, to), true), "");
                    // Backups of backups would grow without end.
                    let exclude = [format!("backup-*_{}.tar.gz", owner.user)];
                    let done = tools::pack_home(
                        &*tools,
                        &owner,
                        LONGEST_DOWNLOAD,
                        Path::new(""),
                        &exclude,
                        "",
                        &mut to,
                        |_| (),
                    );
                    // Without its end, the file is recognised as broken.
                    done.and_then(|_| {
                        to.finish()?.finish().and_then(|w| w.into_inner().map(drop).map_err(|e| e.into_error()))
                    })
                    .unwrap_or_else(|e| panelkeel_log::warn!("backup: a download of {} broke off: {e}", owner.user));
                });
                format!("home-{user}-{day}.tar.gz")
            }
            Download::Database(name) => {
                let client = {
                    let p = self.lock();
                    p.db().database(user, &name)?;
                    p.database_client(p.db().active()).map_err(problem(broken))?
                };
                let mut c = tools.dump(&client, LONGEST_DOWNLOAD, &name);
                c.stdout(Stdio::piped());
                let mut running = tools::start(c).map_err(problem(broken))?;
                let mut content = running.output().map_err(problem(broken))?;
                let database = name.clone();
                std::thread::spawn(move || {
                    let _place = place;
                    let mut to = Sink::new(to, true);
                    let copied = io::copy(&mut content, &mut to);
                    drop(content);
                    let done = copied.and_then(|_| running.succeed()).and_then(|()| to.finish().map(drop));
                    done.unwrap_or_else(|e| panelkeel_log::warn!("backup: a download of {database} broke off: {e}"));
                });
                format!("{name}.sql.gz")
            }
            Download::Forwarders(_) | Download::Filters => {
                let p = self.lock();
                let (name, text) = match what {
                    Download::Forwarders(d) => {
                        let d = p.own_domain(user, &d)?;
                        (format!("aliases-{d}.gz"), mail::copy::forwarders_text(&p, user, &d))
                    }
                    _ => (format!("filter_info.{user}.yaml.gz"), mail::copy::filters_text(&p, user)),
                };
                drop(p);
                std::thread::spawn(move || {
                    let _place = place;
                    let mut to = Sink::new(to, true);
                    let _ = io::Write::write_all(&mut to, text.as_bytes()).and_then(|()| to.finish().map(drop));
                });
                name
            }
        };
        Ok((name, file))
    }
}

fn kind_of(letter: &str) -> FileKind {
    match letter {
        "d" => FileKind::Dir,
        "f" => FileKind::File,
        "l" => FileKind::Symlink,
        _ => FileKind::Unknown,
    }
}

/// A path that the customer named, relative to the home directory. It may be written in full.
pub(super) fn inside(owner: &Owner, path: &str) -> Result<PathBuf, Failure> {
    let home = owner.home.trim_matches('/');
    let path = path.trim_start_matches('/');
    let rest = match path.strip_prefix(home) {
        Some(r) if r.is_empty() || r.starts_with('/') => r.trim_start_matches('/'),
        _ => path,
    };
    match archive::clean(Path::new(rest)) {
        Some(p) if !path.contains('\0') && path.len() <= 4096 => Ok(p),
        _ => reject("The path is not valid."),
    }
}

fn exists(tools: &dyn tools::Tools, owner: &Owner, path: &Path) -> Result<bool, Failure> {
    let place = Path::new(".").join(path);
    let args = [place.as_os_str(), "-maxdepth".as_ref(), "0".as_ref()];
    Ok(tools::ask(tools, owner, "find", &args, 1 << 14).map_err(problem("read the home directory"))?.is_some())
}

/// Follows links as the account's user, and refuses what lies outside the home directory.
fn real_path(tools: &dyn tools::Tools, owner: &Owner, path: &str) -> Result<String, Failure> {
    let place = Path::new(".").join(inside(owner, path)?);
    let args = ["-e".as_ref(), "-z".as_ref(), "--".as_ref(), OsStr::new("."), place.as_os_str()];
    let found = tools::ask(tools, owner, "realpath", &args, 1 << 14).map_err(problem("read the home directory"))?;
    let text = found.and_then(|f| String::from_utf8(f).ok()).unwrap_or_default();
    let mut parts = text.split('\0');
    match (parts.next(), parts.next()) {
        (Some(home), Some(real)) if !home.is_empty() && real.strip_prefix(home).is_some_and(|r| r.starts_with('/')) => {
            Ok(real.into())
        }
        _ => reject(format!("There is no file “{}” in the home directory.", path.escape_debug())),
    }
}

/// `user_db.sql.gz` belongs to the database `user_db`.
fn database_name(file: &str) -> &str {
    let name = file.strip_suffix(".gz").unwrap_or(file);
    name.strip_suffix(".sql").unwrap_or(name)
}

/// The names that full backups get. No other file can be downloaded as one.
fn is_archive(name: &str, user: &str) -> bool {
    let middle =
        name.strip_prefix("backup-").and_then(|n| n.strip_suffix(".tar.gz")?.strip_suffix(user)?.strip_suffix('_'));
    middle.is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
}

/// The time is this server's.
pub(super) fn archive_name(user: &str) -> String {
    format!("backup-{}_{user}", chrono::Local::now().format("%-m.%-d.%Y_%H-%M-%S"))
}

fn finish(notes: &Notes, job: String) -> Result<Reply, Failure> {
    let messages: Vec<String> = notes.0.iter().map(|f| f.text.clone()).collect();
    if notes.count(Outcome::Failed) + notes.count(Outcome::Dangerous) == 0 {
        return Ok(Reply::Restored { job, messages });
    }
    // Something else may have worked, so everything is told.
    reject(format!("Not everything was restored. {}", messages.iter().take(20).cloned().collect::<Vec<_>>().join(" ")))
}

/// Files of a full backup or of a download of the home directory.
fn files_from<S: system::System>(
    work: &mut Work<S>,
    owner: &Owner,
    into: Option<&str>,
    from: impl Read,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let below = into.map_or(Ok(PathBuf::new()), |i| inside(owner, i))?;
    let mut from = Reader::new(from);
    // A full backup has the files in a folder of its only top folder. The record comes first in it.
    let mut full = None;
    let place = |path: &Path, full: &mut Option<PathBuf>| -> Option<PathBuf> {
        let path = archive::clean(path)?;
        let mut parts = path.components();
        let top = PathBuf::from(parts.next()?.as_os_str());
        let first = top.to_string_lossy();
        if full.is_none()
            && (first.starts_with("backup-") || first.starts_with("cpmove-"))
            && parts.as_path() == Path::new("panelkeel")
        {
            *full = Some(top.clone());
        }
        match full {
            Some(t) if *t == top => {
                parts.as_path().strip_prefix("homedir").ok().filter(|p| !p.as_os_str().is_empty()).map(Into::into)
            }
            _ => Some(path),
        }
    };
    let count = restore::unpack(work, &mut from, &owner.user, true, notes, |entry, _| {
        let Some(path) = place(&entry.path, &mut full) else { return Ok(None) };
        let target = match entry.kind {
            Kind::HardLink => match place(&entry.target, &mut full) {
                Some(t) => below.join(t),
                None => return Ok(None),
            },
            _ => entry.target.clone(),
        };
        Ok(Some(Entry { path: below.join(path), target, ..entry }))
    })?;
    if count == 0 { reject("The archive has no files.") } else { Ok(()) }
}

fn database_from<S: system::System>(
    work: &mut Work<S>,
    owner: &Owner,
    name: &str,
    from: impl Read,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let user = &owner.user;
    let to = Move { old_user: user.clone(), user: user.clone(), ..Move::default() };
    let copy = {
        let mut p = work.panel.lock();
        let known = p.db().database(user, name).is_ok();
        let mut now = if known { db::copy::export_here(&mut p, user)? } else { db::copy::Copy::default() };
        let one = now.databases.remove(name).unwrap_or_default();
        let copy = db::copy::Copy { databases: [(name.to_owned(), one)].into(), ..Default::default() };
        if !known && db::copy::import(&mut p, &to, &copy, notes).is_empty() {
            return reject("The database could not be created.");
        }
        copy
    };
    restore::fill(work, &to, name, &copy.databases[name], from)?;
    notes.add("Mysql", Outcome::Restored, format!("The database “{name}” was restored."));
    Ok(())
}

/// Makes a full backup and brings it where the customer wants it.
pub(super) fn full_backup<S: system::System>(
    work: &mut Work<S>,
    user: &str,
    name: &str,
    to: To,
    home: bool,
    email: &str,
) -> Result<Done, Failure> {
    let done = make(work, user, name, to, home);
    if !email.is_empty() {
        let (title, text) = match &done {
            Ok(d) if d.problem.is_empty() => ("Your backup is ready", format!("The backup {} is complete.", d.file)),
            Ok(d) => ("Your backup is not complete", format!("The backup {} is ready. {}", d.file, d.problem)),
            Err(e) => ("Your backup failed", format!("The backup could not be made. {}", reason(e))),
        };
        tell(work, user, email, title, &text);
    }
    done
}

/// Sends a message about the end of a job. If that fails, only the log says so.
pub(super) fn tell<S: system::System>(work: &mut Work<S>, user: &str, email: &str, title: &str, text: &str) {
    let message = format!(
        "To: {email}\nSubject: {title}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\nAccount: {user}\n\n{text}\n"
    );
    let mut p = work.panel.lock();
    let sent = match p.mail_owner(user) {
        Ok(_) if p.system.mail_host().is_none() => Err("no mail server is set up on this server".into()),
        Ok(owner) => p.system.send_mail(&owner, email, &message).map_err(|e| e.to_string()),
        Err(e) => Err(reason(&e)),
    };
    drop(p);
    if let Err(e) = sent {
        work.log(&format!("The message to {email} could not be sent: {e}"));
    }
}

fn make<S: system::System>(work: &mut Work<S>, user: &str, name: &str, to: To, home: bool) -> Result<Done, Failure> {
    let to = match to {
        To::Place(place) => To::Place(own_key(work, user, place)?),
        To::Home => To::Home,
    };
    let file = work.folder.join(format!("{name}.tar.gz"));
    let skip = Skip { home: !home, ..Skip::default() };
    let report = pack::pack_to_file(work, user, &skip, false, &file, |_| ())?;
    let name = format!("{name}.tar.gz");
    let mut from = File::open(&file).map_err(problem("read the archive"))?;
    match to {
        To::Home => {
            let owner = work.panel.lock().mail_owner(user)?;
            into_home(work, &owner, "", &name, |_, mut to| io::copy(&mut from, &mut to).map(|_| ()))
                .map_err(problem("write the backup to the home directory"))?;
        }
        To::Place(place) => remote::deliver(work, *place, from, &name)?,
    }
    work.log("The backup is where it was asked for.");
    Ok(Done { file: name, problem: gaps(&report), ..Done::default() })
}

/// A customer names a key in `~/.ssh`. It is read as that user.
fn own_key<S: system::System>(
    work: &Work<S>,
    user: &str,
    mut place: Box<panelkeel_proto::backup::Place>,
) -> Result<Box<panelkeel_proto::backup::Place>, Failure> {
    let panelkeel_proto::backup::Place::Sftp { login: Login::Key { file, .. }, .. } = &*place else { return Ok(place) };
    if file.is_empty() || file.starts_with(['.', '-']) || file.contains('/') || file.chars().any(char::is_control) {
        return reject("The name of the key is not valid.");
    }
    let owner = work.panel.lock().mail_owner(user)?;
    let path = real_path(&*work.tools, &owner, &format!(".ssh/{file}"))?;
    let text = tools::ask(&*work.tools, &owner, "cat", &["--".as_ref(), OsStr::new(&path)], 1 << 16);
    let text = text.map_err(problem("read the key"))?.and_then(|t| String::from_utf8(t).ok()).unwrap_or_default();
    remote::with_key(&mut place, text)?;
    Ok(place)
}

/// Writes a file into the home directory as its user, so that its quota and its links count for that
/// user alone. It has its name only when it is complete. `folder` is empty or ends in a slash.
pub(super) fn into_home<S: system::System, T>(
    work: &mut Work<S>,
    owner: &Owner,
    folder: &str,
    name: &str,
    fill: impl FnOnce(&mut Work<S>, ChildStdin) -> io::Result<T>,
) -> io::Result<T> {
    let partial = format!("./{folder}.{name}.partial");
    // First empty and closed to others, then filled.
    as_owner(work, owner, "install", &["-m", "0600", "/dev/null", &partial])?;
    let done = (|| {
        let mut c = work.tools.as_owner(owner, seconds(work)?, "dd")?;
        c.arg(format!("of={partial}")).args(["bs=1M", "conv=notrunc,nocreat", "oflag=nofollow", "status=none"]);
        c.stdin(Stdio::piped());
        let mut running = tools::start(c)?;
        let to = running.input()?;
        let filled = fill(work, to);
        let ended = running.succeed();
        let filled = match filled {
            // The program's own reason says more than a broken pipe.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Err(ended.err().unwrap_or(e)),
            other => other?,
        };
        ended?;
        // Unlike a move, this fails if the name is taken.
        as_owner(work, owner, "ln", &["-T", "--", &partial, &format!("./{folder}{name}")])?;
        let _ = as_owner(work, owner, "rm", &["-f", "--", &partial]);
        Ok(filled)
    })();
    if done.is_err() {
        let _ = as_owner(work, owner, "rm", &["-f", "--", &partial]);
    }
    done
}

fn seconds<S: system::System>(work: &Work<S>) -> io::Result<u64> {
    work.seconds_left().map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
}

/// Runs a program in the home directory, as its user.
pub(super) fn as_owner<S: system::System>(
    work: &Work<S>,
    owner: &Owner,
    program: &str,
    args: &[&str],
) -> io::Result<()> {
    // Also for cleaning up, when the job has been stopped or its time is over.
    let left = work.until.saturating_duration_since(std::time::Instant::now()).as_secs();
    let mut c = work.tools.as_owner(owner, left.max(30), program)?;
    c.args(args);
    tools::start(c)?.succeed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_paths() {
        assert!(is_archive(&format!("{}.tar.gz", archive_name("bob")), "bob"));
        for bad in [
            "backup-1_alice.tar.gz",
            "backup-_bob.tar.gz",
            "backup-a/b_bob.tar.gz",
            "x_bob.tar.gz",
            "backup-1_bob.tar",
            "",
        ] {
            assert!(!is_archive(bad, "bob"), "{bad}");
        }
        let owner = Owner { user: "bob".into(), uid: 1001, gid: 1001, home: "/home/bob".into() };
        for (given, is) in [
            ("/home/bob/a/b", "a/b"),
            ("home/bob/a", "a"),
            ("a//b/", "a/b"),
            ("/", ""),
            ("/home/bobby/x", "home/bobby/x"),
            ("/public_html/", "public_html"),
        ] {
            assert_eq!(inside(&owner, given).unwrap(), Path::new(is), "{given}");
        }
        for bad in ["../x", "a/../../b", "a\0b"] {
            assert!(inside(&owner, bad).is_err(), "{bad}");
        }
        assert_eq!(database_name("bob_x.sql.gz"), "bob_x");
        assert_eq!(database_name("bob_x.sql"), "bob_x");
    }

    #[test]
    fn places_are_counted() {
        let busy = Busy::default();
        let one = busy.enter("bob").unwrap();
        let _two = busy.enter("bob").unwrap();
        assert!(busy.enter("bob").is_err());
        assert!(busy.enter("alice").is_ok());
        drop(one);
        assert!(busy.enter("bob").is_ok());
    }
}
