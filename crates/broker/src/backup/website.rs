//! Backups of one website or one WordPress. They lie in the home directory, belong to the customer
//! and can be changed by them, so everything read from them is hostile.
//!
//! An archive has a record, `mysql/NAME.sql` for each database, and the website's folder as `files`.
//! A copy of the record beside it lets a list be made without opening the archives.

use super::archive::{Kind, Writer};
use super::customer::{as_owner, inside, into_home, tell};
use super::jobs::{Done, Work};
use super::pack::{self, Sink};
use super::tools::{self, Guarded, Running, Tools};
use super::{Move, Notes, Stored, Task, problem, reason, restore};
use crate::db::copy::{self, Copy, Database};
use crate::mail::Owner;
use crate::{Inner, Panel, db, domains, now, pg, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering;

/// For websites and for WordPress. Documented.
pub(crate) const FOLDERS: [&str; 2] = ["website_backups", "wordpress-backups"];
const RECORD: &str = "panelkeel/website.json";
const LONGEST_RECORD: u64 = 256 << 10;
/// Ended jobs that are remembered for each account, and those that may wait or run.
const MOST_JOBS: (usize, usize) = (20, 3);
const STOPPED: &str = "It was stopped.";

/// What an archive says about itself.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Record {
    site: String,
    sites: Vec<String>,
    /// Milliseconds.
    made: i64,
    databases: Vec<String>,
    /// How to make the databases and their users again. Only within the archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Copy>,
}

/// A job as it was asked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Order {
    pub job: SiteJob,
    /// Nothing for unpacking, which needs no website.
    target: Option<SiteName>,
    databases: Option<Vec<String>>,
    clean: bool,
    email: String,
    pub expected: u64,
}

impl Order {
    pub fn changes(&self, wordpress: u64) -> bool {
        self.job.work != SiteWork::Extract && self.target == Some(SiteName::WordPress(wordpress))
    }
}

pub(super) fn word(work: SiteWork) -> &'static str {
    match work {
        SiteWork::Create => "backup",
        SiteWork::Restore => "restore",
        SiteWork::Extract => "unpacking",
    }
}

/// A website as it is now.
struct Target {
    name: String,
    wordpress: Option<u64>,
    /// Its folder, from the home directory.
    path: PathBuf,
    /// Every domain whose files are in that folder.
    sites: Vec<String>,
    /// Folders in it that are not part of it, from there.
    skip: Vec<String>,
}

fn target<S: system::System>(p: &Inner<S>, user: &str, site: &SiteName) -> Result<Target, Failure> {
    let home = format!("{}/", p.account(user)?.home);
    let (name, wordpress, full, sites, skip) = match site {
        SiteName::Website(domain) => {
            let domain = domain.to_ascii_lowercase();
            let all = domains::websites(p, user);
            let Some(site) = all.iter().find(|w| !domain.starts_with("*.") && w.names().contains(&domain)) else {
                return reject("This is not a domain of the account.");
            };
            let within = |w: &&crate::sites::Website| Path::new(&w.docroot).starts_with(&site.docroot);
            let sites = all.iter().filter(within).flat_map(|w| w.names()).collect();
            (domain, None, site.docroot.clone(), sites, vec![])
        }
        SiteName::WordPress(id) => {
            let site = &p.stored_site(user, *id)?.site;
            let name = format!("{}/{}", site.domain, site.folder).trim_end_matches('/').to_owned();
            (name.clone(), Some(*id), site.path.clone(), vec![name], p.others_in(user, site))
        }
    };
    match full.strip_prefix(&home).filter(|p| !p.trim_matches('/').is_empty()) {
        Some(path) => {
            let below = format!("{full}/");
            let skip = skip.iter().filter_map(|s| s.strip_prefix(&below)).map(Into::into).collect();
            Ok(Target { name, wordpress, path: path.into(), sites, skip })
        }
        None => reject("The website has the whole home directory as its folder. Make a full backup of the account."),
    }
}

fn dotted(path: &Path) -> String {
    Path::new(".").join(path).to_string_lossy().into_owned()
}

fn is_id(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text.len() <= 250
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-~:+".contains(&b))
}

/// The newest first. An archive without a readable record is left out, as documented.
pub(super) fn list(owner: &Owner, tools: &dyn Tools) -> Result<Vec<SiteBackup>, Failure> {
    let mut out = Vec::new();
    for folder in FOLDERS {
        let at = format!("./{folder}/");
        let find = |more: &[&str]| {
            let args: Vec<&OsStr> = [&[at.as_str(), "-maxdepth", "1", "-type", "f", "-name"], more]
                .concat()
                .into_iter()
                .map(OsStr::new)
                .collect();
            let found =
                tools::ask(tools, owner, "find", &args, 32 << 20).map_err(problem("read the home directory"))?;
            Ok(found.unwrap_or_default())
        };
        let sizes = find(&["*.tar.gz", "-printf", "%s %f\\0"])?;
        let sizes: BTreeMap<&str, u64> = sizes
            .split(|b| *b == 0)
            .filter_map(|l| std::str::from_utf8(l).ok()?.split_once(' '))
            .filter_map(|(size, name)| Some((name.strip_suffix(".tar.gz")?, size.parse().ok()?)))
            .collect();
        let most = format!("-{}k", LONGEST_RECORD >> 10);
        let records = find(&["*.json", "-size", &most, "-printf", "\\0%f\\0", "-exec", "cat", "--", "{}", ";"])?;
        let mut parts = records.split(|b| *b == 0).skip(1);
        while let (Some(name), Some(text)) = (parts.next(), parts.next()) {
            let id = std::str::from_utf8(name).ok().and_then(|n| n.strip_suffix(".json"));
            let Some((id, bytes)) = id.filter(|i| is_id(i)).and_then(|i| Some((i, *sizes.get(i)?))) else { continue };
            let Ok(r) = serde_json::from_slice::<Record>(text) else { continue };
            out.push(SiteBackup {
                id: id.into(),
                site: r.site,
                wordpress: folder == FOLDERS[1],
                bytes,
                made: r.made,
                path: format!("{folder}/{id}.tar.gz"),
                sites: r.sites,
                databases: r.databases,
            });
        }
    }
    out.sort_by(|a, b| b.made.cmp(&a.made).then(b.id.cmp(&a.id)));
    Ok(out)
}

fn find(owner: &Owner, tools: &dyn Tools, id: &str) -> Result<SiteBackup, Failure> {
    let found = list(owner, tools)?.into_iter().find(|b| b.id == id);
    found.ok_or_else(|| Failure::Rejected("There is no such backup.".into()))
}

pub(super) fn delete(owner: &Owner, tools: &dyn Tools, ids: &[String]) -> Result<Reply, Failure> {
    if ids.len() > 1000 {
        return reject("Delete up to 1000 backups at a time.");
    }
    let all = list(owner, tools)?;
    let one = |id: &String| -> Result<(), String> {
        let found = all.iter().find(|b| b.id == *id).ok_or("There is no such backup.")?;
        let archive = format!("./{}", found.path);
        let record = archive.replace(".tar.gz", ".json");
        let mut c = tools.as_owner(owner, 60, "rm").map_err(|e| e.to_string())?;
        c.args(["-f", "--", &archive, &record]);
        tools::start(c).and_then(Running::succeed).map_err(|e| e.to_string())
    };
    Ok(Reply::Deleted(ids.iter().map(|id| (id.clone(), one(id).err())).collect()))
}

impl<S: system::System> Inner<S> {
    pub(super) fn stop_site_job(&mut self, user: &str, id: &str) -> Result<Reply, Failure> {
        let mut jobs = self.store.state.backup.jobs.iter();
        let found = jobs.find(|j| j.job.id == id && j.job.user == user && j.job.kind == JobKind::Site);
        let Some(Stored { job, task: Some(_) }) = found else { return reject("This is not running.") };
        if job.site.as_ref().is_some_and(|s| s.work == SiteWork::Restore) {
            return reject("A restore cannot be stopped, because half of it would leave a broken website.");
        }
        if job.stage == Stage::Running {
            if let Some((_, stop)) = self.backup.steps.get(id) {
                stop.store(true, Ordering::Relaxed);
            }
            return Ok(Reply::Done);
        }
        self.save_backup(|s| {
            for j in s.jobs.iter_mut().filter(|j| j.job.id == id) {
                (j.task, j.job.stage, j.job.finished) = (None, Stage::Failed, now());
                j.job.problem = STOPPED.into();
            }
        })?;
        Ok(Reply::Done)
    }

    fn add_site_job(&mut self, user: &str, order: Order) -> Result<Reply, Failure> {
        let mine = |j: &&Stored| j.job.user == user;
        let changes = |j: &Stored| match &j.task {
            None => false,
            Some(Task::Site(o)) => o.job.work != SiteWork::Extract,
            Some(Task::Customer { .. }) => true,
            // The queue of restores can wait for days.
            Some(_) => j.job.stage == Stage::Running,
        };
        let jobs = &self.store.state.backup.jobs;
        if order.job.work != SiteWork::Extract && jobs.iter().filter(mine).any(changes) {
            return reject("Another backup or restore of this account is running. Wait until it has ended.");
        }
        let ours = |j: &&Stored| j.job.user == user && j.job.kind == JobKind::Site;
        if jobs.iter().filter(ours).filter(|j| j.task.is_some()).count() >= MOST_JOBS.1 {
            return reject("Other work on backups is running. Try again when it has ended.");
        }
        let ended: Vec<String> =
            jobs.iter().filter(ours).filter(|j| j.task.is_none()).map(|j| j.job.id.clone()).collect();
        if let Some(more) = (ended.len() + 1).checked_sub(MOST_JOBS.0) {
            self.forget_jobs(|j| ended[..more].contains(&j.job.id))?;
        }
        self.add_job(JobKind::Site, user, Task::Site(order))
    }
}

impl<S: system::System> Panel<S> {
    /// What the account may still use, or nothing without a limit, and what the files of the website take.
    pub(super) fn site_space(
        &self,
        owner: &Owner,
        tools: &dyn Tools,
        site: &SiteName,
    ) -> Result<(Option<u64>, u64), Failure> {
        let (path, available) = {
            let mut p = self.lock();
            let a = p.account(&owner.user)?.clone();
            let available = match a.limits.quota_mb {
                Some(limit) if p.system.quota_problem().is_none() => {
                    let used = p.system.quota_usage(a.uid).map_err(crate::internal("read the disk usage"))?.0;
                    Some((limit << 20).saturating_sub(used))
                }
                // Not enforced on this server, but still what was sold.
                Some(limit) => Some((limit << 20).saturating_sub(p.info(&owner.user, &a).disk_used_mb << 20)),
                None => None,
            };
            (target(&p, &owner.user, site)?.path, available)
        };
        let path = dotted(&path);
        let args = ["--summarize", "--bytes", "--", &path].map(OsStr::new);
        let found = tools::ask(tools, owner, "du", &args, 1 << 14).map_err(problem("measure the website"))?;
        let text = String::from_utf8_lossy(&found.unwrap_or_default()).into_owned();
        // As documented, 0 if it cannot be measured.
        Ok((available, text.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0)))
    }

    pub(super) fn ask_backup(
        &self,
        owner: &Owner,
        tools: &dyn Tools,
        site: SiteName,
        databases: Vec<String>,
        email: String,
    ) -> Result<Reply, Failure> {
        let user = &owner.user;
        if !email.is_empty() {
            crate::validate::email(&email).map_err(Failure::Rejected)?;
        }
        if databases.len() > 1000 {
            return reject("Name up to 1000 databases.");
        }
        let (available, estimated) = self.site_space(owner, tools, &site)?;
        if available.is_some_and(|a| a < estimated) {
            return reject("The account has not enough disk space left for this backup.");
        }
        let mut p = self.lock();
        for name in &databases {
            if pg::is_own(&p, user, name, false) {
                return reject("PostgreSQL databases are only in full backups of the account.");
            }
            p.db().database(user, name)?;
        }
        if let SiteName::WordPress(id) = site {
            if !databases.is_empty() {
                return reject("A WordPress is saved with its own database. Name no others.");
            }
            p.free_site(user, id)?;
        }
        let t = target(&p, user, &site)?;
        let taken: Vec<String> =
            p.store.state.backup.jobs.iter().filter_map(|j| Some(j.job.site.as_ref()?.backup.clone())).collect();
        // Two within a second would have the same name.
        let id = (0..).map(|n| new_id(&t, n)).find(|id| !taken.contains(id)).unwrap_or_default();
        let job = SiteJob {
            work: SiteWork::Create,
            site: t.name,
            wordpress: t.wordpress.is_some(),
            backup: id,
            path: String::new(),
            step: String::new(),
        };
        let order =
            Order { job, target: Some(site), databases: Some(databases), clean: false, email, expected: estimated };
        p.add_site_job(user, order)
    }

    pub(super) fn ask_restore(
        &self,
        owner: &Owner,
        tools: &dyn Tools,
        site: SiteName,
        from: String,
        clean: bool,
        databases: Option<Vec<String>>,
    ) -> Result<Reply, Failure> {
        let found = find(owner, tools, &from)?;
        let mut p = self.lock();
        let t = target(&p, &owner.user, &site)?;
        belongs(&t, found.wordpress, &found.site, &found.sites)?;
        if let Some(unknown) = databases.iter().flatten().find(|d| !found.databases.contains(d)) {
            return reject(format!("The backup does not have the database “{}”.", unknown.escape_debug()));
        }
        if let SiteName::WordPress(id) = site {
            p.free_site(&owner.user, id)?;
        }
        let job = SiteJob {
            work: SiteWork::Restore,
            site: t.name,
            wordpress: found.wordpress,
            backup: from,
            path: String::new(),
            step: String::new(),
        };
        let order = Order { job, target: Some(site), databases, clean, email: String::new(), expected: 0 };
        p.add_site_job(&owner.user, order)
    }

    pub(super) fn ask_extract(
        &self,
        owner: &Owner,
        tools: &dyn Tools,
        from: String,
        path: &str,
    ) -> Result<Reply, Failure> {
        let to = inside(owner, path)?;
        let Some(path) = to.to_str() else { return reject("The path is not valid.") };
        let found = find(owner, tools, &from)?;
        let job = SiteJob {
            work: SiteWork::Extract,
            site: found.site,
            wordpress: found.wordpress,
            backup: from,
            path: path.into(),
            step: String::new(),
        };
        let order = Order { job, target: None, databases: None, clean: false, email: String::new(), expected: 0 };
        self.lock().add_site_job(&owner.user, order)
    }
}

/// The forms are documented. A slash in the address of a WordPress becomes an underscore, which is not.
fn new_id(t: &Target, later: i64) -> String {
    let time = chrono::Local::now() + chrono::Duration::seconds(later);
    let name: String = t.name.replace('/', "_").chars().take(180).collect();
    match t.wordpress {
        None => format!("{name}-{}", time.format("%Y.%m.%d_%H-%M-%S")),
        Some(_) => format!("{name}__{}", time.format("%Y-%m-%dT%H:%M:%S%z")),
    }
}

fn belongs(t: &Target, wordpress: bool, site: &str, sites: &[String]) -> Result<(), Failure> {
    let fits = match t.wordpress {
        Some(_) => wordpress && site == t.name,
        None => !wordpress && sites.contains(&t.name),
    };
    // Documented is only that it must exist. The files of another website would replace those of this one.
    if fits { Ok(()) } else { reject("This backup is of another website.") }
}

pub(super) fn run<S: system::System>(work: &mut Work<S>, user: &str, order: &Order) -> Result<Done, Failure> {
    let owner = work.panel.lock().mail_owner(user)?;
    let done = match order.job.work {
        SiteWork::Create => create(work, &owner, order),
        SiteWork::Restore => put_back(work, &owner, order),
        SiteWork::Extract => extract(work, &owner, order),
    };
    let done = if done.is_err() && work.stop.load(Ordering::Relaxed) { reject(STOPPED) } else { done };
    if !order.email.is_empty() {
        let name = &order.job.site;
        let (title, text) = match &done {
            Ok(d) if d.problem.is_empty() => ("Your backup is ready", format!("The backup of {name} is complete.")),
            Ok(d) => ("Your backup is not complete", format!("The backup of {name} is ready. {}", d.problem)),
            Err(e) => ("Your backup failed", format!("{name} could not be backed up. {}", reason(e))),
        };
        tell(work, user, &order.email, title, &text);
    }
    done
}

fn current<S: system::System>(work: &Work<S>, user: &str, order: &Order) -> Result<Target, Failure> {
    let Some(site) = &order.target else { return reject("No website was named.") };
    target(&work.panel.lock(), user, site)
}

/// The value of a constant in a file of PHP that nobody runs here.
fn constant(text: &str, name: &str) -> Option<String> {
    let mut lines = text.lines().map(str::trim).filter(|l| l.starts_with("define"));
    lines.find_map(|l| {
        let rest = l.split_once(&format!("'{name}'")).or_else(|| l.split_once(&format!("\"{name}\"")))?.1;
        let rest = rest.trim_start().strip_prefix(',')?.trim_start();
        let quote = rest.chars().next().filter(|c| ['\'', '"'].contains(c))?;
        rest[1..].split(quote).next().map(Into::into)
    })
}

/// The database of a WordPress and its user: those that its configuration names, or that were made for it.
fn wordpress_database<S: system::System>(
    work: &Work<S>,
    owner: &Owner,
    t: &Target,
    id: u64,
) -> Result<(String, Option<String>), Failure> {
    let path = dotted(&t.path.join("wp-config.php"));
    let text = tools::ask(&*work.tools, owner, "cat", &["--".as_ref(), OsStr::new(&path)], 1 << 20);
    let text = text.map_err(problem("read the configuration of WordPress"))?.unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let p = work.panel.lock();
    let made = p.stored_site(&owner.user, id)?;
    let named = constant(&text, "DB_NAME").map(|d| (d, constant(&text, "DB_USER")));
    let recorded = made.site.database.clone().map(|d| (d, made.database_user.clone()));
    let mut all = [named, recorded].into_iter().flatten();
    all.find(|(d, _)| p.db().database(&owner.user, d).is_ok()).ok_or_else(|| {
        Failure::Rejected(
            "The database of this WordPress was not found. Its wp-config.php must name one of the account.".into(),
        )
    })
}

fn failed_io(e: Failure) -> io::Error {
    io::Error::other(reason(&e))
}

fn create<S: system::System>(work: &mut Work<S>, owner: &Owner, order: &Order) -> Result<Done, Failure> {
    let user = &owner.user;
    let t = current(work, user, order)?;
    let (databases, login) = match t.wordpress {
        Some(id) => {
            let (name, login) = wordpress_database(work, owner, &t, id)?;
            (vec![name], login)
        }
        None => (order.databases.clone().unwrap_or_default(), None),
    };
    let details = {
        let mut p = work.panel.lock();
        for name in &databases {
            p.db().database(user, name)?;
        }
        let mut all = if databases.is_empty() { Copy::default() } else { copy::export_here(&mut p, user)? };
        all.databases.retain(|name, _| databases.contains(name));
        let used = |u: &String| Some(u) == login.as_ref() || all.databases.values().any(|d| d.grants.contains_key(u));
        all.users.retain(|name, _| used(name));
        all.hosts.clear();
        all
    };
    let mut record = Record {
        site: t.name.clone(),
        sites: t.sites.clone(),
        made: chrono::Utc::now().timestamp_millis(),
        databases,
        details: Some(details),
    };
    let folder = FOLDERS[usize::from(t.wordpress.is_some())];
    let below = format!("{folder}/");
    let id = &order.job.backup;
    let broken = "write the backup to the home directory";
    as_owner(work, owner, "mkdir", &["-p", "-m", "0700", "--", &dotted(Path::new(folder))]).map_err(problem(broken))?;
    let archive = format!("{id}.tar.gz");
    let left_out = into_home(work, owner, &below, &archive, |work, to| {
        // The size of the disk with the home directories.
        let home = if Path::new(&owner.home).exists() { Path::new(&owner.home) } else { Path::new("/") };
        let to = io::BufWriter::with_capacity(1 << 16, to);
        let mut to = Writer::new(Sink::new(Guarded::new(to, home, None).until(&work.stop), true), "");
        to.text(RECORD, &serde_json::to_vec_pretty(&record)?)?;
        for name in &record.databases {
            work.step(&format!("Saving the database {name}"));
            let tools = work.tools.clone();
            let server = record.details.as_ref().and_then(|c| c.databases.get(name)).map_or("", |d| &d.server);
            let path = pack::dump(work, &*tools, server, name)
                .map_err(|e| io::Error::new(e.kind(), format!("The database {name} could not be read. {e}")))?;
            let mut f = File::open(&path)?;
            to.file(&format!("mysql/{name}.sql"), f.metadata()?.len(), &mut f)?;
            std::fs::remove_file(&path)?;
        }
        work.step("Saving the files");
        let plain = |s: &String| -> String {
            s.chars().flat_map(|c| ("*?[]\\".contains(c).then_some('\\')).into_iter().chain([c])).collect()
        };
        let exclude: Vec<String> = t.skip.iter().map(plain).collect();
        let left = work.seconds_left().map_err(failed_io)?;
        let notes = tools::pack_home(&*work.tools.clone(), owner, left, &t.path, &exclude, "files", &mut to, |e| {
            work.bytes.fetch_add(e.size, Ordering::Relaxed);
        })?;
        to.finish()?.finish()?.into_inner().into_inner().map_err(|e| e.into_error())?;
        Ok(notes)
    })
    .map_err(problem(broken))?;
    // The one for lists has no passwords in it, not even in the form of the database server.
    record.details = None;
    let text = serde_json::to_vec_pretty(&record).map_err(io::Error::other);
    let listed = text.and_then(|t| into_home(work, owner, &below, &format!("{id}.json"), |_, mut to| to.write_all(&t)));
    if let Err(e) = listed {
        let _ = as_owner(work, owner, "rm", &["-f", "--", &format!("./{below}{archive}")]);
        return Err(problem(broken)(e));
    }
    let mut done = Done { file: format!("{below}{archive}"), ..Done::default() };
    if !left_out.is_empty() {
        done.problem = format!("{} files could not be read and are not in it.", left_out.len());
        left_out.into_iter().take(100).for_each(|n| done.notes.add("Homedir", Outcome::Skipped, n));
    }
    Ok(done)
}

/// Opens an archive as its owner, who may change it at any time.
fn open<S: system::System>(
    work: &Work<S>,
    owner: &Owner,
    wordpress: bool,
    id: &str,
) -> Result<(Running, restore::Source), Failure> {
    let broken = || problem("read the backup");
    let mut c = work.tools.as_owner(owner, work.seconds_left()?, "cat").map_err(broken())?;
    c.arg("--").arg(format!("./{}/{id}.tar.gz", FOLDERS[usize::from(wordpress)])).stdout(Stdio::piped());
    let mut running = tools::start(c).map_err(broken())?;
    let from = running.output().and_then(|o| restore::limited(work, o)).map_err(broken())?;
    Ok((running, from))
}

/// Reads an archive once from beginning to end, so that a damaged one changes nothing. Returns its
/// record, and the databases that `wanted` chooses as files in the work folder.
fn examine<S: system::System>(
    work: &Work<S>,
    owner: &Owner,
    order: &Order,
) -> Result<(Record, BTreeMap<String, PathBuf>), Failure> {
    let (running, mut from) = open(work, owner, order.job.wordpress, &order.job.backup)?;
    let (mut record, mut dumps) = (None::<Record>, BTreeMap::new());
    let done: io::Result<()> = (|| {
        while let Some(entry) = from.next_entry()? {
            if entry.kind != Kind::File {
                continue;
            }
            if entry.path == Path::new(RECORD) && record.is_none() {
                record = Some(serde_json::from_slice(&from.small(LONGEST_RECORD * 4)?)?);
            }
            let name = entry.path.strip_prefix("mysql").ok().and_then(|p| p.to_str()?.strip_suffix(".sql"));
            let (Some(name), Some(r)) = (name, &record) else { continue };
            let wanted = order.databases.as_ref().is_none_or(|d| d.iter().any(|d| d == name));
            if wanted && r.databases.iter().any(|d| d == name) && !dumps.contains_key(name) && dumps.len() < 1000 {
                // The name never becomes a path.
                let path = work.folder.join(format!("mysql-{}", dumps.len()));
                let mut to = Guarded::new(super::new_file(&path)?, &work.folder, Some(work.bytes.clone()));
                io::copy(&mut from, &mut to)?;
                dumps.insert(name.to_owned(), path);
            }
        }
        from.finish()
    })();
    let ended = running.wait();
    done.map_err(problem("read the backup"))?;
    ended.map_err(problem("read the backup"))?;
    match record {
        Some(r) => Ok((r, dumps)),
        None => reject("This is not a backup of a website: its record is missing."),
    }
}

/// Unpacks the files of the website into a folder.
fn unpack<S: system::System>(
    work: &mut Work<S>,
    owner: &Owner,
    order: &Order,
    to: &Path,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let extract = order.job.work == SiteWork::Extract;
    let (running, mut from) = open(work, owner, order.job.wordpress, &order.job.backup)?;
    let done = restore::unpack(work, &mut from, &owner.user, !extract, notes, |mut entry, dangerous| {
        let Some(path) = super::archive::clean(&entry.path) else {
            dangerous.push(format!("{}: its path leaves the website", entry.path.display()));
            return Ok(None);
        };
        let place = match path.strip_prefix("files") {
            // The folder itself stays as it is, because the web server needs its group.
            Ok(p) if p.as_os_str().is_empty() => return Ok(None),
            Ok(_) if extract => path,
            Ok(p) => p.into(),
            Err(_) if extract && path.starts_with("mysql") => path,
            Err(_) => return Ok(None),
        };
        if entry.kind == Kind::HardLink {
            // Our own archives have none.
            dangerous.push(format!("{}: it is another name for a file", place.display()));
            return Ok(None);
        }
        entry.path = to.join(place);
        Ok(Some(entry))
    });
    drop(from);
    let _ = running.wait();
    done.map(|_| ())
}

fn extract<S: system::System>(work: &mut Work<S>, owner: &Owner, order: &Order) -> Result<Done, Failure> {
    work.step("Checking the backup");
    let none = Order { databases: Some(vec![]), ..order.clone() };
    examine(work, owner, &none)?;
    work.step("Unpacking");
    let to = Path::new(&order.job.path);
    as_owner(work, owner, "mkdir", &["-p", "--", &dotted(to)]).map_err(problem("make the folder"))?;
    let mut notes = Notes::default();
    unpack(work, owner, order, to, &mut notes)?;
    work.note(&notes, 0);
    Ok(ended(order, notes))
}

fn ended(order: &Order, notes: Notes) -> Done {
    let missing = notes.count(Outcome::Failed) + notes.count(Outcome::Dangerous);
    let problem = if missing > 0 { "Some of it was left out. See the list.".into() } else { String::new() };
    Done { file: order.job.backup.clone(), notes, problem, ..Done::default() }
}

/// What a restore changed in the databases, so that it can be undone.
#[derive(Default)]
struct Before {
    /// Each database with its content, or with nothing if there was none.
    databases: Vec<(String, Option<(Database, PathBuf)>)>,
    /// Database users with their password, or with nothing if there was none.
    users: Copy,
    new_users: Vec<String>,
    /// Nothing is undone before something was done.
    changed: bool,
}

fn put_back<S: system::System>(work: &mut Work<S>, owner: &Owner, order: &Order) -> Result<Done, Failure> {
    let user = &owner.user;
    let t = current(work, user, order)?;
    work.step("Checking the backup");
    let (record, dumps) = examine(work, owner, order)?;
    belongs(&t, order.job.wordpress, &record.site, &record.sites)?;
    let wanted = order.databases.clone().unwrap_or_else(|| record.databases.clone());
    if let Some(missing) = wanted.iter().find(|d| !dumps.contains_key(*d)) {
        return reject(format!("The backup does not have the content of the database “{}”.", missing.escape_debug()));
    }
    if order.clean
        && let Some(other) = t.sites.iter().find(|s| !record.sites.contains(s))
        && t.wordpress.is_none()
    {
        return reject(format!(
            "The folder now also has the website {other}, which the backup does not have and which would be deleted. \
             Restore without deleting other files."
        ));
    }
    if order.clean && !t.skip.is_empty() {
        return reject(
            "The folder also has other websites, which would be deleted. Restore without deleting other files.",
        );
    }

    let mut notes = Notes::default();
    let random = work.folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let aside = format!(".panelkeel/restore-{random}");
    let done = (|| {
        if order.clean {
            work.step("Unpacking the files");
            let (new, old) = (format!("./{aside}/new"), format!("./{aside}/old"));
            as_owner(work, owner, "mkdir", &["-p", "-m", "0700", "--", &format!("./{aside}"), &new, &old])
                .map_err(problem("make a folder for the files"))?;
            unpack(work, owner, order, &Path::new(&aside).join("new"), &mut notes)?;
            if notes.count(Outcome::Failed) > 0 {
                let why = notes.0.iter().find(|f| f.result == Outcome::Failed).map(|f| f.text.clone());
                return reject(format!(
                    "Nothing was changed, because not every file could be unpacked. {}",
                    why.unwrap_or_default()
                ));
            }
        }
        let mut before = Before::default();
        let details = record.details.unwrap_or_default();
        let changed = fill(work, owner, &details, &wanted, &dumps, &mut before, &mut notes).and_then(|()| {
            work.step("Putting the files in place");
            let path = dotted(&t.path);
            as_owner(work, owner, "mkdir", &["-p", "--", &path]).map_err(problem("make the folder of the website"))?;
            if order.clean {
                exchange(work, owner, &path, &aside)
            } else {
                unpack(work, owner, order, &t.path, &mut notes)
            }
        });
        changed.map_err(|e| {
            let text = match undo(work, owner, &order.job.backup, before) {
                Ok(()) => "The databases are as they were.".into(),
                Err(e) => reason(&e),
            };
            let files = if order.clean { "The files are as they were." } else { "Some files may have been replaced." };
            Failure::Rejected(format!("{} {text} {files}", reason(&e)))
        })
    })();
    let _ = as_owner(work, owner, "rm", &["-rf", "--", &format!("./{aside}")]);
    done?;
    if let Some(id) = t.wordpress {
        let path = dotted(&t.path.join("wp-includes/version.php"));
        let text = tools::ask(&*work.tools, owner, "cat", &["--".as_ref(), OsStr::new(&path)], 64 << 10);
        let text = String::from_utf8_lossy(&text.ok().flatten().unwrap_or_default()).into_owned();
        let line = text.lines().find_map(|l| l.trim().strip_prefix("$wp_version"));
        if let Some(version) = line.and_then(|l| l.split(['\'', '"']).nth(1)).filter(|v| v.len() < 40) {
            work.panel.lock().site_has_version(user, id, version)?;
        }
    }
    work.note(&notes, 0);
    Ok(ended(order, notes))
}

/// Takes everything out of the folder and puts the new files in. The folder itself stays.
fn exchange<S: system::System>(work: &Work<S>, owner: &Owner, path: &str, aside: &str) -> Result<(), Failure> {
    let (new, old) = (format!("./{aside}/new"), format!("./{aside}/old"));
    let all = |from: &str, to: &str| {
        let from = format!("{from}/");
        as_owner(
            work,
            owner,
            "find",
            &[&from, "-mindepth", "1", "-maxdepth", "1", "-exec", "mv", "-t", to, "--", "{}", "+"],
        )
    };
    let moved = all(path, &old).and_then(|()| {
        all(&new, path).inspect_err(|_| {
            let _ = all(path, &new);
        })
    });
    moved.map_err(|e| {
        if let Err(e) = all(&old, path) {
            panelkeel_log::error!("backup: files of {} could not be moved back: {e}", owner.user);
        }
        problem("exchange the files")(e)
    })
}

fn same_place(user: &str) -> Move {
    Move { old_user: user.into(), user: user.into(), ..Move::default() }
}

fn load<S: system::System>(work: &Work<S>, user: &str, name: &str, d: &Database, path: &Path) -> Result<(), Failure> {
    let from = File::open(path).map_err(problem("read the content of a database"))?;
    restore::fill(work, &same_place(user), name, d, from)
}

/// Gives the databases the content of the backup.
fn fill<S: system::System>(
    work: &mut Work<S>,
    owner: &Owner,
    details: &Copy,
    wanted: &[String],
    dumps: &BTreeMap<String, PathBuf>,
    before: &mut Before,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let (user, to) = (&owner.user, same_place(&owner.user));
    if wanted.is_empty() {
        return Ok(());
    }
    let details_of = |name: &String| details.databases.get(name).cloned().unwrap_or_default();
    // A second one on the server in use would not be the one that the website reads.
    for name in wanted {
        copy::must_be_here(&work.panel.lock(), user, name)?;
    }
    // Everything is saved before anything changes.
    let now = copy::export_here(&mut work.panel.lock(), user)?;
    for (n, name) in wanted.iter().enumerate() {
        work.step(&format!("Saving the database {name} as it is now"));
        let was = match now.databases.get(name) {
            None => None,
            Some(d) => {
                let made = pack::dump(work, &*work.tools, &d.server, name)
                    .map_err(problem("save the database as it is now"))?;
                let path = work.folder.join(format!("before-{n}"));
                std::fs::rename(&made, &path).map_err(problem("save the database as it is now"))?;
                Some((d.clone(), path))
            }
        };
        before.databases.push((name.clone(), was));
    }
    // A website's configuration has the password of its database user, so that comes back with it. The
    // users of other websites are only made if they are gone, because something else may use them.
    let mine = |u: &str| wanted.iter().any(|d| now.databases.get(d).is_some_and(|d| d.grants.contains_key(u)));
    let only = |u: &str| !now.databases.iter().any(|(name, d)| !wanted.contains(name) && d.grants.contains_key(u));
    let mut new = Copy::default();
    for (u, hash) in &details.users {
        match now.users.get(u) {
            None => before.new_users.push(u.clone()),
            Some(was) if mine(u) && only(u) => drop(before.users.users.insert(u.clone(), was.clone())),
            Some(_) => continue,
        }
        new.users.insert(u.clone(), hash.clone());
    }
    new.databases =
        wanted.iter().filter(|d| !now.databases.contains_key(*d)).map(|d| (d.clone(), details_of(d))).collect();
    before.changed = true;
    copy::import(&mut work.panel.lock(), &to, &new, notes);
    if let Some(failed) = notes.0.iter().find(|f| f.result == Outcome::Failed && f.module == "Mysql") {
        return reject(failed.text.clone());
    }
    for name in wanted {
        work.step(&format!("Restoring the database {name}"));
        let d = details_of(name);
        if now.databases.contains_key(name) {
            copy::empty(&mut work.panel.lock(), user, name, &d)?;
        }
        load(work, user, name, &d, &dumps[name])
            .map_err(|e| Failure::Rejected(format!("The database {name} could not be restored: {}", reason(&e))))?;
        copy::grant(&mut work.panel.lock(), &to, name, &d, notes);
        notes.add("Mysql", Outcome::Restored, format!("The database {name} was restored."));
    }
    Ok(())
}

/// Puts the databases back as they were. If that fails, their content goes to the home directory.
fn undo<S: system::System>(work: &mut Work<S>, owner: &Owner, id: &str, before: Before) -> Result<(), Failure> {
    let user = &owner.user;
    let mut lost = Vec::new();
    if !before.changed {
        return Ok(());
    }
    work.step("Undoing the changes");
    for (name, was) in &before.databases {
        let Some((d, path)) = was else {
            let _ = db::delete_own(&mut work.panel.lock(), user, name, false);
            continue;
        };
        // The lock must be free again before the content is loaded.
        let empty = copy::empty(&mut work.panel.lock(), user, name, d);
        let done = empty.and_then(|()| load(work, user, name, d, path));
        let Err(e) = done else { continue };
        work.log(&format!("The database {name} could not be put back: {}", reason(&e)));
        let file = format!("{name}-before-{id}.sql");
        let saved = File::open(path).and_then(|mut from| {
            into_home(work, owner, &format!("{}/", FOLDERS[0]), &file, |_, mut to| io::copy(&mut from, &mut to))
        });
        lost.push(match saved {
            Ok(_) => format!("The database {name} could not be put back. Its content is in {}/{file}.", FOLDERS[0]),
            Err(_) => format!("The database {name} could not be put back, and its content is lost."),
        });
    }
    let mut p = work.panel.lock();
    copy::import(&mut p, &same_place(user), &before.users, &mut Notes::default());
    for u in &before.new_users {
        let _ = db::delete_own(&mut p, user, u, true);
    }
    // The privileges of the backup may be others.
    for (name, was) in &before.databases {
        if let Some((d, _)) = was {
            copy::grant(&mut p, &same_place(user), name, d, &mut Notes::default());
        }
    }
    if lost.is_empty() { Ok(()) } else { reject(lost.join(" ")) }
}
