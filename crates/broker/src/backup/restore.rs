//! Restores an account from an archive. Whoever wrote the archive may be
//! hostile: every value goes through the rules for new ones, files are written
//! as the account's user, and databases are filled as a database user.

use super::archive::{self, Entry, Reader, Top};
use super::jobs::{Done, Work};
use super::pack::{FORMAT, RECORD, Record};
use super::{Move, Notes, plan, problem, reason, remote, tools};
use crate::session::How;
use crate::{
    Caller, Inner, accounts, apps, cron, db, dns, domains, features, ftp, internal, lists, mail, now, pg, reject,
    resellers, security, ssl, stats, system, validate, web,
};
use panelkeel_proto::backup::*;
use panelkeel_proto::{Failure, Op as AnyOp, features::Op as Feature, quota, resellers::Op as Reseller};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// The settings of an account with many mailboxes and zones take a few megabytes.
const LONGEST_RECORD: u64 = 64 << 20;

/// Ends reading when the job's time is over, or when somebody stops it.
pub(super) struct Until<R>(R, Instant, Arc<AtomicBool>);

impl<R: Read> Read for Until<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.2.load(Ordering::Relaxed) {
            return Err(tools::stopped());
        }
        if Instant::now() > self.1 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "It took too long."));
        }
        self.0.read(to)
    }
}

pub(super) type Source = Reader<io::BufReader<Until<Box<dyn Read + Send>>>>;

/// Reads an archive from its beginning. The file stays the same one between two readings.
pub(super) fn source<S: system::System>(work: &Work<S>, file: &File) -> io::Result<Source> {
    let mut file = file.try_clone()?;
    file.rewind()?;
    limited(work, file)
}

pub(super) fn limited<S>(work: &Work<S>, from: impl Read + Send + 'static) -> io::Result<Source> {
    let from = Until(archive::open(from)?, work.until, work.stop.clone());
    Ok(Reader::new(io::BufReader::with_capacity(1 << 16, from)))
}

/// What an archive has besides files: the record, and the databases as files in the work folder.
pub(super) struct Content {
    pub record: Record,
    pub dumps: BTreeMap<String, PathBuf>,
    pub postgresql: BTreeMap<String, PathBuf>,
    pub home: bool,
}

pub(super) fn read<S: system::System>(work: &mut Work<S>, file: &File, databases: bool) -> io::Result<Content> {
    let (mut top, mut record, mut home) = (Top::default(), None, false);
    let (mut dumps, mut postgresql) = (BTreeMap::new(), BTreeMap::new());
    let mut from = source(work, file)?;
    while let Some(entry) = from.next_entry()? {
        let path = top.strip(&entry.path)?;
        if path.starts_with("homedir") {
            home = true;
        } else if path == Path::new(RECORD) && record.is_none() && entry.kind == archive::Kind::File {
            let text = from.small(LONGEST_RECORD)?;
            record = Some(serde_json::from_slice(&text).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("The record of the account cannot be read: {e}"))
            })?);
        } else if databases && entry.kind == archive::Kind::File {
            for (folder, end, found) in [("mysql", ".sql", &mut dumps), ("psql", ".tar", &mut postgresql)] {
                let name = path.strip_prefix(folder).ok().and_then(|p| p.to_str()?.strip_suffix(end));
                let Some(name) = name.filter(|n| !n.contains('/') && found.len() < 10_000) else { continue };
                // The names in the record decide later. This one never becomes a path.
                let to = work.folder.join(format!("{folder}-{}", found.len()));
                let mut out = tools::Guarded::new(super::new_file(&to)?, &work.folder, Some(work.bytes.clone()));
                io::copy(&mut from, &mut out)?;
                found.insert(name.to_owned(), to);
                break;
            }
        }
    }
    let record: Option<Record> = record;
    match record {
        Some(record) if record.format == FORMAT => Ok(Content { record, dumps, postgresql, home }),
        Some(_) => Err(io::Error::other("The archive was made by another version of the panel.")),
        None => Err(io::Error::other(
            "This is not an archive that this panel made. Archives of other panels cannot be restored yet.",
        )),
    }
}

/// Whether the backup of a queued restore exists.
pub(super) fn check_queued<S: system::System>(p: &Inner<S>, r: &Restore) -> Result<(), Failure> {
    validate::username(&r.user).map_err(Failure::Rejected)?;
    if r.from != "local" {
        return remote::has(p, &r.from, &r.user, &r.set);
    }
    plan::file_of(p.settings(), &r.set, &r.user).map(|_| ())
}

pub(super) fn queued<S: system::System>(work: &mut Work<S>, r: Restore) -> Result<Done, Failure> {
    let file = if r.from == "local" {
        let path = plan::file_of(work.panel.lock().settings(), &r.set, &r.user)?;
        work.log(&format!("Reading {}", path.display()));
        tools::open_safely(&path).map_err(Failure::Rejected)?
    } else {
        remote::fetch(work, &r.from, &r.user, &r.set)?
    };
    let mut notes = Notes::default();
    restore(work, &file, &r.options, Some(&r.user), &mut notes, |_| ())?;
    Ok(Done { problem: summary(&notes), notes, ..Done::default() })
}

pub(super) fn archive<S: system::System>(
    work: &mut Work<S>,
    path: &Path,
    options: &Options,
    delete: bool,
) -> Result<Done, Failure> {
    let file = tools::open_safely(path).map_err(Failure::Rejected)?;
    let mut notes = Notes::default();
    let user = restore(work, &file, options, None, &mut notes, |_| ())?;
    if delete {
        std::fs::remove_file(path).map_err(problem("delete the archive"))?;
        work.log("The archive was deleted, as asked.");
    }
    Ok(Done { file: path.display().to_string(), problem: summary(&notes), notes, user })
}

/// Empty if everything is back as it was.
pub(super) fn summary(notes: &Notes) -> String {
    let parts = [
        (Outcome::Failed, "could not be restored"),
        (Outcome::Dangerous, "were left out as dangerous"),
        (Outcome::Skipped, "were left out"),
        (Outcome::Altered, "were restored with changes"),
    ];
    let found = parts.map(|(r, text)| (notes.count(r), text)).into_iter().filter(|(n, _)| *n > 0);
    let text: Vec<String> = found.map(|(n, text)| format!("{n} {text}")).collect();
    if text.is_empty() { text.concat() } else { format!("Items: {}. The log lists them.", text.join(", ")) }
}

/// Restores what the options ask for. `expected` is the account that the archive must be of; it
/// is only for archives that this server has written. `made` runs as soon as a new account exists.
pub(super) fn restore<S: system::System>(
    work: &mut Work<S>,
    file: &File,
    options: &Options,
    expected: Option<&str>,
    notes: &mut Notes,
    made: impl FnOnce(&mut Inner<S>),
) -> Result<String, Failure> {
    let content = read(work, file, options.databases).map_err(problem("read the archive"))?;
    let Content { record, dumps, postgresql, home } = content;
    if expected.is_some_and(|e| e != record.user) {
        return reject(format!("The archive is of the account “{}”.", record.user.escape_debug()));
    }
    let user = options.user.clone().unwrap_or_else(|| record.user.clone());
    validate::username(&user).map_err(Failure::Rejected)?;
    let caller = Caller::account(&user, How::Local);
    let hooked = work.panel.event("PkgAcct", "Restore", None, |p| {
        let home = p.account(&user).map_or_else(|_| format!("/home/{user}"), |a| a.home.clone());
        let domain = record.domain.as_str();
        // The archive is read as it is and never unpacked for hooks, so there is no `extract_dir`.
        json!({ "user": user, "old_user": record.user, "user_homedir": home, "domain": domain })
    });
    if home {
        work.panel.begin_stage(&hooked, "postExtract")?;
    }

    let mut seen = 0;
    let mut step = |work: &mut Work<S>, notes: &Notes| {
        work.note(notes, seen);
        seen = notes.0.len();
    };
    let created = {
        let mut p = work.panel.lock();
        let created = account(&mut p, &user, &record, options, expected.is_some(), notes)?;
        if created {
            made(&mut p);
        }
        created
    };
    step(work, notes);
    let to = {
        let p = work.panel.lock();
        let a = p.account(&user)?;
        Move {
            old_user: record.user.clone(),
            user: user.clone(),
            old_home: record.home.clone(),
            home: a.home.clone(),
            old_ip: record.ip.clone(),
            ip: a.ip.clone(),
            old_ipv6: record.ipv6,
            ipv6: crate::ipv6::of(&p.store.state, &user),
            options: options.clone(),
        }
    };
    if home {
        let done = files(work, file, &user, notes, |path| match path.starts_with("mail") && !options.mail {
            true => None,
            false => Some(()),
        });
        notes.failure("Homedir", "The files", done);
    } else {
        notes.add("Homedir", Outcome::Skipped, "The archive has no files.");
    }
    step(work, notes);
    match record.domains {
        Some(d) => domains::copy::import(&mut work.panel.lock(), &caller, &to, d, notes),
        None => notes.add("Domains", Outcome::Skipped, "The archive has no domains but the main one."),
    }
    step(work, notes);
    match record.dns {
        Some(d) => dns::copy::import(&mut work.panel.lock(), &to, d, notes),
        None => notes.add("ZoneFile", Outcome::Skipped, "The archive has no DNS zones. They have the usual records."),
    }
    step(work, notes);
    match record.ssl {
        Some(s) => ssl::copy::import(&mut work.panel.lock(), &caller, &to, s, notes),
        None => notes.add("SSL", Outcome::Skipped, "The archive has no certificates."),
    }
    step(work, notes);
    match record.mail {
        Some(m) if options.mail => mail::copy::import(&mut work.panel.lock(), &caller, &to, m, notes),
        Some(_) => notes.add("Mail", Outcome::Skipped, "Mail is left out, as asked."),
        None => notes.add("Mail", Outcome::Skipped, "The archive has no mail settings."),
    }
    step(work, notes);
    if let Some(l) = record.lists.filter(|_| options.mail) {
        lists::copy::import(work.panel, &to, l, notes, || work.seconds_left().map(drop));
        step(work, notes);
    }
    match record.databases {
        Some(d) if options.databases => databases(work, &to, d, &dumps, notes)?,
        Some(_) => notes.add("Mysql", Outcome::Skipped, "Databases are left out, as asked."),
        None => {}
    }
    step(work, notes);
    match record.postgresql {
        Some(d) if options.databases => {
            // For `repair`, if the panel is stopped in the middle.
            work.panel.lock().save_backup(|s| s.loading.insert(user.clone()))?;
            postgresql_databases(work, &to, d, &postgresql, notes);
            work.panel.lock().save_backup(|s| s.loading.remove(&user))?;
        }
        Some(_) => notes.add("Postgres", Outcome::Skipped, "PostgreSQL databases are left out, as asked."),
        None => {}
    }
    step(work, notes);
    if let Some(f) = record.ftp {
        ftp::copy::import(&mut work.panel.lock(), &to, f, notes);
    }
    if let Some(c) = record.cron {
        cron::copy::import(&mut work.panel.lock(), &to, &c.0, notes);
    }
    step(work, notes);
    if let Some(w) = record.web {
        web::copy::import(&mut work.panel.lock(), &to, w, notes);
    }
    if let Some(s) = record.security {
        security::copy::import(&mut work.panel.lock(), &to, s, notes);
    }
    if let Some(l) = record.logs {
        stats::copy::import(&mut work.panel.lock(), &to, l, notes);
    }
    step(work, notes);
    if let Some(a) = record.apps {
        apps::copy::import(&mut work.panel.lock(), &to, a, notes);
    }
    step(work, notes);
    if !record.left_out.is_empty() {
        let list: Vec<String> = record.left_out.iter().take(50).map(|l| l.chars().take(100).collect()).collect();
        notes.add("Account", Outcome::Skipped, format!("The archive does not have: {}.", list.join(", ")));
    }
    let published = domains::copy::publish(&mut work.panel.lock(), &user);
    notes.failure("Domains", "The website", published);
    if let (true, Some(s)) = (created, record.suspension) {
        let op = AnyOp::SuspendAccount { user: user.clone(), reason: s.reason, lock: s.locked, leave_ftp: false };
        let done = work.panel.lock().run(Caller::root(How::Local), op);
        if notes.failure("Account", "The suspension", done).is_some() {
            notes.add("Account", Outcome::Restored, "The account is suspended, as it was.");
        }
    }
    step(work, notes);
    work.panel.end_stage(hooked, "post", None);
    Ok(user)
}

/// Makes the account, or checks that the existing one may be overwritten. Returns whether it is new.
/// `own` is for archives that nobody but this server has written.
fn account<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    r: &Record,
    o: &Options,
    own: bool,
    notes: &mut Notes,
) -> Result<bool, Failure> {
    const MODULE: &str = "Account";
    let root = || Caller::root(How::Local);
    let existing = p.account(user).ok().cloned();
    let new = existing.is_none();
    if let Some(a) = existing {
        if !o.overwrite {
            return reject(format!("The account “{user}” exists already. Allow overwriting it, or give another name."));
        }
        if a.suspension.is_some() {
            return reject("The account is suspended. Unsuspend it first.");
        }
        let domain = validate::domain(&r.domain).map_err(Failure::Rejected)?;
        if a.domain != domain {
            return reject(format!("The account's main domain is {}, but the archive is of {domain}.", a.domain));
        }
        notes.add(MODULE, Outcome::Skipped, "The account exists, so its package, limits and contact address stay.");
    } else {
        if o.existing_only {
            return reject(format!("The account “{user}” does not exist."));
        }
        let packages = &p.store.state.packages;
        let package = [r.package.as_str(), "default"].into_iter().find(|n| packages.contains_key(*n));
        let Some(package) = package.or(packages.keys().next().map(String::as_str)) else {
            return reject("The server has no package for the account.");
        };
        let package = package.to_owned();
        if package != r.package {
            let text =
                format!("There is no package “{}” here, so the account has “{package}”.", r.package.escape_debug());
            notes.add("Package", Outcome::Altered, text);
        }
        let contact_email = match validate::email(&r.contact_email) {
            Ok(()) => r.contact_email.clone(),
            Err(_) => {
                notes.add(MODULE, Outcome::Failed, "The contact address is not valid.");
                String::new()
            }
        };
        // From the beginning, because the address and the name servers come from the owner.
        let itself = r.owner == r.user;
        let known = itself || r.owner == "root" || resellers::is_reseller(&p.store.state, &r.owner);
        if o.restricted && r.owner != "root" || !known {
            notes.add(MODULE, Outcome::Altered, "The account had another owner and now belongs to root.");
        }
        let owner = if known && !o.restricted && !itself { r.owner.as_str() } else { "root" };
        let op = Reseller::CreateAccount {
            user: user.into(),
            domain: r.domain.clone(),
            password: None,
            contact_email: contact_email.clone(),
            package,
            owner: Some(owner.into()),
            reseller: false,
            feature_list: None,
            more: Default::default(),
        };
        p.run(root(), AnyOp::Resellers(op))?;
        notes.add(MODULE, Outcome::Restored, format!("The account {user} was created with the domain {}.", r.domain));
        if user != r.user {
            let text = format!(
                "The account was called {}. Files such as a website's settings can still have that name, also in the names of databases.",
                r.user.escape_debug()
            );
            notes.add(MODULE, Outcome::Altered, text);
        }
        let mut limits = if o.restricted { p.account(user)?.limits.clone() } else { r.limits.clone() };
        if o.restricted {
            limits.shell = false;
            if limits != r.limits {
                let text = "The archive is not trusted, so the limits are those of the package, and there is no shell.";
                notes.add("Package", Outcome::Altered, text);
            }
        }
        if features::may_assign(&p.store.state, &root(), &limits.feature_list).is_err() {
            let list = std::mem::replace(&mut limits.feature_list, "default".into());
            let text =
                format!("There is no feature list “{}” here, so the account has “default”.", list.escape_debug());
            notes.add("Package", Outcome::Altered, text);
        }
        let gone = accounts::drop_unknown_extensions(p, &mut limits);
        if !gone.is_empty() {
            let text = format!("These package extensions do not exist here: {}.", gone.join(", "));
            notes.add("Package", Outcome::Altered, text);
        }
        let created_at = Some(r.created_at).filter(|at| (0..=now()).contains(at));
        let op = quota::Op::Modify { user: user.into(), limits: Box::new(limits), contact_email, created_at };
        notes.failure("Package", "The limits", p.run(root(), AnyOp::Quota(op)));
        if itself && !o.restricted {
            let op = Reseller::SetOwner { user: user.into(), owner: user.into() };
            notes.failure(MODULE, "The owner", p.run(root(), AnyOp::Resellers(op)));
        }
        for (feature, on) in r.features.iter().take(1000) {
            let settings = [(feature.clone(), Some(*on))].into();
            let op = Feature::SetOverrides { user: user.into(), settings };
            if o.restricted {
                let text = "The archive is not trusted, so features that were set for the account alone are left out.";
                notes.add("Package", Outcome::Altered, text);
                break;
            }
            notes.failure("Package", "A feature of the account", p.run(root(), AnyOp::Features(op)));
        }
        if own && !o.restricted && user == r.user {
            // So that the customer finds the files in older backups again. See `sets_of`.
            let since = r.created_at.min(now());
            let done = p.save(|s| {
                if let Some(a) = s.accounts.get_mut(user) {
                    a.created_at = since;
                }
            });
            notes.failure(MODULE, "The day of its creation", done);
        }
    }
    match &r.password {
        Some(hash) => {
            let done = mail::check_password_hash(&hash.0).map_err(Failure::Rejected).and_then(|()| {
                p.system.set_stored_password(user, &hash.0).map_err(internal("set the password"))?;
                crate::session::end_all(p, user);
                mail::password_changed(p, user).map_err(internal("set the password for mail"))
            });
            if notes.failure("Password", "The password", done).is_some() {
                notes.add("Password", Outcome::Restored, "The account has the password that it had then.");
            }
        }
        None if new => {
            notes.add(
                "Password",
                Outcome::Skipped,
                "The archive has no password. Set one, the account has a random one.",
            );
        }
        None => {}
    }
    Ok(new)
}

/// Puts files of an account's archive back into the home directory. `wanted` gets each path.
pub(super) fn files<S: system::System>(
    work: &mut Work<S>,
    file: &File,
    user: &str,
    notes: &mut Notes,
    mut wanted: impl FnMut(&Path) -> Option<()>,
) -> Result<u64, Failure> {
    let mut from = source(work, file).map_err(problem("read the archive"))?;
    let mut top = Top::default();
    unpack(work, &mut from, user, true, notes, |entry, dangerous| {
        let path = top.strip(&entry.path)?;
        let Ok(inside) = path.strip_prefix("homedir") else { return Ok(None) };
        if inside.as_os_str().is_empty() || wanted(inside).is_none() {
            return Ok(None);
        }
        let mut entry = Entry { path: inside.into(), ..entry };
        if entry.kind == archive::Kind::HardLink {
            let target = top.strip(&entry.target).unwrap_or_default();
            let Ok(target) = target.strip_prefix("homedir") else {
                dangerous
                    .push(format!("{}: it is another name for something outside the home directory", inside.display()));
                return Ok(None);
            };
            entry.target = target.into();
        }
        Ok(Some(entry))
    })
}

/// Unpacks as the account's user. `place` says where each entry goes in the home directory, if anywhere.
pub(super) fn unpack<S: system::System, R: Read>(
    work: &mut Work<S>,
    from: &mut Reader<R>,
    user: &str,
    replace: bool,
    notes: &mut Notes,
    mut place: impl FnMut(Entry, &mut Vec<String>) -> io::Result<Option<Entry>>,
) -> Result<u64, Failure> {
    let (owner, away) = {
        let p = work.panel.lock();
        (p.mail_owner(user)?, p.store.state.nodes.host_of(user).is_some())
    };
    let (mut special, mut dangerous, mut mail) = (0, Vec::new(), 0);
    let done = tools::unpack_home(&*work.tools, &owner, work.seconds_left()?, from, &work.bytes, replace, |entry| {
        let Some(entry) = place(entry, &mut dangerous)? else { return Ok(None) };
        if away && entry.path.starts_with("mail") {
            mail += 1;
            return Ok(None);
        }
        special += u64::from(entry.kind != archive::Kind::Link && entry.mode & 0o6000 != 0);
        let shown = entry.path.display().to_string();
        Ok(match entry.for_home() {
            Ok(e) => Some(Ok(e)),
            Err(why) => {
                if dangerous.len() < 1000 {
                    dangerous.push(format!("{shown}: {why}"));
                }
                None
            }
        })
    });
    let (count, failed) = done.map_err(problem("unpack the files"))?;
    let count = count.saturating_sub(failed.len() as u64);
    dangerous.into_iter().take(1000).for_each(|d| notes.add("Homedir", Outcome::Dangerous, d));
    failed.into_iter().for_each(|f| notes.add("Homedir", Outcome::Failed, f));
    if mail > 0 {
        let text = "The messages were left out, because the account's mail is on another server.";
        notes.add("Homedir", Outcome::Skipped, text);
    }
    if special > 0 {
        let text = format!("{special} files would have run with the rights of their owner. That was taken from them.");
        notes.add("Homedir", Outcome::Dangerous, text);
    }
    notes.add("Homedir", Outcome::Restored, format!("{count} files and folders were restored."));
    Ok(count)
}

fn databases<S: system::System>(
    work: &mut Work<S>,
    to: &Move,
    copy: db::copy::Copy,
    dumps: &BTreeMap<String, PathBuf>,
    notes: &mut Notes,
) -> Result<(), Failure> {
    const MODULE: &str = "Mysql";
    let made = db::copy::import(&mut work.panel.lock(), to, &copy, notes);
    for (old, name) in made {
        let what = format!("The database {name}");
        let d = &copy.databases[&old];
        let done = match dumps.get(&old) {
            Some(path) => {
                File::open(path).map_err(problem("read the archive")).and_then(|f| fill(work, to, &name, d, f))
            }
            None => reject("The archive does not have its content."),
        };
        if notes.failure(MODULE, &what, done).is_some() {
            notes.add(MODULE, Outcome::Restored, format!("{what} was filled."));
        }
        db::copy::grant(&mut work.panel.lock(), to, &name, d, notes);
    }
    for unknown in dumps.keys().filter(|n| !copy.databases.contains_key(*n)).take(100) {
        let text = format!(
            "The archive has content for “{}”, which is not a database of the account.",
            unknown.escape_debug()
        );
        notes.add(MODULE, Outcome::Dangerous, text);
    }
    Ok(())
}

fn postgresql_databases<S: system::System>(
    work: &mut Work<S>,
    to: &Move,
    copy: pg::copy::Copy,
    dumps: &BTreeMap<String, PathBuf>,
    notes: &mut Notes,
) {
    use pg::copy::{MODULE, begin, close, finish, import_users};
    import_users(&mut work.panel.lock(), to, &copy, notes);
    for (old, users) in &copy.databases {
        let what = format!("The PostgreSQL database {}", old.escape_debug());
        let Some(path) = dumps.get(old) else {
            notes.add(MODULE, Outcome::Failed, format!("{what}: The archive does not have its content."));
            continue;
        };
        let started = begin(&mut work.panel.lock(), to, old);
        let Some(filling) = notes.failure(MODULE, &what, started) else { continue };
        let owner = work.panel.lock().mail_owner(&to.user);
        let filled = owner.and_then(|owner| {
            let mut c = work
                .tools
                .load_postgresql(&owner, work.seconds_left()?, &filling.temporary)
                .map_err(problem("load the database"))?;
            c.stdin(File::open(path).map_err(problem("read the archive"))?);
            tools::start(c).and_then(tools::Running::succeed).map_err(|e| Failure::Rejected(e.to_string()))
        });
        let mut p = work.panel.lock();
        finish(&mut p, to, &filling, old, users, filled, notes);
        close(&mut p, &to.user);
    }
}

/// Loads a dump into a database of the account, with the rights of one of its database users.
pub(super) fn fill<S: system::System>(
    work: &Work<S>,
    to: &Move,
    name: &str,
    d: &db::copy::Database,
    from: impl Read,
) -> Result<(), Failure> {
    let (access, owner) = {
        let mut p = work.panel.lock();
        let owner = p.mail_owner(&to.user)?;
        p.save_backup(|s| s.loading.insert(to.user.clone()))?;
        (db::copy::open(&mut p, &to.user, name, d, to)?, owner)
    };
    let left = work.seconds_left();
    let done = left.and_then(|s| {
        tools::load(&*work.tools, &owner, s, &access, name, from).map_err(|e| Failure::Rejected(e.to_string()))
    });
    let mut p = work.panel.lock();
    db::copy::close(&mut p, name, &access);
    p.save_backup(|s| s.loading.remove(&to.user))?;
    drop(p);
    if let Err(e) = &done {
        panelkeel_log::warn!("backup: the database {name} was not filled completely: {}", reason(e));
    }
    done
}
