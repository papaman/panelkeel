//! Makes the archive of one account.

use super::archive::Writer;
use super::jobs::Work;
use super::problem;
use super::tools::{self, Tools};
use crate::hooks::Hooked;
use crate::mail::Owner;
use crate::{
    Inner, apps, cron, db, dns, domains, features, ftp, lists, mail, now, pg, resellers, security, ssl, stats, system,
    web,
};
use panelkeel_proto::backup::Skip;
use panelkeel_proto::{Failure, Limits, Secret, Suspension, stats::Archive};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

/// Where the archive keeps everything that this panel needs to make the account again.
pub const RECORD: &str = "panelkeel/account.json";
pub const FORMAT: u32 = 1;

/// One account, without its files and the content of its databases.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Record {
    pub format: u32,
    pub made: i64,
    pub user: String,
    pub domain: String,
    pub owner: String,
    pub contact_email: String,
    pub package: String,
    pub limits: Limits,
    /// Set for this account alone, against its feature list.
    pub features: BTreeMap<String, bool>,
    pub ip: String,
    /// Only to recognise it in the zones: an address belongs to its server.
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub home: String,
    pub created_at: i64,
    pub suspension: Option<Suspension>,
    pub password: Option<Secret>,
    /// For people and other programs: the limits say whether the account gets one.
    pub shell: Option<String>,
    pub domains: Option<domains::copy::Copy>,
    pub dns: Option<dns::copy::Copy>,
    pub ssl: Option<ssl::copy::Copy>,
    pub databases: Option<db::copy::Copy>,
    pub postgresql: Option<pg::copy::Copy>,
    pub mail: Option<mail::copy::Copy>,
    /// `record` leaves them out, because asking for them takes too long under the lock.
    pub lists: Option<lists::copy::Copies>,
    pub apps: Option<apps::copy::Copy>,
    pub ftp: Option<ftp::copy::Copy>,
    /// The text of the crontab. Commands can have passwords.
    pub cron: Option<Secret>,
    pub web: Option<web::copy::Copy>,
    pub security: Option<security::copy::Copy>,
    pub logs: Option<Archive>,
    /// What the archive does not have, for people who read this.
    pub left_out: Vec<String>,
}

/// What an account can have that no archive holds.
const NEVER: &[&str] = &[
    "API tokens",
    "sign-in sessions",
    "two-factor sign-in",
    "sign-ins with other providers",
    "links to other programs",
    "traffic statistics, and which websites have their visitors counted",
    "the web server's logs",
    "dynamic DNS names",
    "choices about greylisting and virus scans",
    "team users and other logins of users",
    "logins of the web disk",
    "FTP without a password",
    "leech protection of folders",
    "shares of calendars and address books",
    "the IPv6 address, which belongs to the server",
];

/// What became of an archive.
#[derive(Default)]
pub(super) struct Report {
    /// Files that could not be read, and other small gaps.
    pub notes: Vec<String>,
    /// Databases without their content. The archive is not complete then.
    pub failed: Vec<String>,
}

pub(super) fn record<S: system::System>(p: &mut Inner<S>, user: &str, skip: &Skip) -> Result<Record, Failure> {
    let a = p.account(user)?.clone();
    let password = match skip.password {
        true => None,
        false => p.system.stored_password(user).map_err(crate::internal("read the password"))?,
    };
    let mut left_out: Vec<String> = NEVER.iter().map(ToString::to_string).collect();
    for (skipped, what) in [
        (skip.home, "home directory"),
        (skip.databases, "databases"),
        (skip.dns, "DNS zones"),
        (skip.shell, "login shell"),
        (skip.mail, "mail settings and messages"),
        (skip.ssl, "certificates"),
        (skip.domains, "domains"),
        (skip.password, "password"),
        (skip.ftp, "FTP accounts"),
        (skip.cron, "cron jobs"),
    ] {
        if skipped {
            left_out.push(what.into());
        }
    }
    if resellers::is_reseller(&p.store.state, user) {
        left_out.push("reseller privileges and limits".into());
    }
    if !skip.shell && security::jail::is_full(p, user) {
        left_out.push("the unrestricted shell: a restored account gets the restricted one".into());
    }
    let cron = if skip.cron { Ok(None) } else { cron::copy::export(p, user) };
    let cron = cron.unwrap_or_else(|why| {
        left_out.push(why);
        None
    });
    let shell = security::jail::shell(p, user, a.limits.shell);
    let databases = if skip.databases || db::copy::is_empty(p, user) { None } else { Some(db::copy::export(p, user)?) };
    left_out.extend(databases.iter().flat_map(|d| d.left_out.iter().cloned()));
    let postgresql = if skip.databases { None } else { pg::copy::export(p, user)? };
    Ok(Record {
        format: FORMAT,
        made: now(),
        user: user.into(),
        domain: a.domain,
        owner: a.owner,
        contact_email: a.contact_email,
        package: a.package,
        limits: a.limits,
        features: features::overrides(&p.store.state, user),
        ip: a.ip,
        ipv6: crate::ipv6::of(&p.store.state, user),
        home: a.home,
        created_at: a.created_at,
        suspension: a.suspension,
        password: password.map(Secret),
        shell: (!skip.shell).then(|| shell.into()),
        domains: (!skip.domains).then(|| domains::copy::export(p, user)),
        dns: (!skip.dns).then(|| dns::copy::export(p, user)),
        ssl: (!skip.ssl).then(|| ssl::copy::export(p, user)),
        databases,
        postgresql,
        mail: (!skip.mail).then(|| mail::copy::export(p, user)),
        lists: None,
        // They are records about files.
        apps: if skip.home { None } else { apps::copy::export(p, user) },
        ftp: (!skip.ftp).then(|| ftp::copy::export(p, user)),
        cron: cron.map(Secret),
        web: web::copy::export(p, user),
        security: Some(security::copy::export(p, user)),
        logs: stats::copy::export(p, user),
        left_out,
    })
}

/// The documented small files. Those whose format is not documented are left out; the part's documentation lists them.
fn metadata(r: &Record, published: Vec<(String, String)>) -> Vec<(String, Secret)> {
    let mut account =
        format!("USER={}\nDNS={}\nPLAN={}\nCONTACTEMAIL={}\n", r.user, r.domain, r.package, r.contact_email);
    if let Some(s) = &r.suspension {
        account += &format!("SUSPENDED=1\nSUSPENDTIME={}\n", s.at);
    }
    let mut out = vec![
        ("version".into(), format!("archive version: {FORMAT}\n")),
        (format!("cp/{}", r.user), account),
        ("homedir_paths".into(), format!("{}\n", r.home)),
        // Documented as bytes. Undocumented: how an unlimited one is written.
        ("quota".into(), format!("{}\n", r.limits.quota_mb.unwrap_or(0).saturating_mul(1 << 20))),
    ];
    if let Some(p) = &r.password {
        out.push(("shadow".into(), format!("{}\n", p.0)));
    }
    if let Some(shell) = &r.shell {
        out.push(("shell".into(), format!("{shell}\n")));
    }
    out.extend(r.dns.iter().flatten().map(|(name, text)| (format!("dnszones/{name}.db"), text.clone())));
    out.extend(r.databases.iter().map(|d| ("mysql.sql".into(), db::copy::statements(d))));
    if r.mail.is_some() {
        out.extend(published);
    }
    let certificates = r.ssl.iter().flat_map(ssl::copy::combined).map(|(site, t)| (format!("apache_tls/{site}"), t));
    out.into_iter().map(|(n, t)| (n, Secret(t))).chain(certificates).collect()
}

/// Patterns that the server and the account leave out of backups.
fn exclusions(tools: &dyn Tools, owner: &Owner) -> Vec<String> {
    let mut text = String::new();
    if let Ok(f) = File::open("/etc/cpbackup-exclude.conf") {
        let _ = f.take(1 << 16).read_to_string(&mut text);
    }
    let own = tools::ask(tools, owner, "cat", &["--".as_ref(), "cpbackup-exclude.conf".as_ref()], 1 << 16);
    text = text + "\n" + &String::from_utf8_lossy(&own.ok().flatten().unwrap_or_default());
    let usable = |l: &&str| !l.is_empty() && !l.starts_with(['/', '#']) && !l.contains("..");
    text.lines().map(str::trim).filter(usable).take(1000).map(ToOwned::to_owned).collect()
}

/// Writes the archive. `top` is the name of the folder in it. Without `everything`, the exclusions count.
pub(super) fn pack<S: system::System, W: Write>(
    work: &mut Work<S>,
    user: &str,
    skip: &Skip,
    everything: bool,
    top: &str,
    to: W,
    mut seen: impl FnMut(&super::archive::Entry),
) -> Result<(W, Report), Failure> {
    let mut hooked = hooks_of(work, user, everything);
    work.panel.begin_stage(&hooked, "pre")?;
    let (mut record, published, owner) = {
        let mut p = work.panel.lock();
        (record(&mut p, user, skip)?, mail::copy::published(&p, user), p.mail_owner(user)?)
    };
    let tools = work.tools.clone();
    if !skip.mail {
        record.lists = lists::copy::export(work.panel, user).unwrap_or_else(|why| {
            work.log(&format!("The archive does not have: {why}."));
            record.left_out.push(why);
            None
        });
    }
    if record.lists.is_some() {
        record.left_out.push("posts and people that wait for a decision in mailing lists".into());
    }
    let mut report = Report::default();
    let mut to = Writer::new(to, top);
    let wrote = problem("write the archive");
    let text = serde_json::to_vec_pretty(&record).map_err(io::Error::other).map_err(problem("write the archive"))?;
    (|| {
        to.text(RECORD, &text)?;
        metadata(&record, published).iter().try_for_each(|(name, t)| to.text(name, t.0.as_bytes()))
    })()
    .map_err(wrote)?;
    work.log("The settings are in the archive.");

    let all = record.databases.iter().flat_map(|d| d.databases.keys()).map(|name| (name, format!("mysql/{name}.sql")));
    let postgresql = record.postgresql.iter().flat_map(|d| d.databases.keys());
    for (name, place) in all.chain(postgresql.map(|name| (name, format!("psql/{name}.tar")))) {
        let done = if place.starts_with("mysql") {
            dump(work, &*tools, record.databases.as_ref().map_or("", |d| &d.databases[name].server), name)
                .map_err(|e| e.to_string())
        } else {
            dump_postgresql(work, &*tools, &owner, name)
        };
        match done {
            Ok(path) => {
                let done = File::open(&path).and_then(|mut f| {
                    let size = f.metadata()?.len();
                    to.file(&place, size, &mut f)
                });
                let _ = std::fs::remove_file(&path);
                done.map_err(problem("write the archive"))?;
                work.log(&format!("The database {name} is in the archive."));
            }
            Err(e) => {
                work.log(&format!("The database {name} could not be read: {e}"));
                report.failed.push(name.clone());
            }
        }
    }

    if !skip.home {
        let mut exclude = if everything { vec![] } else { exclusions(&*tools, &owner) };
        // Backups of backups would grow without end.
        exclude.push(format!("backup-*_{user}.tar*"));
        let away = if skip.mail { None } else { work.panel.away_folder(user) };
        if skip.mail || away.is_some() {
            exclude.push("mail".into());
        }
        let folder = "homedir";
        let left = work.seconds_left()?;
        let notes = tools::pack_home(&*tools, &owner, left, Path::new(""), &exclude, folder, &mut to, |e| {
            work.bytes.fetch_add(e.size, Ordering::Relaxed);
            seen(e);
        })
        .map_err(problem("read the home directory"))?;
        work.log(&format!("The home directory is in the archive. {} files were left out.", notes.len()));
        notes.iter().for_each(|n| work.log(&format!("  left out: {n}")));
        report.notes = notes;
        if let Some(away) = away {
            let left = work.seconds_left()?;
            let done = away.and_then(|(remote, from, path, id)| {
                let receipt = remote.read_folder(work.panel, left, path, |mut e, content| {
                    work.bytes.fetch_add(e.size, Ordering::Relaxed);
                    seen(&e);
                    e.path = Path::new(folder).join(&e.path);
                    if e.kind == super::archive::Kind::HardLink {
                        e.target = Path::new(folder).join(&e.target);
                    }
                    to.put(&e, content)
                })?;
                work.panel.compare_mail(&remote, &from, &id, &receipt, left)
            });
            match done {
                Ok(left_out) => work.log(&format!(
                    "The mail is in the archive. It is on another server. {left_out} files changed meanwhile and were \
                     left out."
                )),
                Err(e) => {
                    let why = super::reason(&e);
                    work.log(&format!("The mail could not be read. It is on another server: {why}"));
                    report.failed.push("the mail on another server".into());
                }
            }
        }
    }
    hooked.add_data(&facts(!everything));
    work.panel.begin_stage(&hooked, "preFinalize")?;
    let to = to.finish().map_err(problem("write the archive"))?;
    Ok((to, report))
}

/// Documented: with root's rights for a transfer, and with those of the account for a backup.
fn hooks_of<S: system::System>(work: &Work<S>, user: &str, everything: bool) -> Hooked {
    let account = (!everything).then_some(user);
    work.panel.event("PkgAcct", "Create", account, |p| {
        let home = p.account(user).map(|a| a.home.clone()).unwrap_or_default();
        json!({ "workdir": work.folder, "homedir": home, "user": user })
    })
}

/// What hooks learn once the archive has its content.
fn facts(is_backup: bool) -> Value {
    json!({ "is_incremental": 0, "is_split": 0, "is_tarball": 1, "is_backup": is_backup as u8 })
}

/// Tells hooks about an archive that is complete.
fn packed<S: system::System>(work: &Work<S>, user: &str, everything: bool, file: &Path) {
    let mut hooked = hooks_of(work, user, everything);
    if !hooked.wants("postFinalize") {
        return;
    }
    let sum = std::process::Command::new("/usr/bin/md5sum").arg("--").arg(file).env_clear().output();
    let sum = sum
        .ok()
        .and_then(|o| Some(String::from_utf8(o.stdout).ok()?.trim_start_matches('\\').split_once(' ')?.0.to_owned()));
    if sum.is_none() {
        panelkeel_log::warn!("the checksum of an archive could not be made, so its hooks do not get it");
    }
    hooked.add_data(&facts(!everything));
    hooked.add_data(&json!({ "tarball": file, "md5sum": sum }));
    work.panel.end_stage(hooked, "postFinalize", None);
}

/// Writes the content of a database to a file in the work folder. The archive needs its size first.
/// `server` is the profile of the database server that has it.
pub(super) fn dump<S: system::System>(
    work: &Work<S>,
    tools: &dyn Tools,
    server: &str,
    name: &str,
) -> io::Result<PathBuf> {
    let client = work.panel.lock().database_client(server)?;
    write_dump(work, tools.dump(&client, work.seconds_left().map_err(|_| io::ErrorKind::TimedOut)?, name))
}

/// The same for PostgreSQL, where the account's own user reads the database.
pub(super) fn dump_postgresql<S: system::System>(
    work: &Work<S>,
    tools: &dyn Tools,
    owner: &Owner,
    name: &str,
) -> Result<PathBuf, String> {
    let seconds = work.seconds_left().map_err(|e| super::reason(&e))?;
    pg::copy::open(&mut work.panel.lock(), &owner.user).map_err(|e| super::reason(&e))?;
    let done = tools.dump_postgresql(owner, seconds, name).and_then(|c| write_dump(work, c));
    pg::copy::close(&mut work.panel.lock(), &owner.user);
    done.map_err(|e| e.to_string())
}

fn write_dump<S: system::System>(work: &Work<S>, mut c: Command) -> io::Result<PathBuf> {
    let path = work.folder.join("dump.sql");
    let done = (|| {
        c.stdout(Stdio::piped());
        let mut running = tools::start(c)?;
        let mut from = running.output()?;
        let mut to =
            tools::Guarded::new(super::new_file(&path)?, &work.folder, Some(work.bytes.clone())).until(&work.stop);
        let copied = io::copy(&mut from, &mut to);
        drop(from);
        running.succeed()?;
        copied.map(|_| ())
    })();
    match done {
        Ok(()) => Ok(path),
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            Err(e)
        }
    }
}

/// A compressed or plain file below `folder`, under a hidden name until it is complete.
pub(super) enum Sink<W: Write> {
    Plain(W),
    Gzip(Box<flate2::write::GzEncoder<W>>),
}

impl<W: Write> Sink<W> {
    pub fn new(to: W, compress: bool) -> Self {
        if compress {
            Self::Gzip(Box::new(flate2::write::GzEncoder::new(to, flate2::Compression::new(6))))
        } else {
            Self::Plain(to)
        }
    }
    pub fn finish(self) -> io::Result<W> {
        match self {
            Self::Plain(w) => Ok(w),
            Self::Gzip(g) => g.finish(),
        }
    }
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(bytes),
            Self::Gzip(g) => g.write(bytes),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Gzip(g) => g.flush(),
        }
    }
}

/// Packs into a file of root's, whose name also says how. It appears only when it is complete.
pub(super) fn pack_to_file<S: system::System>(
    work: &mut Work<S>,
    user: &str,
    skip: &Skip,
    everything: bool,
    file: &Path,
    seen: impl FnMut(&super::archive::Entry),
) -> Result<Report, Failure> {
    let folder = file.parent().unwrap_or(Path::new("/"));
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let compress = name.ends_with(".gz");
    let top = name.strip_suffix(".gz").unwrap_or(&name).trim_end_matches(".tar");
    let partial = folder.join(format!(".{name}.partial"));
    let _ = std::fs::remove_file(&partial);
    let done = (|| {
        let f = super::new_file(&partial).map_err(problem("write the archive"))?;
        let to = Sink::new(tools::Guarded::new(io::BufWriter::with_capacity(1 << 18, f), folder, None), compress);
        let (to, report) = pack(work, user, skip, everything, top, to, seen)?;
        (|| {
            let f = to.finish()?.into_inner().into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            std::fs::rename(&partial, file)
        })()
        .map_err(problem("write the archive"))?;
        Ok(report)
    })();
    match &done {
        // Documented: not for an archive without the home directory.
        Ok(_) if !skip.home => packed(work, user, everything, file),
        Ok(_) => {}
        Err(_) => _ = std::fs::remove_file(&partial),
    }
    done
}
