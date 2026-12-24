//! `Backup`, `BackupInfo` and `Restore`: a customer's own full backups, and
//! parts of an account that come back.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::backup::*;
use serde_json::json;

pub const BACKUP: &[(&str, Handler)] = &[
    ("fullbackup_to_ftp", to_ftp),
    ("fullbackup_to_homedir", |c| back_up(c, To::Home)),
    ("fullbackup_to_scp_with_key", |c| to_ssh(c, true)),
    ("fullbackup_to_scp_with_password", |c| to_ssh(c, false)),
    ("list_backups", dates),
    ("restore_databases", |c| restore(c, Part::Databases, 7200)),
    ("restore_email_filters", |c| restore(c, Part::Filters, 7200)),
    ("restore_email_forwarders", |c| restore(c, Part::Forwarders, 7200)),
    ("restore_files", |c| restore(c, Part::Files, 172_800)),
];
pub const BACKUP_INFO: &[(&str, Handler)] = &[("list", list), ("progress", progress), ("reset", reset)];
pub const RESTORE: &[(&str, Handler)] = &[
    ("directory_listing", folder),
    ("get_users", users),
    ("query_file_info", versions),
    ("restore_file", restore_file),
];

/// Where the broker keeps logs. Customers cannot read them, so the messages say everything.
const LOGS: &str = "/var/lib/panelkeel/backup/logs";

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Backup(op))? {
        panelkeel_proto::Reply::Backup(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn day(at: i64) -> String {
    let time = chrono::DateTime::from_timestamp(at, 0).unwrap_or_default();
    time.with_timezone(&chrono::Local).format(DATE).to_string()
}

// ---- full backups ----

fn back_up(c: &Ctx, to: To) -> Handled {
    let home = match c.params.text("homedir") {
        None | Some("include") => true,
        Some("skip") => false,
        Some(_) => return Err("“homedir” must be “include” or “skip”.".into()),
    };
    let email = c.params.text("email").unwrap_or_default().into();
    let Reply::Id(id) = call(c, Op::BackUpAccount { account: c.user.into(), to, home, email })? else {
        return Err(unexpected());
    };
    // Documented as the number of a process. Here it is the number of a job in the queue.
    Ok(json!({ "pid": id }))
}

fn port(c: &Ctx, otherwise: u16) -> Result<u16, Stop> {
    let read = |n: &str| n.parse().map_err(|_| "The “port” parameter must be from 1 to 65535.".into());
    c.params.text("port").map_or(Ok(otherwise), read)
}

fn to_ftp(c: &Ctx) -> Handled {
    let p = c.params;
    let passive = match p.text("variant") {
        // Undocumented: which one is used without a choice. Passive works through most firewalls.
        None | Some("passive") => true,
        Some("active") => false,
        Some(_) => return Err("“variant” must be “active” or “passive”.".into()),
    };
    let place = Place::Ftp {
        host: p.required("host")?.into(),
        port: port(c, 21)?,
        user: p.required("username")?.into(),
        password: Secret(p.required("password")?.into()),
        path: p.text("directory").unwrap_or_default().into(),
        passive,
    };
    back_up(c, To::Place(Box::new(place)))
}

/// The copy goes over SFTP. Servers that only have the older program refuse it.
fn to_ssh(c: &Ctx, key: bool) -> Handled {
    let p = c.params;
    let (user, login) = if key {
        // Undocumented: there is no parameter for the user name, so it is the account's.
        let passphrase = Secret(p.text("key_passphrase").unwrap_or_default().into());
        (c.user, Login::Key { file: p.required("key_name")?.into(), passphrase, key: None })
    } else {
        (p.required("username")?, Login::Password(Secret(p.required("password")?.into())))
    };
    let place = Place::Sftp {
        host: p.required("host")?.into(),
        port: port(c, 22)?,
        user: user.into(),
        path: p.text("directory").unwrap_or_default().into(),
        login,
    };
    back_up(c, To::Place(Box::new(place)))
}

fn archives(c: &Ctx) -> Result<Vec<Archive>, Stop> {
    let Reply::Archives(all) = call(c, Op::Archives { account: c.user.into() })? else { return Err(unexpected()) };
    Ok(all)
}

/// Undocumented which backups these are. Here they are the full ones in the home directory.
fn dates(c: &Ctx) -> Handled {
    let all: Vec<String> = archives(c)?.iter().filter(|a| a.started.is_none()).map(|a| day(a.time)).collect();
    c.metadata.borrow_mut().insert("cnt".into(), json!(all.len()));
    Ok(json!(all))
}

/// The same as API 2 shows it.
pub(crate) fn full_backups(c: &Ctx) -> crate::api2::Rows {
    let row = |a: &Archive| {
        let time = chrono::DateTime::from_timestamp(a.time, 0).unwrap_or_default().with_timezone(&chrono::Local);
        json!({
            "file": a.name, "localtime": time.format("%a %b %-d %H:%M:%S %Y").to_string(), "time": a.time,
            "status": if a.started.is_some() { "pending" } else { "complete" },
        })
    };
    Ok(archives(c)?.iter().map(row).collect())
}

fn list(c: &Ctx) -> Handled {
    let row = |a: &Archive| {
        json!({
            "name": a.name, "fullpath": a.name, "mtime": a.time, "sizeBytes": a.bytes, "startedAtEpoch": a.started,
            "status": if a.started.is_some() { "inprogress" } else { "ready" },
        })
    };
    Ok(archives(c)?.iter().map(row).collect())
}

fn progress(c: &Ctx) -> Handled {
    let Reply::Progress(job) = call(c, Op::Progress { account: c.user.into() })? else { return Err(unexpected()) };
    let none = json!({
        "state": "none", "stateSource": "none", "currentBytes": 0, "elapsedSeconds": 0, "estimatedPercent": 0,
        "estimatedTotalBytes": 0, "startedAtEpoch": null, "finishedAtEpoch": null,
    });
    let Some(job) = job else { return Ok(none) };
    let started = if job.started > 0 { job.started } else { job.created };
    match job.stage {
        Stage::Failed => {
            // The documented states have none for this.
            c.warn(format!("The last full backup failed: {}", job.problem));
            Ok(none)
        }
        Stage::Done => Ok(json!({
            "state": "complete", "stateSource": "hook", "currentBytes": job.bytes, "estimatedTotalBytes": job.bytes,
            "elapsedSeconds": job.finished - started, "estimatedPercent": 100, "startedAtEpoch": started,
            "finishedAtEpoch": job.finished,
        })),
        Stage::Pending | Stage::Running => {
            // Bytes that were read, not the size of the archive: these grow evenly.
            let part = if job.expected == 0 { 0.0 } else { job.bytes as f64 * 100.0 / job.expected as f64 };
            let elapsed = (chrono::Utc::now().timestamp() - started).max(0);
            Ok(json!({
                "state": "inprogress", "stateSource": "hook", "currentBytes": job.bytes,
                "estimatedTotalBytes": job.expected, "elapsedSeconds": elapsed,
                "estimatedPercent": (part.min(99.0) * 10.0).round() / 10.0, "startedAtEpoch": started,
                "finishedAtEpoch": null,
            }))
        }
    }
}

fn reset(c: &Ctx) -> Handled {
    call(c, Op::ForgetProgress { account: c.user.into() })?;
    Ok(json!({ "cleared": true }))
}

// ---- parts from files in the home directory ----

fn restore(c: &Ctx, part: Part, seconds: u64) -> Handled {
    let p = c.params;
    let files = p.list("backup");
    if files.is_empty() {
        // Uploads with the call are not read, so say so to whoever tried.
        let text = "Name a file in the home directory in “backup”. Files that come with the call are not supported.";
        return Err(text.into());
    }
    if p.keys().any(|k| k == "file" || k.starts_with("file-")) {
        c.warn("“file” had no effect, because “backup” names what to restore.");
    }
    let timeout = match p.text("timeout") {
        None => seconds,
        Some(n) => n.parse().map_err(|_| "The “timeout” parameter must be a number.")?,
    };
    let into = p.text("directory").filter(|_| part == Part::Files).map(Into::into);
    let op = Op::RestorePart { account: c.user.into(), part, into, files, timeout };
    let Reply::Restored { job, messages } = call(c, op)? else { return Err(unexpected()) };
    if p.flag("verbose")? == Some(true) {
        c.warn("“verbose” had no effect: the messages have everything that the log has.");
    }
    Ok(json!({ "log_id": job, "log_path": format!("{LOGS}/{job}.log"), "messages": messages }))
}

fn has_domain<'a>(mut addresses: impl Iterator<Item = &'a String>, domain: &str) -> bool {
    addresses.any(|a| a.rsplit('@').next() == Some(domain))
}

pub fn domains_with_forwarders(c: &Ctx) -> Handled {
    let o = crate::mail::overview(c)?;
    let has = |d: &str| has_domain(o.forwarders.iter().map(|(a, _)| a), d);
    Ok(o.domains.iter().filter(|d| has(&d.name)).map(|d| json!({ "domain": d.name })).collect())
}

/// This server has filters for the account and for mailboxes, and none for a domain.
/// A domain is listed when its mailboxes have filters.
pub fn domains_with_filters(c: &Ctx) -> Handled {
    let o = crate::mail::overview(c)?;
    let has = |d: &str| has_domain(o.mailbox_filters.iter().filter(|(_, f)| !f.is_empty()).map(|(a, _)| a), d);
    Ok(o.domains.iter().filter(|d| has(&d.name)).map(|d| json!({ "domain": d.name })).collect())
}

// ---- files in the server's backups ----

fn kind(k: FileKind) -> &'static str {
    match k {
        FileKind::Dir => "dir",
        FileKind::File => "file",
        FileKind::Symlink => "symlink",
        FileKind::Unknown => "unknown",
    }
}

fn path(c: &Ctx) -> Result<String, Stop> {
    let path = c.params.required("path")?;
    if path.starts_with('/') { Ok(path.into()) } else { Err("“path” must begin with a slash.".into()) }
}

fn found(c: &Ctx, path: String) -> Result<Vec<Found>, Stop> {
    let Reply::Folder(all) = call(c, Op::Folder { account: c.user.into(), path })? else { return Err(unexpected()) };
    Ok(all)
}

fn folder(c: &Ctx) -> Handled {
    let path = path(c)?;
    if !path.ends_with('/') {
        return Err("“path” must end with a slash.".into());
    }
    let row = |f: &Found| {
        json!({
            "name": f.name, "type": kind(f.kind), "exists": f.now.is_some() as u8,
            // Undocumented for what is only in the backup.
            "onDiskType": f.now.map_or("unknown", kind),
            "conflict": f.now.is_some_and(|now| now != f.kind) as u8,
        })
    };
    Ok(found(c, path)?.iter().map(row).collect())
}

fn versions(c: &Ctx) -> Handled {
    let path = path(c)?;
    let with_exists = c.params.flag("exists")? == Some(true);
    let Reply::Versions(all) = call(c, Op::Versions { account: c.user.into(), path: path.clone() })? else {
        return Err(unexpected());
    };
    let row = |v: &Version| {
        let mut row = json!({
            "backupID": v.set.id(), "backupDate": v.set.date, "path": path, "type": kind(v.kind), "mtime": v.time,
            "backupType": if v.set.compressed { "compressed" } else { "uncompressed" },
        });
        // Both are documented to be there only in these cases.
        if v.kind == FileKind::File {
            row["fileSize"] = json!(v.bytes);
        }
        if with_exists {
            row["exists"] = json!(v.exists as u8);
        }
        row
    };
    Ok(all.iter().map(row).collect())
}

fn restore_file(c: &Ctx) -> Handled {
    let (path, set) = (path(c)?, c.params.required("backupID")?.to_owned());
    if set.ends_with("incremental") {
        return Err("Incremental backups are not supported.".into());
    }
    let overwrite = c.params.flag("overwrite")?.ok_or("The “overwrite” parameter is required.")?;
    let op = Op::RestoreFile { account: c.user.into(), path, set, overwrite };
    let Reply::Restored { messages, .. } = call(c, op)? else { return Err(unexpected()) };
    c.notes.borrow_mut().extend(messages);
    Ok(json!({ "success": 1 }))
}

/// Documented for resellers. An account that is none has only itself.
fn users(c: &Ctx) -> Handled {
    let has_backup = found(c, "/".into()).is_ok_and(|f| !f.is_empty());
    Ok(if has_backup { json!([c.user]) } else { json!([]) })
}
