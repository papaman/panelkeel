//! Server functions (API 1) for backups of accounts, the places they are sent
//! to, and restoring them.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::backup::*;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("backup_config_get", config),
    ("backup_config_set", change_config),
    ("backup_date_list", dates),
    ("backup_destination_add", add_destination),
    ("backup_destination_delete", remove_destination),
    ("backup_destination_get", destination),
    ("backup_destination_list", list_destinations),
    ("backup_destination_set", change_destination),
    ("backup_destination_validate", validate_destination),
    ("backup_does_client_id_have_google_credentials", google_credentials),
    ("backup_generate_google_oauth_uri", google_address),
    ("backup_get_transport_status", transfers),
    ("backup_list_transported", sent),
    ("backup_set_list", sets),
    ("backup_set_list_combined", all_sets),
    ("backup_skip_users_all", set_all_accounts),
    ("backup_skip_users_all_status", all_accounts_status),
    ("backup_user_list", users),
    ("fetch_pkgacct_master_log", pack_log),
    ("fetch_transfer_session_log", restore_log),
    ("get_pkgacct_session_state", pack_state),
    ("get_transfer_session_state", restore_state),
    ("get_users_and_domains_with_backup_metadata", indexed_domains),
    ("get_users_with_backup_metadata", indexed_users),
    ("restore_modules_summary", modules),
    ("restore_queue_activate", |c| done(c, Op::StartRestores)),
    ("restore_queue_add_task", queue_restore),
    ("restore_queue_clear_all_completed_tasks", |c| clear(c, Clear::Completed)),
    ("restore_queue_clear_all_failed_tasks", |c| clear(c, Clear::Failed)),
    ("restore_queue_clear_all_pending_tasks", |c| clear(c, Clear::Pending)),
    ("restore_queue_clear_all_tasks", |c| clear(c, Clear::All)),
    ("restore_queue_clear_completed_task", clear_completed),
    ("restore_queue_clear_pending_task", clear_pending),
    ("restore_queue_is_active", queue_is_active),
    ("restore_queue_list_active", |c| data(json!({ "restore_job": queued(c, &[Stage::Running], true)? }))),
    ("restore_queue_list_completed", completed),
    ("restore_queue_list_pending", |c| data(json!({ "restore_job": queued(c, &[Stage::Pending], true)? }))),
    ("restore_queue_state", queue_state),
    ("restoreaccount", restore_newest),
    ("start_background_pkgacct", pack),
    ("start_local_cpmove_restore", restore_archive),
    ("toggle_user_backup_state", toggle_account),
    ("verify_new_username_for_restore", verify_username),
];

/// Where the broker keeps the logs of jobs. Only root can read them.
const LOGS: &str = "/var/lib/panelkeel/backup/logs";

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Backup(op))? {
        panelkeel_proto::Reply::Backup(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn id_of(c: &Ctx, op: Op) -> Result<String, Stop> {
    let Reply::Id(id) = call(c, op)? else { return Err(unexpected()) };
    Ok(id)
}

fn number<T: FromStr>(c: &Ctx, name: &str) -> Result<Option<T>, Stop> {
    let read = |t: &str| t.parse().map_err(|_| format!("The “{name}” parameter must be a number.").into());
    c.params.text(name).map(read).transpose()
}

/// The reason to answer with, once everything that was asked for is done but
/// these parameters. Each comes with the value that describes this server.
pub(crate) fn reason(c: &Ctx, without_effect: &[(&str, &str)]) -> String {
    let given = |(name, is): &&(&str, &str)| c.params.text(name).is_some_and(|v| v != *is);
    let names: Vec<_> = without_effect.iter().filter(given).map(|(n, _)| *n).collect();
    match names.is_empty() {
        true => "OK".into(),
        false => format!("OK. These parameters have no effect on this server: {}.", names.join(", ")),
    }
}

// ---- settings ----

fn settings(c: &Ctx) -> Result<Settings, Stop> {
    let Reply::Settings(s) = call(c, Op::Settings)? else { return Err(unexpected()) };
    Ok(*s)
}

fn days(d: &[u32]) -> String {
    d.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

/// Settings for what this server does not do, with the values that say so.
const FIXED: &[(&str, &str)] = &[
    ("backupbwdata", "0"),
    ("backupfiles", "0"),
    ("backuplogs", "0"),
    ("backupmount", "0"),
    ("errorthreshhold", "3"),
    ("gziprsyncopts", ""),
    ("linkdest", "0"),
    ("localzonesonly", "0"),
    ("postbackup", "0"),
    ("prebackup", "0"),
    ("psqlbackup", "1"),
];

fn config(c: &Ctx) -> Handled {
    let s = settings(c)?;
    let mut all = json!({
        "backup_daily_enable": s.daily.enabled as u8, "backup_daily_retention": s.daily.keep,
        "backupdays": days(&s.daily.days), "force_prune_daily": s.daily.strict as u8,
        "backup_weekly_enable": s.weekly.enabled as u8, "backup_weekly_retention": s.weekly.keep,
        "backup_weekly_day": days(&s.weekly.days), "force_prune_weekly": s.weekly.strict as u8,
        "backup_monthly_enable": s.monthly.enabled as u8, "backup_monthly_retention": s.monthly.keep,
        "backup_monthly_dates": days(&s.monthly.days), "force_prune_monthly": s.monthly.strict as u8,
        "backupenable": s.enabled as u8, "backupaccts": s.accounts as u8,
        "backupsuspendedaccounts": s.suspended_accounts as u8, "backupdir": s.folder,
        "backuptype": if s.compress { "compressed" } else { "uncompressed" },
        "check_min_free_space": s.check_space as u8, "min_free_space": s.min_free,
        "min_free_space_unit": if s.min_free_percent { "percent" } else { "MB" },
        "disable_metadata": !s.index as u8, "keeplocal": s.keep_local as u8,
        "maximum_restore_timeout": s.restore_timeout, "maximum_timeout": s.backup_timeout,
        "mysqlbackup": if s.databases { "accounts" } else { "" }, "remote_restore_staging_dir": s.staging,
    });
    for (name, value) in FIXED {
        all[*name] = value.parse::<u8>().map_or(json!(value), |n| json!(n));
    }
    data(json!({ "backup_config": all }))
}

fn change_config(c: &Ctx) -> Handled {
    // Undocumented: what is not given stays as it is.
    let mut s = settings(c)?;
    let p = c.params;
    for (name, to) in [
        ("backupenable", &mut s.enabled),
        ("backupaccts", &mut s.accounts),
        ("backupsuspendedaccts", &mut s.suspended_accounts),
        ("check_min_free_space", &mut s.check_space),
        ("keeplocal", &mut s.keep_local),
        ("backup_daily_enable", &mut s.daily.enabled),
        ("backup_weekly_enable", &mut s.weekly.enabled),
        ("backup_monthly_enable", &mut s.monthly.enabled),
        ("force_prune_daily", &mut s.daily.strict),
        ("force_prune_weekly", &mut s.weekly.strict),
        ("force_prune_monthly", &mut s.monthly.strict),
    ] {
        *to = p.flag(name)?.unwrap_or(*to);
    }
    if let Some(off) = p.flag("disable_metadata")? {
        s.index = !off;
    }
    for (name, to) in [
        ("backup_daily_retention", &mut s.daily.keep),
        ("backup_weekly_retention", &mut s.weekly.keep),
        ("backup_monthly_retention", &mut s.monthly.keep),
    ] {
        *to = number(c, name)?.unwrap_or(*to);
    }
    for (name, to) in [
        ("maximum_timeout", &mut s.backup_timeout),
        ("maximum_restore_timeout", &mut s.restore_timeout),
        ("min_free_space", &mut s.min_free),
    ] {
        *to = number(c, name)?.unwrap_or(*to);
    }
    for (name, to) in [
        ("backupdays", &mut s.daily.days),
        ("backup_weekly_day", &mut s.weekly.days),
        ("backup_monthly_dates", &mut s.monthly.days),
    ] {
        if let Some(text) = p.text(name) {
            let read: Result<BTreeSet<u32>, _> = text.split(',').map(|d| d.trim().parse()).collect();
            let read = read.map_err(|_| format!("The “{name}” parameter must be numbers with commas between them."))?;
            *to = read.into_iter().collect();
        }
    }
    for (name, to) in [("backupdir", &mut s.folder), ("remote_restore_staging_dir", &mut s.staging)] {
        if let Some(folder) = p.text(name) {
            *to = folder.into();
        }
    }
    match p.text("backuptype") {
        None => {}
        Some("compressed") => s.compress = true,
        Some("uncompressed") => s.compress = false,
        Some("incremental") => return Err("Incremental backups are not supported.".into()),
        Some(_) => return Err("“backuptype” must be “compressed” or “uncompressed”.".into()),
    }
    match p.text("min_free_space_unit") {
        None => {}
        Some("percent") => s.min_free_percent = true,
        Some("MB") => s.min_free_percent = false,
        Some(_) => return Err("“min_free_space_unit” must be “MB” or “percent”.".into()),
    }
    match p.text("mysqlbackup") {
        None => {}
        Some("accounts") => s.databases = true,
        Some(_) => {
            return Err("Databases can only be backed up with their accounts: “mysqlbackup” must be “accounts”.".into());
        }
    }
    call(c, Op::ChangeSettings(Box::new(s)))?;
    Ok((reason(c, FIXED), None, None))
}

fn accounts(c: &Ctx, user: Option<String>, enabled: Option<bool>) -> Result<BTreeMap<String, bool>, Stop> {
    let Reply::Accounts(a) = call(c, Op::SetAccount { user, enabled })? else { return Err(unexpected()) };
    Ok(a)
}

fn set_all_accounts(c: &Ctx) -> Handled {
    let state = c.params.flag("state")?.ok_or("The “state” parameter is required.")?;
    match c.params.required("backupversion")? {
        "backup" => accounts(c, None, Some(state))?,
        "legacy" if !state => return Ok(("There are no legacy backups here.".into(), None, None)),
        "legacy" => return Err("There are no legacy backups on this server.".into()),
        _ => return Err("“backupversion” must be “backup” or “legacy”.".into()),
    };
    // Documented to start in the background. Here it has ended by now.
    Ok(("The accounts were changed.".into(), None, None))
}

fn all_accounts_status(c: &Ctx) -> Handled {
    call(c, Op::Accounts)?;
    data(json!({ "reason": { "msg": "Done", "perc": 100, "running": 0 } }))
}

fn toggle_account(c: &Ctx) -> Handled {
    if c.params.flag("legacy")? == Some(true) {
        return Err("There are no legacy backups on this server.".into());
    }
    let user = c.params.required("user")?;
    let changed = accounts(c, Some(user.into()), None)?;
    data(json!({ "toggle_status": changed.get(user).copied().unwrap_or_default() as u8 }))
}

// ---- destinations ----

fn kind(p: &Place) -> &'static str {
    match p {
        Place::Local { .. } => "Local",
        Place::Ftp { .. } => "FTP",
        Place::Sftp { .. } => "SFTP",
        Place::WebDav { .. } => "WebDAV",
        Place::S3 { host: None, .. } => "AmazonS3",
        Place::S3 { .. } => "S3Compatible",
        Place::Program { .. } => "Custom",
        // Never a destination.
        Place::Panel { .. } => "",
    }
}

fn shown(d: &Destination) -> Value {
    let mut all = json!({
        "id": d.id, "name": d.name, "type": kind(&d.place), "disabled": d.disabled as u8,
        "disable_reason": d.reason,
    });
    let more = match &d.place {
        Place::Local { path } => json!({ "path": path, "mount": 0, "no_mount_fail": 0 }),
        Place::Ftp { host, port, user, path, passive, .. } => {
            json!({ "host": host, "port": port, "username": user, "path": path, "passive": *passive as u8 })
        }
        Place::Sftp { host, port, user, path, login } => {
            let (kind, file) = match login {
                Login::Password(_) => ("password", ""),
                Login::Key { file, .. } => ("key", file.as_str()),
            };
            json!({
                "host": host, "port": port, "username": user, "path": path, "authtype": kind, "privatekey": file,
            })
        }
        Place::WebDav { host, port, tls, user, path, .. } => {
            json!({ "host": host, "port": port, "ssl": *tls as u8, "username": user, "path": path })
        }
        Place::S3 { host, bucket, key_id, path, .. } => {
            let mut s3 = json!({ "bucket": bucket, "aws_access_key_id": key_id, "folder": path });
            if let Some(host) = host {
                s3["host"] = json!(host);
            }
            s3
        }
        Place::Program { script, host, user, path, .. } => {
            json!({ "script": script, "host": host, "username": user, "path": path })
        }
        Place::Panel { .. } => json!({}),
    };
    let (Some(all_), Value::Object(more)) = (all.as_object_mut(), more) else { return all };
    all_.extend(more);
    if !matches!(d.place, Place::Local { .. }) {
        all_.insert("timeout".into(), json!(d.timeout));
    }
    all
}

fn destinations(c: &Ctx) -> Result<Vec<Destination>, Stop> {
    let Reply::Destinations(all) = call(c, Op::Destinations)? else { return Err(unexpected()) };
    Ok(all)
}

fn find_destination(c: &Ctx) -> Result<Destination, Stop> {
    let id = c.params.required("id")?;
    let found = destinations(c)?.into_iter().find(|d| d.id == id);
    found.ok_or_else(|| "There is no destination with this number.".into())
}

fn destination(c: &Ctx) -> Handled {
    data(shown(&find_destination(c)?))
}

fn list_destinations(c: &Ctx) -> Handled {
    data(json!({ "destination_list": destinations(c)?.iter().map(shown).collect::<Vec<_>>() }))
}

/// Reads a destination from the request. What is not given comes from `old`,
/// and secrets stay empty, which keeps the stored ones.
fn read_destination(c: &Ctx, old: Option<&Destination>) -> Result<Destination, Stop> {
    let p = c.params;
    let before = old.map(shown).unwrap_or_default();
    let text = |name: &str| -> String {
        match (p.get(name), &before[name]) {
            (Some(new), _) => new.into(),
            (None, Value::String(old)) => old.clone(),
            (None, Value::Null) => String::new(),
            (None, old) => old.to_string(),
        }
    };
    let needed = |name: &str| match text(name) {
        t if t.is_empty() => Err(Stop::Message(format!("The “{name}” parameter is required."))),
        t => Ok(t),
    };
    let secret = |name: &str| Secret(p.get(name).unwrap_or_default().into());
    let flag = |name: &str, otherwise: bool| match text(name).as_str() {
        "" => Ok(otherwise),
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(Stop::Message(format!("The “{name}” parameter must be 1 or 0."))),
    };
    let port = |otherwise: u16| match text("port").as_str() {
        "" => Ok(otherwise),
        n => n.parse().map_err(|_| Stop::Message("The “port” parameter must be from 1 to 65535.".into())),
    };
    let kind = needed("type")?;
    let place = match kind.as_str() {
        "Local" => Place::Local { path: needed("path")? },
        "FTP" => Place::Ftp {
            host: needed("host")?,
            port: port(21)?,
            user: needed("username")?,
            password: secret("password"),
            path: text("path"),
            passive: flag("passive", true)?,
        },
        "SFTP" => Place::Sftp {
            host: needed("host")?,
            // Documented as 21, which is the port of FTP.
            port: port(22)?,
            user: needed("username")?,
            path: text("path"),
            login: match text("authtype").as_str() {
                "password" => Login::Password(secret("password")),
                "key" => Login::Key { file: needed("privatekey")?, passphrase: secret("passphrase"), key: None },
                _ => return Err("“authtype” must be “password” or “key”.".into()),
            },
        },
        "WebDAV" => {
            let tls = flag("ssl", true)?;
            Place::WebDav {
                host: needed("host")?,
                // Documented as 21, which is the port of FTP.
                port: port(if tls { 443 } else { 80 })?,
                tls,
                user: needed("username")?,
                password: secret("password"),
                path: text("path"),
            }
        }
        "AmazonS3" | "S3Compatible" => Place::S3 {
            host: if kind == "AmazonS3" { None } else { Some(needed("host")?) },
            bucket: needed("bucket")?,
            key_id: needed("aws_access_key_id")?,
            secret: secret("password"),
            path: text("folder"),
        },
        "Custom" => Place::Program {
            script: needed("script")?,
            host: text("host"),
            user: text("username"),
            password: secret("password"),
            path: text("path"),
        },
        "Rsync" | "GoogleDrive" | "Backblaze" => {
            return Err(format!("Destinations of the type “{kind}” are not supported.").into());
        }
        _ => return Err("This type of destination is unknown.".into()),
    };
    let timeout = match text("timeout").as_str() {
        "" => 30,
        n => n.parse().map_err(|_| "The “timeout” parameter must be a number.")?,
    };
    Ok(Destination {
        id: old.map(|d| d.id.clone()).unwrap_or_default(),
        name: needed("name")?,
        disabled: flag("disabled", false)?,
        reason: String::new(),
        place,
        timeout,
        host_key: String::new(),
    })
}

/// Partitions are not mounted, and there are neither system backups nor logs to send.
const NOT_FOR_DESTINATIONS: &[(&str, &str)] =
    &[("mount", "0"), ("no_mount_fail", "0"), ("only_used_for_logs", "0"), ("upload_system_backup", "0")];

fn add_destination(c: &Ctx) -> Handled {
    let new = read_destination(c, None)?;
    let id = id_of(c, Op::AddDestination(Box::new(new)))?;
    Ok((reason(c, NOT_FOR_DESTINATIONS), Some(json!({ "id": id })), None))
}

fn change_destination(c: &Ctx) -> Handled {
    // Undocumented: what is not given stays as it is.
    let new = read_destination(c, Some(&find_destination(c)?))?;
    call(c, Op::ChangeDestination(Box::new(new)))?;
    Ok((reason(c, NOT_FOR_DESTINATIONS), None, None))
}

fn remove_destination(c: &Ctx) -> Handled {
    done(c, Op::RemoveDestination { id: c.params.required("id")?.into() })
}

/// Always no: this server keeps no logins for that service.
fn google_credentials(c: &Ctx) -> Handled {
    c.params.required("client_id")?;
    // As for every other function here, only administrators may ask.
    destinations(c)?;
    data(json!({ "exists": 0 }))
}

/// Without a place for the answer, somebody would give the permission for nothing.
fn google_address(c: &Ctx) -> Handled {
    c.params.required("client_id")?;
    c.params.required("client_secret")?;
    Err("Google Drive is not supported as a place for backups yet, so there is nothing to give permission for.".into())
}

fn validate_destination(c: &Ctx) -> Handled {
    let id = c.params.required("id")?.to_owned();
    let disable = c.params.flag("disableonfail")?.unwrap_or(false);
    call(c, Op::ValidateDestination { id: id.clone(), disable })?;
    data(json!({ "id": id }))
}

fn time(at: i64) -> String {
    let time = chrono::DateTime::from_timestamp(at, 0).filter(|_| at > 0);
    time.map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}

fn transfers(c: &Ctx) -> Handled {
    let state = c.params.text("state");
    let names = [
        (Stage::Pending, "pending"),
        (Stage::Running, "running"),
        (Stage::Done, "completed"),
        (Stage::Failed, "failed"),
    ];
    if state.is_some_and(|s| !names.iter().any(|(_, n)| *n == s)) {
        return Err("“state” must be “completed”, “failed”, “pending” or “running”.".into());
    }
    let id = c.params.text("transport_id");
    let Reply::Transfers(all) = call(c, Op::Transfers)? else { return Err(unexpected()) };
    let name = |s: Stage| names.iter().find(|(n, _)| *n == s).map(|(_, n)| *n).unwrap_or_default();
    let wanted =
        all.iter().filter(|t| state.is_none_or(|s| s == name(t.stage)) && id.is_none_or(|i| i == t.destination));
    let rows: Vec<Value> = wanted
        .map(|t| {
            json!({
                "date": t.date, "start_timestamp": time(t.started), "end_timestamp": time(t.finished),
                "status": name(t.stage), "transport": t.name, "user": t.user,
            })
        })
        .collect();
    let size = c.params.get("api.chunk.size").and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > 0);
    let size = size.filter(|_| c.params.get("api.chunk.enable") == Some("1"));
    let pages = size.map_or(1, |n| rows.len().div_ceil(n).max(1));
    data(json!({ "pages": pages, "transport_status": rows }))
}

// ---- what there is ----

/// The date in the name of a set, whatever kind of set it is.
fn date(set: &str) -> &str {
    set.rsplit('/').next().unwrap_or(set)
}

fn local_sets(c: &Ctx) -> Result<Vec<Set>, Stop> {
    let Reply::Sets(all) = call(c, Op::Sets)? else { return Err(unexpected()) };
    Ok(all)
}

/// Destination, account, and the sets that it holds.
type Sent = BTreeMap<String, BTreeMap<String, Vec<String>>>;

fn remote_sets(c: &Ctx) -> Result<Sent, Stop> {
    let Reply::Sent(all) = call(c, Op::Sent)? else { return Err(unexpected()) };
    Ok(all)
}

fn sent(c: &Ctx) -> Handled {
    let wanted = c.params.text("transport");
    let dates = |sets: Vec<String>| sets.iter().map(|s| date(s).to_owned()).collect::<BTreeSet<_>>();
    let all = remote_sets(c)?.into_iter().filter(|(id, _)| wanted.is_none_or(|w| w == id));
    let all: BTreeMap<_, BTreeMap<_, _>> =
        all.map(|(id, users)| (id, users.into_iter().map(|(u, sets)| (u, dates(sets))).collect())).collect();
    data(json!({ "remote_backups": all }))
}

/// Accounts and the dates of their backups. Those at destinations count only
/// where no copy stays on this server, as documented.
fn by_user(c: &Ctx) -> Result<BTreeMap<String, BTreeSet<String>>, Stop> {
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for set in local_sets(c)? {
        for user in set.users {
            all.entry(user).or_default().insert(set.date.clone());
        }
    }
    if !settings(c)?.keep_local {
        for (user, sets) in remote_sets(c)?.into_values().flatten() {
            all.entry(user).or_default().extend(sets.iter().map(|s| date(s).to_owned()));
        }
    }
    Ok(all)
}

fn dates(c: &Ctx) -> Handled {
    let all: BTreeSet<String> = by_user(c)?.into_values().flatten().collect();
    data(json!({ "backup_set": all }))
}

fn sets(c: &Ctx) -> Handled {
    let rows: Vec<Value> =
        by_user(c)?.into_iter().map(|(user, dates)| json!({ "user": user, "backup_date": dates })).collect();
    data(json!({ "backup_set": rows }))
}

fn all_sets(c: &Ctx) -> Handled {
    let mut found: BTreeSet<(String, String, &str)> = BTreeSet::new();
    for set in local_sets(c)? {
        found.extend(set.users.iter().map(|u| (u.clone(), set.date.clone(), "local")));
    }
    for (user, sets) in remote_sets(c)?.into_values().flatten() {
        found.extend(sets.iter().map(|s| (user.clone(), date(s).to_owned(), "remote")));
    }
    let mut users: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (user, when, from) in found {
        users.entry(user).or_default().push(json!({ "when": when, "where": from }));
    }
    let legend: BTreeMap<_, _> =
        destinations(c)?.iter().map(|d| (d.id.clone(), json!({ "name": d.name, "type": kind(&d.place) }))).collect();
    data(json!({ "backup_set": users, "destination_legend": legend }))
}

/// `2026-12-31`, also with the time behind it that the documentation's examples have.
fn day(text: &str) -> Result<&str, Stop> {
    let day = text.split('T').next().unwrap_or_default();
    match chrono::NaiveDate::parse_from_str(day, DATE) {
        Ok(_) if day.len() == 10 => Ok(day),
        _ => Err("“restore_point” must be a date such as 2026-12-31.".into()),
    }
}

fn domains(c: &Ctx) -> Result<BTreeMap<String, String>, Stop> {
    match c.call(panelkeel_proto::Op::ListAccounts { search: None })? {
        panelkeel_proto::Reply::Accounts(all) => Ok(all.into_iter().map(|a| (a.user, a.domain)).collect()),
        _ => Err(unexpected()),
    }
}

fn users(c: &Ctx) -> Handled {
    let day = day(c.params.required("restore_point")?)?;
    let mut there: BTreeSet<String> = BTreeSet::new();
    there.extend(local_sets(c)?.into_iter().filter(|s| s.date == day).flat_map(|s| s.users));
    let remote = remote_sets(c)?.into_values().flatten();
    there.extend(remote.filter(|(_, sets)| sets.iter().any(|s| date(s) == day)).map(|(u, _)| u));
    let accounts = domains(c)?;
    let all: BTreeSet<&String> = there.iter().chain(accounts.keys()).collect();
    // What the states mean is undocumented: here an account that is gone is inactive.
    let row = |user: &&String| {
        let status = match (there.contains(*user), accounts.contains_key(*user)) {
            (true, true) => "active",
            (true, false) => "inactive",
            _ => "no_backup",
        };
        json!({ "username": user, "status": status })
    };
    data(json!({ "user": all.iter().map(row).collect::<Vec<_>>() }))
}

/// Accounts whose files can be looked up in backups.
fn indexed(c: &Ctx) -> Result<BTreeSet<String>, Stop> {
    if !settings(c)?.index {
        return Ok(BTreeSet::new());
    }
    Ok(local_sets(c)?.into_iter().flat_map(|s| s.users).collect())
}

fn indexed_users(c: &Ctx) -> Handled {
    data(json!({ "accounts": indexed(c)? }))
}

fn indexed_domains(c: &Ctx) -> Handled {
    let users = indexed(c)?;
    let all: BTreeMap<_, _> = domains(c)?.into_iter().filter(|(u, _)| users.contains(u)).collect();
    data(json!(all))
}

// ---- one archive ----

fn job(c: &Ctx, id: &str, kinds: Vec<JobKind>) -> Result<Job, Stop> {
    let Reply::Jobs(all) = call(c, Op::Jobs { kinds })? else { return Err(unexpected()) };
    all.into_iter().find(|j| j.id == id).ok_or_else(|| "There is no session with this number.".into())
}

fn log(c: &Ctx, id: &str) -> Result<String, Stop> {
    let Reply::Log(text) = call(c, Op::Log { id: id.into() })? else { return Err(unexpected()) };
    Ok(text)
}

fn pack(c: &Ctx) -> Handled {
    let p = c.params;
    let set = |name| p.flag(name).map(|f| f == Some(true));
    if set("incremental")? {
        return Err("Incremental archives are not supported.".into());
    }
    if p.text("split").is_some_and(|s| s != "0") {
        return Err("Archives in several parts are not supported.".into());
    }
    let compress = match p.text("compressionsetting") {
        None | Some("null") => false,
        Some("compress") => true,
        Some(_) => return Err("“compressionsetting” must be “compress” or “null”.".into()),
    };
    let skip = Skip {
        home: set("skiphomedir")?,
        databases: set("skipacctdb")?,
        dns: set("skipdnszones")?,
        shell: set("skipshell")?,
        ftp: set("skipftpusers")?,
        ..Skip::default()
    };
    let folder = p.text("tarroot").map(Into::into);
    let id = id_of(c, Op::Pack { user: p.required("user")?.into(), folder, compress, skip })?;
    // The archive never has what the first ones leave out, so leaving it out is what happens.
    let without = [
        ("skipapitokens", "1"),
        ("skipauthnlinks", "1"),
        ("skipbwdata", "1"),
        ("skipdnssec", "0"),
        ("skiplinkednodes", "1"),
        ("skiplogs", "1"),
        ("skipresellerconfig", "1"),
        ("skipvhosttemplates", "1"),
        ("low_priority", "1"),
        ("mysqlver", ""),
        ("serialized_output", "0"),
        ("use_backups", "0"),
    ];
    let log = format!("{LOGS}/{id}.log");
    let answer = json!({ "session_id": id, "complete_master_log": log, "complete_master_error_log": log });
    Ok((reason(c, &without), Some(answer), None))
}

fn pack_state(c: &Ctx) -> Handled {
    let job = job(c, c.params.required("session_id")?, vec![JobKind::Pack])?;
    let state = match job.stage {
        Stage::Pending | Stage::Running => "RUNNING",
        Stage::Done => "COMPLETED",
        Stage::Failed => "FAILED",
    };
    data(json!({ "state": state }))
}

fn pack_log(c: &Ctx) -> Handled {
    let job = job(c, c.params.required("session_id")?, vec![JobKind::Pack])?;
    data(json!({ "log": log(c, &job.id)? }))
}

// ---- restoring ----

/// There is one address, so nothing can get its own.
fn no_dedicated_address(c: &Ctx, name: &str) -> Result<(), Stop> {
    match c.params.flag(name)? {
        Some(true) => Err("Dedicated IP addresses are not supported.".into()),
        _ => Ok(()),
    }
}

fn queue_restore(c: &Ctx) -> Handled {
    let p = c.params;
    no_dedicated_address(c, "give_ip")?;
    let (user, day) = (p.required("user")?.to_owned(), day(p.required("restore_point")?)?);
    let from = p.text("destid").unwrap_or("local").to_owned();
    // A day can have a daily, a weekly and a monthly backup. They are the same, so the first will do.
    let held: Vec<String> = match from.as_str() {
        "local" => local_sets(c)?.into_iter().filter(|s| s.users.contains(&user)).map(|s| s.id()).collect(),
        id => remote_sets(c)?.remove(id).and_then(|mut users| users.remove(&user)).unwrap_or_default(),
    };
    let set = held.into_iter().filter(|s| date(s) == day).min_by_key(|s| s.len());
    let set = set.ok_or("There is no backup of this account from this day.")?;
    let options = Options {
        overwrite: true,
        mail: p.flag("mail_config")?.unwrap_or(false),
        databases: p.flag("mysql")?.unwrap_or(false),
        subdomains: p.flag("subdomains")?.unwrap_or(false),
        ..Options::default()
    };
    let id = id_of(c, Op::QueueRestore(Restore { user, set, from, options }))?;
    data(json!({ "queue_id": id }))
}

fn clear(c: &Ctx, which: Clear) -> Handled {
    done(c, Op::ClearRestores(which))
}

fn clear_pending(c: &Ctx) -> Handled {
    clear(c, Clear::PendingOf(c.params.required("user")?.into()))
}

fn clear_completed(c: &Ctx) -> Handled {
    let started = number(c, "start_time")?.ok_or("The “start_time” parameter is required.")?;
    clear(c, Clear::CompletedOf { user: c.params.required("user")?.into(), started })
}

fn queue(c: &Ctx) -> Result<Vec<Job>, Stop> {
    let Reply::Jobs(all) = call(c, Op::Jobs { kinds: vec![JobKind::Queued] })? else { return Err(unexpected()) };
    Ok(all)
}

fn task(job: &Job, with_destination: bool) -> Value {
    let Some(r) = &job.restore else { return json!({ "user": job.user, "restore_point": "", "options": {} }) };
    let mut options = Map::from_iter([
        ("give_ip".to_owned(), json!(0)),
        ("mail_config".to_owned(), json!(r.options.mail as u8)),
        ("mysql".to_owned(), json!(r.options.databases as u8)),
        ("subdomains".to_owned(), json!(r.options.subdomains as u8)),
    ]);
    if with_destination {
        options.insert("destid".into(), json!(r.from));
    }
    json!({ "user": r.user, "restore_point": date(&r.set), "options": options })
}

fn queued(c: &Ctx, stages: &[Stage], with_destination: bool) -> Result<Vec<Value>, Stop> {
    Ok(queue(c)?.iter().filter(|j| stages.contains(&j.stage)).map(|j| task(j, with_destination)).collect())
}

fn completed(c: &Ctx) -> Handled {
    let mut rows = Vec::new();
    for job in queue(c)?.iter().filter(|j| matches!(j.stage, Stage::Done | Stage::Failed)) {
        let count = |o: Outcome| job.findings.iter().filter(|f| f.result == o).count();
        let warnings: Vec<_> = job.findings.iter().filter(|f| f.result != Outcome::Restored).map(|f| &f.text).collect();
        let result = match job.stage {
            Stage::Failed => 0,
            // Anything that is not back as it was is worth a warning.
            _ if warnings.is_empty() => 1,
            _ => 2,
        };
        rows.push(json!({
            "restore_job": task(job, true),
            "status_info": {
                "altered_items": count(Outcome::Altered), "dangerous_items": count(Outcome::Dangerous),
                "skipped_items": count(Outcome::Skipped), "warnings": warnings, "result": result,
                "started": job.started.to_string(), "finished": job.finished.to_string(),
                "log": log(c, &job.id)?, "restore_logfile": "master.log", "transfer_session_id": job.id,
            },
        }));
    }
    data(json!({ "restore_job": rows }))
}

fn queue_is_active(c: &Ctx) -> Handled {
    data(json!({ "is_active": queue(c)?.iter().any(|j| j.stage == Stage::Running) as u8 }))
}

fn queue_state(c: &Ctx) -> Handled {
    let active = queued(c, &[Stage::Running], false)?;
    data(json!({
        "is_active": !active.is_empty() as u8, "active": active, "pending": queued(c, &[Stage::Pending], false)?,
        "completed": queued(c, &[Stage::Done, Stage::Failed], false)?,
    }))
}

fn restore_newest(c: &Ctx) -> Handled {
    let p = c.params;
    no_dedicated_address(c, "ip")?;
    let period = match p.required("type")? {
        "daily" => Period::Daily,
        "weekly" => Period::Weekly,
        "monthly" => Period::Monthly,
        _ => return Err("“type” must be “daily”, “weekly” or “monthly”.".into()),
    };
    let flags = ["all", "mail", "mysql", "subs"].map(|n| p.flag(n));
    let [all, mail, databases, subdomains] = flags;
    let (all, mail, databases, subdomains) = (all?, mail?, databases?, subdomains?);
    if [all, mail, databases, subdomains].iter().all(Option::is_none) {
        return Err("Give at least one of “all”, “mail”, “mysql” and “subs”.".into());
    }
    let user = p.required("user")?.to_owned();
    let sets = local_sets(c)?.into_iter().rev();
    let newest = sets.filter(|s| s.period == period).find(|s| s.users.contains(&user));
    let set = newest.ok_or("There is no backup of this kind of the account on this server.")?;
    let there = domains(c)?.contains_key(&user);
    let all = all.unwrap_or(false);
    if all && there {
        return Err("The account exists already.".into());
    }
    let options = Options {
        overwrite: !all,
        existing_only: !all,
        // Undocumented for a whole account: then everything that is not refused.
        mail: mail.unwrap_or(all),
        databases: databases.unwrap_or(all),
        subdomains: subdomains.unwrap_or(all),
        ..Options::default()
    };
    let end = if set.compressed { "tar.gz" } else { "tar" };
    let path = format!("{}/{}/accounts/{user}.{end}", settings(c)?.folder, set.id());
    let id = id_of(c, Op::RestoreArchive { path, options, delete: false })?;
    let raw = format!(
        "The restore of {user} from {} was started as {id}.\nIts log tells when it ends and what was left out.\n",
        set.date
    );
    Ok(("The restore was started.".into(), None, Some(raw)))
}

fn restore_archive(c: &Ctx) -> Handled {
    let p = c.params;
    no_dedicated_address(c, "dedicated_ip")?;
    let only_own_records = match p.text("update_a_records") {
        None | Some("all") => false,
        Some("basic") => true,
        Some(_) => return Err("“update_a_records” must be “all” or “basic”.".into()),
    };
    let options = Options {
        user: p.text("username").map(Into::into),
        overwrite: p.flag("overwrite")?.unwrap_or(false),
        restricted: p.flag("restricted")?.unwrap_or(false),
        only_own_records,
        ..Options::default()
    };
    let delete = p.flag("delete_archive")?.unwrap_or(false);
    let id = id_of(c, Op::RestoreArchive { path: p.required("cpmovepath")?.into(), options, delete })?;
    // There are no linked servers, and without one the documented choice is this server.
    let own = if p.text("mail_location") == Some(".existing") { ".existing" } else { ".local" };
    Ok((reason(c, &[("mail_location", own)]), Some(json!({ "transfer_session_id": id })), None))
}

fn restore_job(c: &Ctx) -> Result<Job, Stop> {
    job(c, c.params.required("transfer_session_id")?, vec![JobKind::Archive, JobKind::Queued])
}

fn restore_state(c: &Ctx) -> Handled {
    if let Some(session) = crate::transfer::asked(c)? {
        return crate::transfer::state(&session);
    }
    let state = match restore_job(c)?.stage {
        Stage::Pending => "PENDING",
        Stage::Running => "RUNNING",
        Stage::Done => "COMPLETED",
        Stage::Failed => "FAILED",
    };
    data(json!({ "state_name": state }))
}

/// The documented example has one JSON object in each line, but does not explain
/// them. Here a log is plain text.
fn restore_log(c: &Ctx) -> Handled {
    if let Some(session) = crate::transfer::asked(c)? {
        return crate::transfer::log(c, &session);
    }
    let job = restore_job(c)?;
    let text = match c.params.required("logfile")? {
        "master.log" => log(c, &job.id)?,
        "master.error_log" => job.problem,
        _ => return Err("“logfile” must be “master.log” or “master.error_log”.".into()),
    };
    data(json!({ "log": text }))
}

fn verify_username(c: &Ctx) -> Handled {
    c.done(panelkeel_proto::Op::CheckUsername { user: c.params.required("user")?.into() }, "OK")
}

/// What a restore can bring back: the published name, what it does, and what
/// it leaves out of an archive that is not trusted.
const MODULES: &[(&str, &str, &str)] = &[
    (
        "Account",
        "Creates the account and its system user. An account that exists keeps its package and limits.",
        "The account gets the limits of the package and no shell.",
    ),
    ("Package", "Gives the account the package of the same name, or else the default one, and its own limits.", ""),
    ("Password", "Sets the password that the account had.", ""),
    ("Homedir", "Puts the files back as the account's own user. Files that are not in the archive stay.", ""),
    ("Domains", "Adds subdomains, addon domains, aliases and redirects, by the rules for new ones.", ""),
    ("ZoneFile", "Puts the DNS records back, with the address of this server in place of the old one.", ""),
    ("SSL", "Puts keys and certificates back, and installs those that fit.", ""),
    ("Mail", "Puts mailboxes, forwarders, filters and the other mail settings back.", ""),
    ("DKIM", "Puts the keys that sign mail back.", ""),
    ("Mysql", "Fills the databases as a user that can reach nothing else, and puts their users back.", ""),
];

fn modules(c: &Ctx) -> Handled {
    c.call(panelkeel_proto::Op::Privileges)?;
    let row = |(name, summary, restricted): &(&str, &str, &str)| {
        let restricted: Vec<_> = Some(*restricted).filter(|t| !t.is_empty()).into_iter().collect();
        json!({
            "module": name, "summary": [summary], "notes": [], "restricted_available": 1,
            "restricted_summary": restricted,
        })
    };
    data(json!({ "modules": MODULES.iter().map(row).collect::<Vec<_>>() }))
}
