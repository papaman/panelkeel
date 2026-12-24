//! Backups of one website or one WordPress: `WebsiteBackup`, `WordPressBackup` and `WordPressRestore`,
//! with our own additions in `PanelKeelWordPress`. `WordPressSite`, for the main domain, is here too.
//!
//! As for other work, the documentation has an address for events (`sse_url`) that this server lacks.

use crate::apps;
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::apps::Site;
use panelkeel_proto::backup::*;
use panelkeel_proto::{Secret, session};
use serde_json::{Value, json};

pub const WEBSITE_BACKUP: &[(&str, Handler)] = &[
    ("create_backup", create_backup),
    ("delete_backup", |c| delete(c, false)),
    ("disk_quota_check", space),
    ("extract_backup", extract_backup),
    ("list_backups", list_backups),
    ("list_operations", list_operations),
    ("operation_status", operation_status),
    ("restore_backup", restore_backup),
];
pub const WORDPRESS_BACKUP: &[(&str, Handler)] = &[
    ("any_running", any_running),
    ("cancel", cancel),
    ("cleanup", |c| {
        let site = wordpress(c)?;
        Ok(json!({ "ok": forget(c, &site.0, SiteWork::Create)? as u8, "site": site.0 }))
    }),
    ("get_available_backups", available),
    ("is_running", is_running),
    ("start", start),
];
pub const WORDPRESS_RESTORE: &[(&str, Handler)] = &[
    ("any_running", any_restore),
    ("cleanup", |c| Ok(json!(forget(c, &wordpress(c)?.0, SiteWork::Restore)? as u8))),
    ("start", start_restore),
];
pub const WORDPRESS_SITE: &[(&str, Handler)] = &[("create", create_site), ("retrieve", retrieve_site)];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Backup(op))? {
        panelkeel_proto::Reply::Backup(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn account(c: &Ctx) -> String {
    c.user.into()
}

fn started(c: &Ctx, op: Op) -> Result<String, Stop> {
    match call(c, op)? {
        Reply::Id(id) => Ok(id),
        _ => Err(unexpected()),
    }
}

fn backups(c: &Ctx, wordpress: bool) -> Result<Vec<SiteBackup>, Stop> {
    let Reply::SiteBackups(mut all) = call(c, Op::SiteBackups { account: account(c) })? else {
        return Err(unexpected());
    };
    all.retain(|b| b.wordpress == wordpress);
    Ok(all)
}

/// The newest last.
fn jobs(c: &Ctx, wordpress: bool) -> Result<Vec<(Job, SiteJob)>, Stop> {
    let Reply::Jobs(all) = call(c, Op::SiteJobs { account: account(c) })? else { return Err(unexpected()) };
    let with_site = all.into_iter().filter_map(|j| j.site.clone().map(|s| (j, s)));
    Ok(with_site.filter(|(_, s)| s.wordpress == wordpress).collect())
}

fn running(job: &Job) -> bool {
    matches!(job.stage, Stage::Pending | Stage::Running)
}

// ---- WebsiteBackup ----

fn domain(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("domain")?.to_ascii_lowercase())
}

fn create_backup(c: &Ctx) -> Handled {
    let op = Op::BackUpSite {
        account: account(c),
        site: SiteName::Website(domain(c)?),
        databases: c.params.list("database"),
        email: c.params.text("email").unwrap_or_default().into(),
    };
    Ok(json!({ "operationId": started(c, op)? }))
}

/// Fails only if no id is left after empty ones are dropped, as documented.
fn delete(c: &Ctx, wordpress: bool) -> Handled {
    let ids = c.params.list("ids");
    if ids.is_empty() {
        return Err("Name at least one backup in “ids”.".into());
    }
    let known: Vec<String> = backups(c, wordpress)?.into_iter().map(|b| b.id).collect();
    let (ours, others): (Vec<String>, Vec<String>) = ids.into_iter().partition(|id| known.contains(id));
    let Reply::Deleted(done) = call(c, Op::DeleteSiteBackups { account: account(c), ids: ours })? else {
        return Err(unexpected());
    };
    let missing = others.into_iter().map(|id| (id, Some("There is no such backup.".into())));
    let row = |(id, error): (String, Option<String>)| {
        let mut row = json!({ "id": id, "ok": error.is_none() as u8 });
        if let Some(e) = error {
            row["error"] = json!(e);
        }
        row
    };
    Ok(done.into_iter().chain(missing).map(row).collect())
}

pub fn delete_backups(c: &Ctx) -> Handled {
    delete(c, true)
}

fn space(c: &Ctx) -> Handled {
    let op = Op::SiteSpace { account: account(c), site: SiteName::Website(domain(c)?) };
    let Reply::Space { available, estimated } = call(c, op)? else { return Err(unexpected()) };
    Ok(json!({
        "availableBytes": available.unwrap_or(0), "estimatedBytes": estimated, "unlimited": available.is_none() as u8,
        "ok": available.is_none_or(|a| a >= estimated) as u8,
    }))
}

fn extract(c: &Ctx, from: &SiteBackup) -> Result<String, Stop> {
    let path = c.params.required("path")?.into();
    started(c, Op::ExtractSite { account: account(c), from: from.id.clone(), path })
}

fn extract_backup(c: &Ctx) -> Handled {
    let (domain, id) = (domain(c)?, c.params.required("id")?);
    let all = backups(c, false)?;
    let found = all.iter().find(|b| b.id == id && b.sites.contains(&domain));
    Ok(json!({ "operationId": extract(c, found.ok_or("There is no such backup of this website.")?)? }))
}

pub fn extract_wordpress(c: &Ctx) -> Handled {
    let all = backups(c, true)?;
    let id = c.params.required("id")?;
    let found = all.iter().find(|b| b.id == id).ok_or("There is no such backup.")?;
    Ok(json!({ "job": extract(c, found)? }))
}

fn list_backups(c: &Ctx) -> Handled {
    let domain = domain(c)?;
    let row = |b: &SiteBackup| {
        json!({
            "id": b.id, "name": b.id, "type": "website", "status": "ready", "source": "user", "sizeBytes": b.bytes,
            "createdMs": b.made, "relativePath": b.path, "sites": b.sites, "databaseNames": b.databases,
            "includesDatabases": !b.databases.is_empty() as u8,
        })
    };
    Ok(backups(c, false)?.iter().filter(|b| b.sites.contains(&domain)).map(row).collect())
}

fn kind(work: SiteWork) -> &'static str {
    match work {
        SiteWork::Create => "create",
        SiteWork::Restore => "restore",
        SiteWork::Extract => "extract",
    }
}

/// Not 100 before the end, because the size was only estimated.
fn percent(job: &Job) -> Option<u64> {
    job.bytes.saturating_mul(100).checked_div(job.expected).map(|n| n.min(99))
}

/// What the lists of running work and the state of one have in common.
fn operation(job: &Job, s: &SiteJob) -> Value {
    let title = match s.work {
        SiteWork::Create => format!("Backing up {}", s.site),
        SiteWork::Restore => format!("Restoring {}", s.site),
        SiteWork::Extract => format!("Unpacking a backup of {}", s.site),
    };
    let since = if job.started > 0 { job.started } else { job.created };
    let mut out = json!({ "kind": kind(s.work), "title": title, "startedAtMs": since * 1000 });
    if running(job) {
        out["status"] = json!("inProgress");
        // Both are documented to be there only if known.
        let step = if job.stage == Stage::Pending { "Waiting for other work" } else { &s.step };
        if !step.is_empty() {
            out["subStatus"] = json!(step);
        }
        if let Some(percent) = percent(job) {
            out["progressPct"] = json!(percent);
        }
    }
    out
}

fn list_operations(c: &Ctx) -> Handled {
    let domain = domain(c)?;
    let row = |(job, s): &(Job, SiteJob)| {
        let mut row = operation(job, s);
        (row["operationId"], row["domain"]) = (json!(job.id), json!(s.site));
        if s.work == SiteWork::Extract {
            row["extractPath"] = json!(s.path);
        }
        row
    };
    let mut all = jobs(c, false)?;
    all.retain(|(j, s)| running(j) && s.site == domain);
    // Documented: the one that changed last comes first.
    all.sort_by_key(|(j, _)| std::cmp::Reverse(j.started.max(j.created)));
    Ok(all.iter().map(row).collect())
}

fn warnings(job: &Job) -> Vec<&str> {
    let bad = job.findings.iter().filter(|f| f.result != Outcome::Restored).map(|f| f.text.as_str());
    let problem = Some(job.problem.as_str()).filter(|p| !p.is_empty() && job.stage == Stage::Done);
    problem.into_iter().chain(bad).collect()
}

fn operation_status(c: &Ctx) -> Handled {
    let id = c.params.required("operationId")?;
    let all = jobs(c, false)?;
    let (job, s) = all.iter().find(|(j, _)| j.id == id).ok_or("There is no such operation.")?;
    let mut out = operation(job, s);
    match job.stage {
        Stage::Done => (out["status"], out["progressPct"]) = (json!("ready"), json!(100)),
        Stage::Failed => (out["status"], out["error"]) = (json!("failed"), json!(job.problem)),
        _ => {}
    }
    let warnings = warnings(job);
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    Ok(out)
}

fn restore_backup(c: &Ctx) -> Handled {
    let named = c.params.list("database");
    let databases = match c.params.flag("restore_databases")?.unwrap_or(true) {
        true if named.is_empty() => None,
        true => Some(named),
        false => {
            if !named.is_empty() {
                c.warn("“database” had no effect, because “restore_databases” is 0.");
            }
            Some(vec![])
        }
    };
    let op = Op::RestoreSite {
        account: account(c),
        site: SiteName::Website(domain(c)?),
        from: c.params.required("id")?.into(),
        clean: c.params.flag("clean")?.unwrap_or(false),
        databases,
    };
    Ok(json!({ "operationId": started(c, op)? }))
}

// ---- WordPressBackup and WordPressRestore ----

/// The address without its protocol, and the number that the panel knows it by.
fn wordpress(c: &Ctx) -> Result<(String, u64), Stop> {
    let wanted = c.params.required("site")?.trim_end_matches('/');
    let address = |s: &Site| format!("{}/{}", s.domain, s.folder).trim_end_matches('/').to_owned();
    let all = apps::all_sites(c)?;
    let found = all.iter().find(|s| address(s) == wanted);
    let site = found.ok_or("The account has no WordPress with this address.")?;
    Ok((address(site), site.id))
}

fn active(c: &Ctx, work: SiteWork) -> Result<Vec<(Job, SiteJob)>, Stop> {
    let mut all = jobs(c, true)?;
    all.retain(|(j, s)| running(j) && s.work == work);
    Ok(all)
}

fn any_running(c: &Ctx) -> Handled {
    let all = active(c, SiteWork::Create)?;
    // Documented: the id is always null here.
    let sites: Vec<Value> = all.iter().map(|(_, s)| json!({ "id": null, "site": s.site, "type": "backup" })).collect();
    Ok(json!({ "any_running": !sites.is_empty() as u8, "sites": sites }))
}

fn cancel(c: &Ctx) -> Handled {
    let site = wordpress(c)?.0;
    let found = active(c, SiteWork::Create)?.into_iter().find(|(_, s)| s.site == site);
    let ok = match found {
        Some((job, _)) => call(c, Op::StopSiteJob { account: account(c), id: job.id }).map(|_| true)?,
        None => {
            c.warn("No backup of this WordPress is running.");
            false
        }
    };
    Ok(json!({ "ok": ok as u8, "site": site }))
}

/// Forgets how earlier work ended. Its temporary files are gone already. False while some is running.
fn forget(c: &Ctx, site: &str, work: SiteWork) -> Result<bool, Stop> {
    let all: Vec<Job> =
        jobs(c, true)?.into_iter().filter(|(_, s)| s.site == site && s.work == work).map(|(j, _)| j).collect();
    if all.iter().any(running) {
        return Ok(false);
    }
    call(c, Op::ForgetSiteJobs { account: account(c), ids: all.into_iter().map(|j| j.id).collect() })?;
    Ok(true)
}

fn available(c: &Ctx) -> Handled {
    let site = wordpress(c)?.0;
    let home = apps::home(c)?;
    let row = |b: &SiteBackup| {
        json!({
            "date": b.made, "file": format!("{}.tar.gz", b.id), "path": format!("{home}/{}", b.path), "site": b.site,
        })
    };
    let all: Vec<Value> = backups(c, true)?.iter().filter(|b| b.site == site).map(row).collect();
    Ok(json!({ "available": all, "dir": format!("{home}/wordpress-backups") }))
}

fn is_running(c: &Ctx) -> Handled {
    let site = wordpress(c)?.0;
    let found = active(c, SiteWork::Create)?.into_iter().find(|(_, s)| s.site == site);
    // Undocumented what the id is when nothing runs.
    Ok(json!({ "is_running": found.is_some() as u8, "action_id": found.map(|(_, s)| s.backup).unwrap_or_default() }))
}

fn start(c: &Ctx) -> Handled {
    let (site, id) = wordpress(c)?;
    let site_name = SiteName::WordPress(id);
    let op = Op::BackUpSite { account: account(c), site: site_name, databases: vec![], email: String::new() };
    let job = started(c, op)?;
    let found = jobs(c, true)?.into_iter().find(|(j, _)| j.id == job).ok_or_else(unexpected)?;
    Ok(json!({ "backup_id": found.1.backup, "site": site }))
}

fn any_restore(c: &Ctx) -> Handled {
    let all = jobs(c, true)?;
    let restores = || all.iter().filter(|(_, s)| s.work == SiteWork::Restore);
    let sites: Vec<Value> = restores()
        .filter(|(j, _)| running(j))
        .map(|(_, s)| json!({ "id": null, "site": s.site, "type": "restore" }))
        .collect();
    // The published shape has everything within “items”.
    if !sites.is_empty() {
        return Ok(json!({ "items": { "any_running": 1, "sites": sites } }));
    }
    let last = restores().max_by_key(|(j, _)| j.finished);
    let outcome = json!({
        "have_outcome": last.is_some() as u8,
        "site": last.map(|(_, s)| s.site.as_str()).unwrap_or_default(),
        // Undocumented without an outcome. The other documented words are for reasons that `error` has as text.
        "status": if last.is_some_and(|(j, _)| j.stage == Stage::Failed) { "error" } else { "success" },
        "error": last.map(|(j, _)| j.problem.as_str()).unwrap_or_default(),
    });
    Ok(json!({ "items": { "any_running": 0, "sites": {}, "last_outcome": outcome } }))
}

fn start_restore(c: &Ctx) -> Handled {
    let (_, id) = wordpress(c)?;
    let path = c.params.required("backup_path")?;
    let home = apps::home(c)?;
    let all = backups(c, true)?;
    let found = all.iter().find(|b| b.path == path || format!("{home}/{}", b.path) == path);
    let from = found.ok_or("There is no such backup in “wordpress-backups”.")?.id.clone();
    let site = SiteName::WordPress(id);
    started(c, Op::RestoreSite { account: account(c), site, from: from.clone(), clean: false, databases: None })?;
    Ok(json!({ "restore_id": from }))
}

/// Ours: everything about backups of WordPress that the screen shows.
pub fn list_wordpress_backups(c: &Ctx) -> Handled {
    let row = |b: &SiteBackup| {
        json!({
            "id": b.id, "site": b.site, "path": b.path, "bytes": b.bytes, "made": b.made, "databases": b.databases,
        })
    };
    Ok(backups(c, true)?.iter().map(row).collect())
}

pub fn list_wordpress_jobs(c: &Ctx) -> Handled {
    let row = |(j, s): &(Job, SiteJob)| {
        let part = Some(j).filter(|j| running(j)).and_then(percent);
        json!({
            "id": j.id, "site": s.site, "kind": kind(s.work), "backup": s.backup, "path": s.path, "step": s.step,
            "state": match j.stage {
                Stage::Pending => "waiting",
                Stage::Running => "running",
                Stage::Done => "succeeded",
                Stage::Failed => "failed",
            },
            "percent": part, "problem": j.problem, "warnings": warnings(j), "created": j.created, "ended": j.finished,
        })
    };
    Ok(jobs(c, true)?.iter().map(row).collect())
}

// ---- WordPressSite ----

fn create_site(c: &Ctx) -> Handled {
    let panelkeel_proto::Reply::Session(session::Reply::Account { info, .. }) =
        c.call(panelkeel_proto::Op::Session(session::Op::Account { user: c.user.into() }))?
    else {
        return Err(unexpected());
    };
    // Documented is only that it installs one on the main domain. An empty password lets the server make
    // one that nobody learns.
    let op = panelkeel_proto::apps::Op::InstallSite {
        account: c.user.into(),
        domain: info.domain.clone(),
        folder: String::new(),
        title: info.domain,
        user: c.user.into(),
        password: Secret(String::new()),
        email: info.contact_email,
        language: String::new(),
        secure: None,
    };
    apps::begin(c, op)?;
    c.notes.borrow_mut().push(
        "The installation has begun. Sign in with an address from PanelKeelWordPress/create_sign_in_address, or set a \
         password within WordPress."
            .into(),
    );
    let Value::Array(mut all) = retrieve_site(c)? else { return Err(unexpected()) };
    all.pop().ok_or_else(unexpected)
}

/// Undocumented: the words for the state, what the details are, and the answer without a site.
fn retrieve_site(c: &Ctx) -> Handled {
    let panelkeel_proto::Reply::Session(session::Reply::Account { info, .. }) =
        c.call(panelkeel_proto::Op::Session(session::Op::Account { user: c.user.into() }))?
    else {
        return Err(unexpected());
    };
    let all = apps::all_sites(c)?;
    let main = all.iter().filter(|s| s.domain == info.domain && s.folder.is_empty());
    let row = |s: &Site| {
        let status = if s.version.is_empty() { "installing" } else { "installed" };
        json!({ "install_status": status, "details": apps::site(s) })
    };
    Ok(main.map(row).collect())
}
