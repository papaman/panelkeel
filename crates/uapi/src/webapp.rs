//! UAPI `WebApp`: Node.js applications from an archive or from Git.
//!
//! What this server does not have is null or left out, as the documentation
//! has it for values that cannot be read: containers, published ports and
//! figures about memory. `sse_url` is left out as in `apps`.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::apps::{AppStatus, Environment};
use panelkeel_proto::webapps::{
    Category, Change, Database, DatabaseChange, Diagnosis, Engine, EnvStatus, Health, LastDeploy, Log, Op, Probe,
    RUNTIME, Reply, Source, Stage, Suggested, Turn, WebApp, Work, variables,
};
use panelkeel_proto::{Reply as AnyReply, Secret};
use serde::Serialize;
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("configure", configure),
    ("delete", delete),
    ("deploy", |c| deploy(c, false)),
    ("diagnose", diagnose),
    ("fetch_logs", fetch_logs),
    ("get_available", get_available),
    ("get_owned_domains", get_owned_domains),
    ("has_feature", has_feature),
    ("list", list),
    ("redeploy", |c| deploy(c, true)),
    ("restart", |c| turn(c, Turn::Restart)),
    ("set_mode", set_mode),
    ("stage", stage),
    ("start", |c| turn(c, Turn::Start)),
    ("stop", |c| turn(c, Turn::Stop)),
];

/// Documented for the text of variables.
const MOST_VARIABLES: usize = 16384;
/// Undocumented.
const LINES: usize = 200;

fn call(c: &Ctx, work: Work) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::WebApps(Op::Own { account: c.user.into(), work }))? {
        AnyReply::WebApps(Reply::Refused { category, message }) => {
            c.metadata.borrow_mut().insert("error_category".into(), json!(category));
            Err(message.into())
        }
        AnyReply::WebApps(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// The same after a warning for each message.
fn warned(c: &Ctx, warnings: Vec<String>) {
    warnings.into_iter().for_each(|w| c.warn(w));
}

fn name(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("name")?.into())
}

fn text(c: &Ctx, name: &str) -> Option<String> {
    c.params.text(name).map(Into::into)
}

/// Also when it is empty, which has a meaning here.
fn sent(c: &Ctx, name: &str) -> Option<String> {
    c.params.get(name).map(Into::into)
}

/// The published name of a value.
fn word(value: impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or_default()
}

pub(crate) fn time(at: i64) -> Value {
    let at = chrono::DateTime::from_timestamp(at, 0).unwrap_or_default();
    json!(at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

fn address(secure: bool, domain: &str) -> String {
    format!("{}://{domain}", if secure { "https" } else { "http" })
}

fn mode(production: bool) -> &'static str {
    if production { "production" } else { "development" }
}

fn wanted_mode(c: &Ctx) -> Result<Option<bool>, Stop> {
    match c.params.text("mode") {
        None => Ok(None),
        Some("production") => Ok(Some(true)),
        Some("development") => Ok(Some(false)),
        Some(_) => Err("The “mode” parameter must be “production” or “development”.".into()),
    }
}

// ---- answers ----

fn health(h: &Health) -> Value {
    let mut all = json!({
        "action": word(h.action), "cause": word(h.cause), "checked_at": time(h.checked_at),
        "healthy_at": h.healthy_at.map(time), "incidents": h.incidents, "memory": null,
        "oom_incidents": h.memory_incidents, "state": word(h.state),
    });
    if let Some(n) = h.restarts {
        all["restarts"] = json!(n);
    }
    all
}

fn last_deploy(d: &LastDeploy) -> Value {
    let result = if d.error.is_none() { "success" } else { "failed" };
    let mut all = json!({ "deploy_id": d.deploy_id, "result": result, "timestamp": time(d.at) });
    let Some(e) = &d.error else { return all };
    all["error_category"] = json!(e.category);
    all["error_phase"] = json!(e.phase);
    all["error_reason"] = json!(e.reason);
    if !e.detail.is_empty() {
        all["error_detail"] = json!(e.detail);
    }
    if let Some(n) = &e.needs {
        all["runtime_requirement"] = json!({ "from_app": n.package.is_none() as u8, "range": n.range });
        if let Some(p) = &n.package {
            all["runtime_requirement"]["package"] = json!(p);
        }
    }
    all
}

fn database(d: &Database) -> Value {
    json!({
        "engine": word(d.engine), "env_keys": d.variables, "host": d.host, "name": d.name,
        "origin": if d.created { "create" } else { "link" }, "port": d.port,
    })
}

fn application(a: &WebApp) -> Value {
    let variables: Map<String, Value> = a.environment.iter().map(|(n, v)| (n.clone(), json!(v.0))).collect();
    let (kind, url, branch) = match &a.source {
        Source::Archive { .. } => ("zip", None, None),
        Source::Git { url, branch, .. } => ("git", Some(url), branch.as_ref()),
    };
    json!({
        "auto_recovery": a.auto_recovery.map(u8::from), "build_command": a.build_command, "category": word(a.category),
        "container_name": a.instance, "db": a.database.as_ref().map(database), "deployed": a.deployed,
        "deployname": a.deployname, "domain": a.domain, "env": variables,
        "env_editable": a.env_status == EnvStatus::Ok, "env_status": word(a.env_status), "framework": a.framework,
        "health": a.health.as_ref().map(health), "last_deploy": a.last_deploy.as_ref().map(last_deploy),
        "mode": (a.category == Category::Server).then(|| mode(a.production)), "name": a.name,
        "package_manager": a.package_manager, "runtime": RUNTIME, "runtime_range": a.runtime_range,
        "runtime_tag": a.runtime_tag, "source": { "branch": branch, "type": kind, "url": url }, "staged": true,
        "startup_command": a.startup_command, "status": word(a.status), "url": address(a.secure, &a.domain),
        "use_existing_domain": a.use_existing_domain as u8,
    })
}

/// The answer of `stage` and `configure`.
fn staged(c: &Ctx, reply: Reply) -> Result<(WebApp, Value), Stop> {
    let Reply::App { app, suggested, warnings } = reply else { return Err(unexpected()) };
    warned(c, warnings);
    let mut all = application(&app);
    if let Some(Suggested { confidence, build_command, startup_command, output_dir, runtime_tag }) = suggested {
        all["confidence"] = word(confidence);
        all["defaults"] = json!({
            "build_command": build_command, "output_dir": output_dir, "runtime_tag": runtime_tag,
            "startup_command": startup_command,
        });
    }
    Ok((*app, all))
}

// ---- functions ----

fn get_available(c: &Ctx) -> Handled {
    let Reply::Available(a) = call(c, Work::Available)? else { return Err(unexpected()) };
    let runtimes = match a.tags.is_empty() {
        true => json!({}),
        false => json!({ RUNTIME: {
            "apps": { "used": a.used }, "default_tag": a.default_tag, "display_name": "Node.js", "tags": a.tags,
        }}),
    };
    let available = a.limit.saturating_sub(a.used);
    Ok(
        json!({ "account": { "apps": { "available": available, "limit": a.limit, "used": a.used } }, "runtimes": runtimes }),
    )
}

fn has_feature(c: &Ctx) -> Handled {
    let Reply::HasFeature(on) = call(c, Work::HasFeature)? else { return Err(unexpected()) };
    Ok(json!({ "has_feature": on as u8 }))
}

fn get_owned_domains(c: &Ctx) -> Handled {
    let Reply::Domains(all) = call(c, Work::Domains)? else { return Err(unexpected()) };
    Ok(all.into_iter().map(|d| json!({ "domain": d, "runtime": RUNTIME })).collect())
}

fn list(c: &Ctx) -> Handled {
    let Reply::Apps { apps, warnings } = call(c, Work::List)? else { return Err(unexpected()) };
    warned(c, warnings);
    Ok(apps.iter().map(application).collect())
}

fn stage(c: &Ctx) -> Handled {
    let place = c.params.required("source")?.to_owned();
    if c.params.text("runtime").is_some_and(|r| r != RUNTIME) {
        return Err(format!("“{RUNTIME}” is the only runtime of this server.").into());
    }
    let key = text(c, "ssh_key_name");
    let source = match c.params.required("source_type")? {
        "zip" if key.is_some() => return Err("“ssh_key_name” is only for a Git repository.".into()),
        "zip" => {
            if c.params.text("branch").is_some() {
                c.warn("“branch” had no effect, because the source is an archive.");
            }
            Source::Archive { path: place }
        }
        "git" => Source::Git { url: place, branch: text(c, "branch"), key: key.clone() },
        _ => return Err("The “source_type” parameter must be “zip” or “git”.".into()),
    };
    let passphrase = text(c, "sshkeypass").map(Secret);
    if passphrase.is_some() && key.is_none() {
        c.warn("“sshkeypass” had no effect without “ssh_key_name”.");
    }
    let stage = Stage {
        name: name(c)?,
        source,
        appdir: text(c, "appdir"),
        parent: text(c, "parent"),
        production: wanted_mode(c)?.unwrap_or(true),
        passphrase: passphrase.filter(|_| key.is_some()),
    };
    let (app, mut all) = staged(c, call(c, Work::Stage(Box::new(stage)))?)?;
    let key = if let Source::Git { key, .. } = app.source { key } else { None };
    all["source"]["ssh_key_name"] = json!(key);
    // Documented for the other two functions only.
    if let Some(all) = all.as_object_mut() {
        all.retain(|name, _| name != "auto_recovery" && name != "deployname");
    }
    Ok(all)
}

/// All variables that the caller wants, from either parameter.
fn environment(c: &Ctx) -> Result<Option<Environment>, Stop> {
    let (json, text) = (c.params.text("env"), c.params.get("env_text"));
    if json.is_some() && text.is_some() {
        return Err("Use either “env” or “env_text”, not both.".into());
    }
    if json.or(text).is_some_and(|t| t.len() > MOST_VARIABLES) {
        return Err(format!("The variables together may have up to {MOST_VARIABLES} bytes.").into());
    }
    if let Some(text) = text {
        return Ok(Some(variables(text)?));
    }
    let Some(json) = json else { return Ok(None) };
    // Without the parser's message, which quotes the text.
    let all: Map<String, Value> =
        serde_json::from_str(json).map_err(|_| "The “env” parameter must be a JSON object.".to_owned())?;
    let one = |(name, value): (String, Value)| {
        let value = match value {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            // Undocumented. An empty value is the closest to nothing.
            Value::Null => String::new(),
            _ => return Err(Stop::Message(format!("The value of “{name}” must be a single one."))),
        };
        Ok((name, Secret(value)))
    };
    all.into_iter().map(one).collect::<Result<_, _>>().map(Some)
}

fn database_change(c: &Ctx) -> Result<Option<DatabaseChange>, Stop> {
    let action = c.params.text("db");
    let engine = match c.params.text("db_engine") {
        None | Some("mysql") => Engine::Mysql,
        Some("postgresql") => Engine::Postgresql,
        Some(_) => return Err("The “db_engine” parameter must be “mysql” or “postgresql”.".into()),
    };
    if c.params.text("db_engine").is_some() && !matches!(action, Some("create" | "link")) {
        c.warn("“db_engine” had no effect. It is only for “db=create” and “db=link”.");
    }
    if c.params.text("db_name").is_some() && action != Some("link") {
        c.warn("“db_name” had no effect. It is only for “db=link”.");
    }
    Ok(match action {
        None => None,
        Some("create") => Some(DatabaseChange::Create(engine)),
        Some("link") => Some(DatabaseChange::Link(engine, c.params.required("db_name")?.into())),
        Some("remove") => Some(DatabaseChange::Remove),
        Some(_) => return Err("The “db” parameter must be “create”, “link” or “remove”.".into()),
    })
}

fn configure(c: &Ctx) -> Handled {
    let change = Change {
        appdir: sent(c, "appdir"),
        auto_recovery: match c.params.get("auto_recovery") {
            None => None,
            Some("") => Some(None),
            Some(_) => Some(c.params.flag("auto_recovery")?),
        },
        build_command: sent(c, "build_command"),
        startup_command: sent(c, "startup_command"),
        output_dir: sent(c, "output_dir"),
        database: database_change(c)?,
        deployname: sent(c, "deployname"),
        domain: sent(c, "domain"),
        use_existing_domain: c.params.flag("use_existing_domain")?,
        environment: environment(c)?,
        production: wanted_mode(c)?,
        package_manager: sent(c, "package_manager"),
        runtime_tag: text(c, "runtime_tag"),
    };
    let (_, all) = staged(c, call(c, Work::Configure { name: name(c)?, change: Box::new(change) })?)?;
    Ok(all)
}

fn deploy(c: &Ctx, pull: bool) -> Handled {
    let passphrase = text(c, "sshkeypass").map(Secret).filter(|_| pull);
    let work = Work::Deploy { name: name(c)?, pull, passphrase };
    let Reply::Deploying { deploy_id, job, warnings } = call(c, work)? else { return Err(unexpected()) };
    warned(c, warnings);
    Ok(json!({ "deploy_id": deploy_id, "task_id": job.to_string() }))
}

fn turn(c: &Ctx, to: Turn) -> Handled {
    let Reply::Status { status, warnings } = call(c, Work::Turn { name: name(c)?, to })? else {
        return Err(unexpected());
    };
    warned(c, warnings);
    Ok(json!({ "status": word(status) }))
}

fn set_mode(c: &Ctx) -> Handled {
    let production = wanted_mode(c)?.ok_or("The “mode” parameter is required.")?;
    let Reply::Mode { production, restarted, warnings } = call(c, Work::SetMode { name: name(c)?, production })? else {
        return Err(unexpected());
    };
    warned(c, warnings);
    Ok(json!({ "mode": mode(production), "restarted": restarted as u8 }))
}

fn delete(c: &Ctx) -> Handled {
    let name = name(c)?;
    c.params.required("verify")?;
    if c.params.flag("verify")? != Some(true) {
        return Err("Confirm with “verify=1” that the application is to be deleted.".into());
    }
    let reply = call(c, Work::Delete { name, database: c.params.flag("delete_database")? })?;
    let Reply::Deleted { database_removed, warnings } = reply else { return Err(unexpected()) };
    warned(c, warnings);
    Ok(json!({ "database_removed": database_removed as u8, "removed": 1 }))
}

fn fetch_logs(c: &Ctx) -> Handled {
    let deploy = text(c, "deploy_id");
    let which = match c.params.required("log_type")? {
        "app" => {
            if deploy.is_some() {
                c.warn("“deploy_id” had no effect. It is only for “log_type=build”.");
            }
            Log::App
        }
        "build" => Log::Build(deploy),
        _ => return Err("The “log_type” parameter must be “app” or “build”.".into()),
    };
    let lines = match c.params.text("lines") {
        None => LINES,
        Some(n) => match n.parse() {
            Ok(n) if n > 0 => n,
            _ => return Err("The “lines” parameter must be a number above 0.".into()),
        },
    };
    let Reply::Lines(lines) = call(c, Work::Log { name: name(c)?, which, lines })? else { return Err(unexpected()) };
    Ok(json!({ "lines": lines }))
}

fn diagnose(c: &Ctx) -> Handled {
    let Reply::Diagnosis(d) = call(c, Work::Diagnose { name: name(c)? })? else { return Err(unexpected()) };
    let Diagnosis { name, domain, secure, health: h, program, probe } = *d;
    let ended = |p: &panelkeel_proto::webapps::Report| p.exit.or_else(|| p.signal.map(|s| 128 + s));
    // Our service for apps stands in for the service manager. There are no containers.
    let unit = program.as_ref().map(|p| {
        let (active, sub, result) = match &p.status {
            AppStatus::Running => ("active", "running", "success"),
            AppStatus::Starting => ("activating", "start", "success"),
            AppStatus::Failed(_) => ("failed", "failed", if p.signal.is_some() { "signal" } else { "exit-code" }),
            AppStatus::Off | AppStatus::Unknown => ("inactive", "dead", "success"),
        };
        json!({
            "active": active, "exit_status": ended(p), "loaded": true, "restarts": p.restarts, "result": result,
            "sub_state": sub,
        })
    });
    let probe = probe.unwrap_or_default();
    let Probe { listening, status, error } = &probe;
    let responded = status.is_some();
    let public = (responded || error.is_some()).then(|| {
        let mut all = json!({ "ok": status.is_some_and(|s| s < 500), "responded": responded, "status": status });
        if let Some(e) = error {
            all["error"] = json!(e);
        }
        all
    });
    let fails = program.as_ref().is_some_and(|p| matches!(p.status, AppStatus::Failed(_)));
    let three_way = match (listening, status) {
        _ if fails => "app",
        (Some(false), _) => "port",
        (_, Some(s)) if *s < 500 => "ok",
        // It answered, and says itself that it is broken.
        (_, Some(_)) => "app",
        (_, None) if error.is_some() => "domain",
        _ => "unknown",
    };
    let mut detail = json!({});
    if fails && let Some(n) = program.as_ref().and_then(|p| p.out_of_memory).filter(|n| *n > 0) {
        detail["oom_kills"] = json!(n);
    }
    Ok(json!({
        "action": word(h.action), "cause": word(h.cause), "checked_at": time(h.checked_at), "detail": detail,
        "domain": domain,
        "evidence": {
            "container": null, "loopback": listening.map(u8::from), "memory": null, "probe": null, "proxy": null,
            "public": public, "three_way": three_way, "unit": unit,
        },
        "health": health(&h), "name": name, "state": word(h.state), "url": address(secure, &domain),
    }))
}
