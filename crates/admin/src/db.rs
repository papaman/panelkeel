//! Server functions (API 1) for databases and database users.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::object;
use panelkeel_proto::{Op, Reply, Secret, db, link, pg};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("background_mysql_upgrade_checker_run", check_upgrade),
    ("background_mysql_upgrade_status", upgrade_status),
    ("current_mysql_version", current_version),
    ("get_database_optimizations", optimizations),
    ("installable_mysql_versions", installable_versions),
    ("latest_available_mysql_version", latest_version),
    ("list_database_users", list_database_users),
    ("list_databases", list_databases),
    ("list_mysql_databases_and_users", list_databases_and_users),
    ("panelkeel_adopt_databases", adopt),
    ("panelkeel_check_database", check_database),
    ("panelkeel_database_hosts", common_hosts),
    ("panelkeel_database_processes", processes),
    ("panelkeel_database_servers", servers),
    ("panelkeel_database_settings", settings),
    ("panelkeel_database_upgrades", upgrades),
    ("panelkeel_set_database_hosts", set_common_hosts),
    ("panelkeel_unowned_databases", unowned),
    ("remote_mysql_create_profile", create_profile),
    ("remote_mysql_create_profile_via_ssh", create_profile_via_ssh),
    ("remote_mysql_delete_profile", delete_profile),
    ("remote_mysql_initiate_profile_activation", activate_profile),
    ("remote_mysql_monitor_profile_activation", monitor_activation),
    ("remote_mysql_read_profile", read_profile),
    ("remote_mysql_read_profiles", read_profiles),
    ("remote_mysql_update_profile", update_profile),
    ("remote_mysql_validate_profile", validate_profile),
    ("rename_mysql_database", rename_database),
    ("rename_mysql_user", rename_user),
    ("rename_postgresql_database", rename_postgresql_database),
    ("rename_postgresql_user", rename_postgresql_user),
    ("set_local_mysql_root_password", set_root_password),
    ("set_mysql_password", set_password),
    ("set_postgresql_password", set_postgresql_password),
    ("start_background_mysql_upgrade", start_upgrade),
    ("update_sql_config", update_config),
];

fn call(c: &Ctx, op: db::Op) -> Result<db::Reply, Stop> {
    match c.call(Op::Db(op))? {
        Reply::Db(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

/// `major.minor`, as documented.
fn version(c: &Ctx, account: Option<String>) -> Result<String, Stop> {
    let db::Reply::Server { version, .. } = call(c, db::Op::Server { account })? else { return Err(unexpected()) };
    Ok(version.splitn(3, '.').take(2).collect::<Vec<_>>().join("."))
}

fn current_version(c: &Ctx) -> Handled {
    data(json!({ "server": "mariadb", "version": version(c, None)? }))
}

/// The installed version first. All of them are about this machine's own server.
fn versions(c: &Ctx) -> Result<(Vec<String>, Option<String>), Stop> {
    let db::Reply::Versions { versions, last } = call(c, db::Op::Versions)? else { return Err(unexpected()) };
    Ok((versions, last))
}

fn installable_versions(c: &Ctx) -> Handled {
    let row = |v: String| json!({ "server": "mariadb", "version": v });
    data(json!({ "versions": versions(c)?.0.into_iter().map(row).collect::<Vec<_>>() }))
}

fn latest_version(c: &Ctx) -> Handled {
    data(json!({ "server": "mariadb", "version": versions(c)?.0.last() }))
}

/// Ours: the same with the last upgrade or check, so that a screen can show how it goes.
fn upgrades(c: &Ctx) -> Handled {
    let (versions, last) = versions(c)?;
    data(json!({ "versions": versions, "upgrade_id": last.unwrap_or_default() }))
}

fn begin_upgrade(c: &Ctx, version: Option<String>) -> Result<(String, u32), Stop> {
    let db::Reply::UpgradeStarted { id, pid } = call(c, db::Op::StartUpgrade { version })? else {
        return Err(unexpected());
    };
    Ok((id, pid))
}

fn check_upgrade(c: &Ctx) -> Handled {
    let (id, pid) = begin_upgrade(c, None)?;
    // Undocumented: what an entry is. This one is what the status function takes.
    data(json!({ "log_entry": id, "pid": pid }))
}

fn start_upgrade(c: &Ctx) -> Handled {
    let (id, _) = begin_upgrade(c, Some(c.params.required("version")?.into()))?;
    data(json!({ "upgrade_id": id }))
}

fn upgrade_status(c: &Ctx) -> Handled {
    let id = c.params.required("upgrade_id")?.into();
    let db::Reply::Upgrade { progress, log, errors } = call(c, db::Op::UpgradeStatus { id })? else {
        return Err(unexpected());
    };
    let (error, state) = match progress {
        // Undocumented: the number while it still runs.
        db::Progress::Running => (0, "in progress"),
        db::Progress::Done => (0, "success"),
        db::Progress::Failed => (4, "failed"),
    };
    data(json!({ "error": error, "error_log": errors, "log": log, "state": state }))
}

// ---- other database servers ----

fn name(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("name")?.into())
}

fn port(c: &Ctx, key: &str) -> Result<Option<u16>, Stop> {
    let Some(text) = c.params.text(key) else { return Ok(None) };
    let port = text.parse().ok().filter(|p| *p > 0);
    port.map(Some).ok_or_else(|| format!("The “{key}” parameter must be a number from 1 to 65535.").into())
}

fn known(c: &Ctx, op: db::Op) -> Result<Vec<db::KnownServer>, Stop> {
    let db::Reply::Servers(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all)
}

fn one(all: Vec<db::KnownServer>) -> Result<db::KnownServer, Stop> {
    all.into_iter().next().ok_or_else(unexpected)
}

/// The password is part of the documented answers. Only full administrators get here.
fn details(s: &db::KnownServer) -> serde_json::Map<String, Value> {
    let fields = [
        ("active", json!(u8::from(s.active))),
        ("mysql_host", json!(s.server.host)),
        ("mysql_pass", json!(s.server.password.0)),
        ("mysql_port", json!(s.server.port)),
        ("mysql_user", json!(s.server.user)),
        ("setup_via", json!(s.server.note)),
    ];
    fields.into_iter().map(|(n, v)| (n.to_owned(), v)).collect()
}

fn with(mut fields: serde_json::Map<String, Value>, name: &str, value: Value) -> Value {
    fields.insert(name.into(), value);
    Value::Object(fields)
}

/// The kind of cloud that the parameter is about does not exist here.
fn reason(c: &Ctx) -> String {
    match c.params.text("cpcloud") {
        Some(_) => "OK. “cpcloud” had no effect: the panel does not support it.".into(),
        None => "OK".into(),
    }
}

fn create_profile(c: &Ctx) -> Handled {
    let p = c.params;
    let server = db::Server {
        host: p.required("mysql_host")?.into(),
        port: port(c, "mysql_port")?.ok_or("The “mysql_port” parameter is missing.")?,
        user: p.required("mysql_user")?.into(),
        password: Secret(p.required("mysql_pass")?.into()),
        // Documented as the default.
        note: p.text("setup_via").unwrap_or("User provided MySQL credentials").into(),
    };
    let made = one(known(c, db::Op::AddServer { name: name(c)?, server })?)?;
    let details = with(details(&made), "cpcloud", json!(0));
    Ok((reason(c), Some(json!({ "profile_details": details, "profile_saved": made.name })), None))
}

fn create_profile_via_ssh(c: &Ctx) -> Handled {
    let p = c.params;
    let secret = |key: &str| Secret(p.text(key).unwrap_or_default().into());
    let login = match (p.text("sshkey_name"), p.text("password")) {
        (Some(_), Some(_)) => return Err("Give either “password” or “sshkey_name”.".into()),
        (Some(key), None) => {
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.-@".contains(&b);
            if key.starts_with('.') || !key.bytes().all(plain) {
                return Err("The “sshkey_name” parameter must be the name of a file in /root/.ssh.".into());
            }
            db::SshLogin::Key { file: format!("/root/.ssh/{key}"), passphrase: secret("sshkey_passphrase") }
        }
        (None, Some(_)) => db::SshLogin::Password(secret("password")),
        (None, None) => return Err("The “password” or the “sshkey_name” parameter is needed.".into()),
    };
    let root = match p.text("root_escalation_method") {
        None => None,
        Some("sudo") => {
            // Undocumented: what sudo gets if only the user's own password is known.
            let own = p.text("root_password").or(p.text("password")).unwrap_or_default();
            Some(link::Root { method: link::Method::Sudo, password: Secret(own.into()) })
        }
        Some("su") => Some(link::Root { method: link::Method::Su, password: secret("root_password") }),
        Some(_) => return Err("The “root_escalation_method” parameter must be “sudo” or “su”.".into()),
    };
    let op = db::Op::AddServerOverSsh {
        name: name(c)?,
        host: p.required("host")?.into(),
        port: port(c, "port")?.ok_or("The “port” parameter is missing.")?,
        user: p.required("user")?.into(),
        login,
        root,
    };
    let db::Reply::ServerMade { server, fingerprint, closed } = call(c, op)? else { return Err(unexpected()) };
    let mut reason = reason(c);
    reason += &format!(" The key of the other server was not known before. Its fingerprint is {fingerprint}.");
    if closed {
        reason += " The database server there listens only for its own machine. Change its “bind-address” before you \
                   activate this profile.";
    }
    let mut fields = details(&server);
    fields.remove("active");
    let details = with(fields, "cpcloud", json!(0));
    Ok((reason, Some(json!({ "profile_details": details, "profile_saved": server.name })), None))
}

fn update_profile(c: &Ctx) -> Handled {
    let p = c.params;
    let text = |key: &str| p.text(key).map(ToOwned::to_owned);
    let (host, port, user) = (text("mysql_host"), port(c, "mysql_port")?, text("mysql_user"));
    let (password, note) = (text("mysql_pass").map(Secret), text("setup_via"));
    if host.is_none() && port.is_none() && user.is_none() && password.is_none() && note.is_none() {
        return Err("Give at least one more parameter than “name”.".into());
    }
    let changed = one(known(c, db::Op::EditServer { name: name(c)?, host, port, user, password, note })?)?;
    data(json!({ "profile_details": details(&changed), "profile_saved": changed.name }))
}

fn delete_profile(c: &Ctx) -> Handled {
    let gone = one(known(c, db::Op::RemoveServer { name: name(c)? })?)?;
    data(json!({ "profile_deleted": gone.name, "profile_details": details(&gone) }))
}

fn read_profile(c: &Ctx) -> Handled {
    let wanted = name(c)?;
    let found = known(c, db::Op::Servers)?.into_iter().find(|s| s.name == wanted);
    let found = found.ok_or("There is no profile with this name.")?;
    data(json!({ "profile_details": details(&found), "profile_name": found.name }))
}

fn read_profiles(c: &Ctx) -> Handled {
    let row = |s: db::KnownServer| {
        let mut fields = details(&s);
        fields.insert("is_localhost_profile".into(), json!(u8::from(s.local)));
        // Undocumented: a server that was never tested counts as not supported.
        (s.name, with(fields, "mysql_version_is_supported", json!(u8::from(s.supported))))
    };
    data(object(known(c, db::Op::Servers)?.into_iter().map(row)))
}

/// Ours: like the documented function, without passwords and with what a person wants to know.
fn servers(c: &Ctx) -> Handled {
    let row = |s: db::KnownServer| {
        json!({
            "name": s.name, "local": u8::from(s.local), "active": u8::from(s.active), "host": s.server.host,
            "port": s.server.port, "user": s.server.user, "note": s.server.note, "version": s.version,
            "supported": u8::from(s.supported), "databases": s.databases,
        })
    };
    data(json!({ "servers": known(c, db::Op::Servers)?.into_iter().map(row).collect::<Vec<_>>() }))
}

fn validate_profile(c: &Ctx) -> Handled {
    let name = name(c)?;
    call(c, db::Op::TestServer { name: name.clone() })?;
    data(json!({ "profile_validated": name }))
}

fn activate_profile(c: &Ctx) -> Handled {
    call(c, db::Op::UseServer { name: name(c)? })?;
    // Documented as the number of a process. There is none: the change is complete already.
    data(json!({ "activation_job_started": 1 }))
}

fn monitor_activation(c: &Ctx) -> Handled {
    let db::Reply::ServerChange(last) = call(c, db::Op::ServerChange)? else { return Err(unexpected()) };
    let status = |p: db::Progress| match p {
        db::Progress::Running => "INPROGRESS",
        db::Progress::Done => "DONE",
        db::Progress::Failed => "FAILED",
    };
    let (mut now, mut before) = (Value::Null, Value::Null);
    if let Some(change) = last {
        let step = |s: &db::Step| {
            json!({ "end_time": s.ended.unwrap_or(0), "name": s.name, "start_time": s.started,
                    "status": status(s.progress) })
        };
        let mut job = json!({
            "profile_name": change.server, "start_time": change.started, "status": status(change.progress),
            "steps": change.steps.iter().map(step).collect::<Vec<_>>(),
        });
        match change.ended {
            None => now = job,
            Some(at) => {
                job["end_time"] = json!(at);
                before = job;
            }
        }
    }
    // Undocumented: what stands for no job.
    data(json!({ "job_in_progress": now, "last_job_details": before }))
}

// ---- ours: what the documentation has only as screens ----

fn processes(c: &Ctx) -> Handled {
    let db::Reply::Processes(all) = call(c, db::Op::Processes)? else { return Err(unexpected()) };
    let row = |p: db::Process| {
        json!({ "id": p.id, "user": p.user, "host": p.host, "database": p.database.unwrap_or_default(),
                "command": p.command, "seconds": p.seconds, "state": p.state.unwrap_or_default(),
                "statement": p.statement.unwrap_or_default() })
    };
    data(json!({ "processes": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn check_database(c: &Ctx) -> Handled {
    let p = c.params;
    let repair = p.flag("repair")?.unwrap_or(false);
    let op = db::Op::Check { account: p.required("user")?.into(), name: p.required("database")?.into(), repair };
    let db::Reply::Tables(all) = call(c, op)? else { return Err(unexpected()) };
    let row = |t: db::TableMessage| json!({ "table": t.table, "kind": t.kind, "text": t.text });
    data(json!({ "messages": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn unowned(c: &Ctx) -> Handled {
    let db::Reply::Unowned { databases, users } = call(c, db::Op::Unowned)? else { return Err(unexpected()) };
    data(json!({ "databases": databases, "users": users }))
}

fn adopt(c: &Ctx) -> Handled {
    let p = c.params;
    let account = p.required("user")?.into();
    let op = db::Op::Adopt { account, databases: p.list("database"), users: p.list("database_user") };
    c.done(Op::Db(op), "OK")
}

fn common_hosts(c: &Ctx) -> Handled {
    let db::Reply::Names(hosts) = call(c, db::Op::CommonHosts)? else { return Err(unexpected()) };
    data(json!({ "hosts": hosts }))
}

fn set_common_hosts(c: &Ctx) -> Handled {
    c.done(Op::Db(db::Op::SetCommonHosts { hosts: c.params.list("host") }), "OK")
}

fn optimizations(c: &Ctx) -> Handled {
    let db::Reply::Advice(all) = call(c, db::Op::Advice)? else { return Err(unexpected()) };
    let row = |a: db::Advice| json!({ "name": a.name, "reason": a.reason, "value": a.value });
    data(json!({ "payload": all.into_iter().map(row).collect::<Vec<_>>() }))
}

/// Ours: no documented function tells what `update_sql_config` can change, or the values now.
fn settings(c: &Ctx) -> Handled {
    let db::Reply::Settings(all) = call(c, db::Op::Settings)? else { return Err(unexpected()) };
    let row = |s: db::CurrentSetting| json!({ "name": s.name, "value": s.value, "changed": u8::from(s.changed) });
    data(json!({ "settings": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn update_config(c: &Ctx) -> Handled {
    let settings = serde_json::from_str(c.params.required("data")?).map_err(
        |_| "The “data” parameter must be a list of objects with “name”, “section” and “value” or “remove”.",
    )?;
    match call(c, db::Op::ChangeSettings { settings })? {
        db::Reply::SettingsChanged { in_use: true } => Ok(("OK".into(), None, None)),
        db::Reply::SettingsChanged { in_use: false } => {
            Ok(("The settings are saved. Restart the database server to use them.".into(), None, None))
        }
        _ => Err(unexpected()),
    }
}

fn set_root_password(c: &Ctx) -> Handled {
    // No program of the panel uses this password, so there is no file to update.
    let update = c.params.flag("update_config")?.unwrap_or(false);
    call(c, db::Op::SetRootPassword { password: Secret(c.params.required("password")?.into()) })?;
    let reason = if update { "OK. “update_config” had no effect: no file holds this password." } else { "OK" };
    let data = json!({ "configs_updated": 0, "password_reset": 1, "profile_updated": 0 });
    Ok((reason.into(), Some(data), None))
}

/// The documented engine names have no “mariadb”.
fn rows(engine: &str, all: Vec<(String, String)>) -> Vec<Value> {
    all.into_iter().map(|(name, owner)| json!({ "cpuser": owner, "engine": engine, "name": name })).collect()
}

/// Name and owner of each database, or of each user, in both servers.
fn everything(c: &Ctx, users: bool) -> Handled {
    let db::Reply::Everything { databases, users: people } = call(c, db::Op::Everything)? else {
        return Err(unexpected());
    };
    let Reply::Pg(pg::Reply::Everything { databases: more, users: others }) = c.call(Op::Pg(pg::Op::Everything))?
    else {
        return Err(unexpected());
    };
    let names = |d: Vec<db::Database>, u: Vec<db::DatabaseUser>| -> Vec<_> {
        if users {
            u.into_iter().map(|u| (u.name, u.owner)).collect()
        } else {
            d.into_iter().map(|d| (d.name, d.owner)).collect()
        }
    };
    let all = [rows("mysql", names(databases, people)), rows("postgresql", names(more, others))].concat();
    data(json!({ "payload": all }))
}

fn list_databases(c: &Ctx) -> Handled {
    everything(c, false)
}

fn list_database_users(c: &Ctx) -> Handled {
    everything(c, true)
}

fn rename_postgresql_database(c: &Ctx) -> Handled {
    let (account, from, to) = names(c)?;
    c.done(Op::Pg(pg::Op::RenameDatabase { account, from, to }), "OK")
}

fn rename_postgresql_user(c: &Ctx) -> Handled {
    let (account, from, to) = names(c)?;
    let password = Some(Secret(c.params.required("password")?.into()));
    c.done(Op::Pg(pg::Op::RenameUser { account, from, to, password }), "OK")
}

fn set_postgresql_password(c: &Ctx) -> Handled {
    let account = c.params.text("cpuser").map(Into::into);
    let password = Secret(c.params.required("password")?.into());
    c.done(Op::Pg(pg::Op::SetPassword { account, name: c.params.required("user")?.into(), password }), "OK")
}

fn list_databases_and_users(c: &Ctx) -> Handled {
    let user = c.params.required("user")?;
    let db::Reply::Databases(all) = call(c, db::Op::Overview { account: user.into() })? else {
        return Err(unexpected());
    };
    data(json!({
        "mysql_config": { "mysql-version": version(c, Some(user.into()))?, "prefix_length": 16, "use_db_prefix": 1 },
        "mysql_databases": object(all.into_iter().map(|d| (d.name, json!(d.users)))),
    }))
}

fn names(c: &Ctx) -> Result<(Option<String>, String, String), Stop> {
    let p = c.params;
    Ok((p.text("cpuser").map(Into::into), p.required("oldname")?.into(), p.required("newname")?.into()))
}

fn rename_database(c: &Ctx) -> Handled {
    let (account, from, to) = names(c)?;
    c.done(Op::Db(db::Op::RenameDatabase { account, from, to }), "OK")
}

fn rename_user(c: &Ctx) -> Handled {
    let (account, from, to) = names(c)?;
    c.done(Op::Db(db::Op::RenameUser { account, from, to }), "OK")
}

fn set_password(c: &Ctx) -> Handled {
    let account = c.params.text("cpuser").map(Into::into);
    let password = Secret(c.params.required("password")?.into());
    c.done(Op::Db(db::Op::SetPassword { account, name: c.params.required("user")?.into(), password }), "OK")
}
