//! Server functions (API 1) for moving accounts here from another server with this panel.

use crate::backup::reason;
use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::backup::{Outcome, Skip};
use panelkeel_proto::transfer::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};
use std::str::FromStr;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("abort_transfer_session", |c| done(c, Op::Abort { id: id(c)? })),
    ("analyze_transfer_session_remote", |c| done(c, Op::Analyze { id: id(c)? })),
    ("available_transfer_modules", modules),
    ("create_remote_root_transfer_session", create),
    ("create_remote_user_transfer_session", create_for_accounts),
    ("enqueue_transfer_item", enqueue),
    ("panelkeel_transfer_fingerprint", fingerprint),
    ("panelkeel_transfer_identify", identify),
    ("panelkeel_transfer_login", sign_in),
    ("panelkeel_transfer_overview", overview),
    ("panelkeel_transfer_readdress", readdress),
    ("panelkeel_transfer_receipt", receipt),
    ("panelkeel_transfer_sessions", sessions),
    ("panelkeel_transfer_switch_dns", switch),
    ("panelkeel_transfer_undo", |c| done(c, Op::Undo { id: id(c)?, user: c.params.required("user")?.into() })),
    ("pause_transfer_session", |c| done(c, Op::Pause { id: id(c)? })),
    ("remote_basic_credential_check", check_login),
    ("retrieve_transfer_session_remote_analysis", analysis),
    ("start_transfer_session", start),
    ("transfer_module_schema", schema),
    ("validate_system_user", validate_user),
];

/// What can be moved: the published name, its published place in the order, and what this server does with it.
const MODULES: &[(&str, u32, &str)] = &[
    ("FeatureListRemoteRoot", 1000, "A feature list. One with the same name here stays as it is."),
    ("PackageRemoteRoot", 2000, "A package. One with the same name here stays as it is."),
    ("AccountRemoteRoot", 3000, "An account, with the login of an administrator of the other server."),
    ("AccountRemoteUser", 4000, "An account, with its own login."),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Transfer(op))? {
        AnyReply::Transfer(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn id(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("transfer_session_id")?.into())
}

fn number<T: FromStr>(c: &Ctx, name: &str) -> Result<Option<T>, Stop> {
    let read = |t: &str| t.parse().map_err(|_| format!("The “{name}” parameter must be a number.").into());
    c.params.text(name).map(read).transpose()
}

fn flag(c: &Ctx, name: &str) -> Result<bool, Stop> {
    Ok(c.params.flag(name)?.unwrap_or(false))
}

/// Refuses what this server does not do, instead of leaving it out.
fn refuse(c: &Ctx, names: &[(&str, &str)]) -> Result<(), Stop> {
    match names.iter().find(|(name, _)| c.params.text(name).is_some_and(|v| v != "0")) {
        Some((name, why)) => Err(format!("“{name}” is not supported. {why}").into()),
        None => Ok(()),
    }
}

// ---- sessions ----

const NO_SHELL: &str = "This server signs in to the other panel over HTTPS, with a password or an API token.";

fn login(c: &Ctx) -> Result<Login, Stop> {
    refuse(
        c,
        &[
            ("sshkey_name", NO_SHELL),
            ("sshkey_passphrase", NO_SHELL),
            ("root_escalation_method", NO_SHELL),
            ("root_password", NO_SHELL),
        ],
    )?;
    match (c.params.text("password"), c.params.text("api_token")) {
        (Some(p), None) => Ok(Login::Password(Secret(p.into()))),
        (None, Some(t)) => Ok(Login::Token(Secret(t.into()))),
        _ => Err("Give the “password” or the “api_token” of the other server.".into()),
    }
}

fn new(c: &Ctx, kind: Kind) -> Result<New, Stop> {
    let port = if kind == Kind::Server { 2087 } else { 2083 };
    Ok(New {
        kind,
        host: c.params.required("host")?.into(),
        port: number(c, "port")?.unwrap_or(port),
        user: if kind == Kind::Server { c.params.required("user")?.into() } else { String::new() },
        login: login(c)?,
        fingerprint: c.params.text("tls_fingerprint").map(Into::into),
        threads: 1,
        trusted: false,
        resellers: false,
        keep_incomplete: flag(c, "keep_incomplete")?,
    })
}

fn create(c: &Ctx) -> Handled {
    let p = c.params;
    // Undocumented: every value but “ssh”. HTTPS is the way of this panel.
    if p.required("comm_transport")? != "https" {
        return Err(format!("“comm_transport” must be “https”. {NO_SHELL}").into());
    }
    let must = |name: &str| p.required(name).map(drop);
    for name in ["compressed", "low_priority", "restore_threads", "transfer_threads", "unencrypted"] {
        must(name)?;
    }
    for name in ["copy_reseller_privs", "enable_custom_pkgacct", "unrestricted_restore", "use_backups"] {
        must(name)?;
    }
    refuse(
        c,
        &[
            ("unencrypted", "The connection is always encrypted."),
            ("use_backups", "Every account is read as it is now."),
            ("enable_custom_pkgacct", "Archives have one form."),
        ],
    )?;
    let threads = |name| number::<u32>(c, name).map(|n| n.unwrap_or(1));
    let new = New {
        // Each account is fetched and restored by the same thread.
        threads: threads("transfer_threads")?.min(threads("restore_threads")?),
        trusted: flag(c, "unrestricted_restore")?,
        resellers: flag(c, "copy_reseller_privs")?,
        ..new(c, Kind::Server)?
    };
    let many = new.threads > 3;
    let from = format!("{}:{}", new.host, new.port);
    let Reply::Id(id) = call(c, Op::Create(Box::new(new)))? else { return Err(unexpected()) };
    let mut text = reason(c, &[("compressed", "1"), ("low_priority", "1")]);
    if many {
        text += " At most 3 accounts are moved at once.";
    }
    let Reply::Overview(found) = call(c, Op::Remote { id: id.clone() })? else { return Err(unexpected()) };
    let found = format!(
        "Found {} accounts, {} packages and {} feature lists.\n",
        found.accounts.len(),
        found.packages.len(),
        found.feature_lists.len()
    );
    Ok((
        text,
        Some(json!({
            "transfer_session_id": id, "create_rawout": format!("Signed in to {from}.\n"), "analyze_rawout": found,
        })),
        None,
    ))
}

fn create_for_accounts(c: &Ctx) -> Handled {
    c.params.required("password")?;
    c.params.required("unrestricted_restore")?;
    let new = New { trusted: flag(c, "unrestricted_restore")?, ..new(c, Kind::Accounts)? };
    let Reply::Id(id) = call(c, Op::Create(Box::new(new)))? else { return Err(unexpected()) };
    let text = "OK. The login is used for the first time when an account is moved.";
    Ok((text.into(), Some(json!({ "transfer_session_id": id })), None))
}

/// Undocumented: what the two texts say.
fn check_login(c: &Ctx) -> Handled {
    call(c, Op::Try(Box::new(new(c, Kind::Server)?)))?;
    data(json!({ "response": "OK", "output": "The other server accepted the login." }))
}

fn sign_in(c: &Ctx) -> Handled {
    done(c, Op::SignIn { id: id(c)?, login: login(c)? })
}

fn start(c: &Ctx) -> Handled {
    call(c, Op::Start { id: id(c)? })?;
    // The work is done inside the panel's service, so there is no process of its own.
    data(json!({ "pid": 0 }))
}

fn session(c: &Ctx, id: &str) -> Result<Session, Stop> {
    let Reply::Sessions(mut all) = call(c, Op::Sessions { id: Some(id.into()) })? else { return Err(unexpected()) };
    all.pop().ok_or_else(unexpected)
}

/// The session that a function for both restores and transfers was asked for. Nothing if it is a restore.
pub(crate) fn asked(c: &Ctx) -> Result<Option<Session>, Stop> {
    match c.params.required("transfer_session_id")? {
        id if id.starts_with('t') => session(c, id).map(Some),
        _ => Ok(None),
    }
}

fn stage(s: Stage) -> &'static str {
    match s {
        Stage::Pending => "PENDING",
        Stage::Running => "RUNNING",
        Stage::Paused => "PAUSED",
        Stage::Completed => "COMPLETED",
        Stage::Aborted => "ABORTED",
        Stage::Failed => "FAILED",
    }
}

pub(crate) fn state(s: &Session) -> Handled {
    data(json!({ "state_name": stage(s.stage) }))
}

fn module_of(s: &Session, what: &What) -> &'static str {
    match what {
        What::FeatureList { .. } => MODULES[0].0,
        What::Package { .. } => MODULES[1].0,
        What::Account(_) if s.kind == Kind::Server => MODULES[2].0,
        What::Account(_) => MODULES[3].0,
    }
}

fn name_of(what: &What) -> &str {
    match what {
        What::FeatureList { name } | What::Package { name } => name,
        What::Account(a) => &a.user,
    }
}

/// `item-MODULE_NAME` is the documented name for the log of one item.
fn log_name(s: &Session, what: &What) -> String {
    format!("item-{}_{}", module_of(s, what), name_of(what))
}

pub(crate) fn log(c: &Ctx, s: &Session) -> Handled {
    let read = |item| match call(c, Op::Log { id: s.id.clone(), item })? {
        Reply::Log(text) => Ok(text),
        _ => Err(unexpected()),
    };
    let text = match c.params.required("logfile")? {
        "master.log" => read(None)?,
        "master.error_log" => {
            let failed = s.items.iter().filter(|i| i.step == Step::Failed);
            failed.map(|i| format!("{}: {}\n", name_of(&i.what), i.problem)).collect()
        }
        name => {
            // The last one, if an account was tried again.
            let n = s.items.iter().rposition(|i| log_name(s, &i.what) == name);
            read(Some(n.ok_or("The session has no such log.")?))?
        }
    };
    data(json!({ "log": text }))
}

// ---- what is there ----

fn numbered(names: impl Iterator<Item = String>) -> Value {
    Value::Object(names.map(|n| (n, json!(1))).collect())
}

fn analysis(c: &Ctx) -> Handled {
    let session = session(c, &id(c)?)?;
    let there = match session.kind {
        Kind::Server => match call(c, Op::Remote { id: session.id.clone() })? {
            Reply::Overview(o) => *o,
            _ => return Err(unexpected()),
        },
        // Accounts that sign in themselves say nothing about their server.
        Kind::Accounts => Overview::default(),
    };
    let AnyReply::Accounts(here) = c.call(AnyOp::ListAccounts { search: None })? else { return Err(unexpected()) };
    let AnyReply::ServerInfo { hostname, .. } = c.call(AnyOp::ServerInfo)? else { return Err(unexpected()) };
    let version = env!("CARGO_PKG_VERSION");
    let major = |v: &str| v.split('.').next().unwrap_or_default().to_owned();
    let accounts: Vec<Value> = there
        .accounts
        .iter()
        .map(|a| {
            json!({
                "user": a.user, "localuser": a.user, "domain": a.domain, "owner": a.owner, "plan": a.package,
                "ip": a.ip, "suspended": a.suspended as u8, "size": a.disk_used_mb << 20, "databases": a.databases,
            })
        })
        .collect();
    // What stands in the way of an account under its own name.
    let conflicts = there.accounts.iter().filter_map(|a| {
        let why: Vec<&str> =
            [(here.iter().any(|h| h.user == a.user), "user"), (here.iter().any(|h| h.domain == a.domain), "domain")]
                .into_iter()
                .filter_map(|(is, what)| is.then_some(what))
                .collect();
        (!why.is_empty()).then(|| (a.user.clone(), json!(why)))
    });
    let conflicts: Map<String, Value> = conflicts.collect();
    let domains: Map<String, Value> = here.iter().map(|a| (a.domain.clone(), json!(a.user))).collect();
    let modules: Map<String, Value> = MODULES.iter().map(|(n, order, _)| (n.to_string(), json!(order))).collect();
    let packages: Vec<Value> =
        there.packages.iter().map(|(p, limits)| json!({ "package": p, "featurelist": limits.feature_list })).collect();
    let nothing = || json!({ "dbs": { "MYSQL": {}, "PGSQL": {} }, "users": { "MYSQL": {}, "PGSQL": {} } });
    let answer = json!({
        "transfer_session_id": session.id,
        "config": { "shared_mysql_server": 0 },
        "items": { "accounts": accounts, "packages": packages },
        "local": {
            "available_ips": [], "dbs": nothing(), "dedicated_ips": {}, "domains": domains, "groups": {},
            "host": hostname, "major_version": major(version), "roundcube_dbtype": "sqlite",
            "users": numbered(here.iter().map(|a| a.user.clone())), "version": version,
        },
        "modules": modules,
        "options": { "skip_reseller_privs": !session.resellers as u8, "unrestricted": session.trusted as u8 },
        "remote": {
            "conflicts": conflicts, "cpversion": there.version, "dbs": nothing(), "has_disk_used": 1,
            "has_files_used": 0, "has_owners": 1, "has_package_extensions": 0, "has_xfertool": 1,
            "host": session.host, "hostname": there.hostname, "linked_nodes": [],
            "major_version": major(&there.version),
            "resellers": numbered(there.resellers.iter().map(|r| r.user.clone())),
            "roundcube_dbtype": "sqlite", "server_type": "PanelKeel", "supports_live_transfers": 0,
            "version": there.version,
        },
    });
    let text = "OK. “dbs”, “groups” and “available_ips” are always empty on this server.";
    Ok((text.into(), Some(answer), None))
}

fn modules(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    let all: Map<String, Value> = MODULES
        .iter()
        .map(|(name, order, text)| (name.to_string(), json!({ "priority": order, "summary": text })))
        .collect();
    data(json!({ "modules": all }))
}

/// The keys of an item, with what this server does with each.
fn schema(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    let module = c.params.required("module")?;
    let keys = |all: &[(&str, &str)]| -> Value {
        Value::Object(all.iter().map(|(k, t)| (k.to_string(), json!({ "name": t }))).collect())
    };
    let (keys, main) = match module {
        "FeatureListRemoteRoot" | "FeatureListsRemoteRoot" => {
            (keys(&[("featurelist", "Its name at the other server")]), vec!["featurelist"])
        }
        "PackageRemoteRoot" => (keys(&[("package", "Its name at the other server")]), vec!["package"]),
        "AccountRemoteRoot" | "AccountRemoteUser" => {
            let mut all = vec![
                ("user", "The account's name at the other server"),
                ("localuser", "Its name here"),
                ("skiphomedir", "Leave out the files and the messages"),
                ("skipacctdb", "Leave out the databases"),
            ];
            if module == "AccountRemoteRoot" {
                all.push(("skipres", "Leave out reseller privileges"));
                all.push(("reseller", "Copy reseller privileges, if the session does so"));
                all.push(("panelkeel_switch_dns", "Change the addresses in the zones at the other server"));
            }
            (keys(&all), vec!["user", "localuser"])
        }
        _ => return Err("This server has no such module.".into()),
    };
    data(json!({ "schema": { "keys": keys, "primary": [main[0]], "required": main } }))
}

fn enqueue(c: &Ctx) -> Handled {
    let p = c.params;
    let id = id(c)?;
    let named = |key: &str| p.required(key).map(str::to_owned);
    let mut text = "OK".to_owned();
    let item = match p.required("module")? {
        // The guide has both spellings.
        "FeatureListRemoteRoot" | "FeatureListsRemoteRoot" => What::FeatureList { name: named("featurelist")? },
        "PackageRemoteRoot" => What::Package { name: named("package")? },
        module @ ("AccountRemoteRoot" | "AccountRemoteUser") => {
            const NEVER: &str = "An account that exists here is never overwritten. Give another “localuser”.";
            const ADDRESS: &str = "This server has one address for all accounts.";
            const LIVE: &str = "What changes at the other server after the copy stays there.";
            refuse(
                c,
                &[
                    ("force", NEVER),
                    ("overwrite", NEVER),
                    ("overwrite_with_delete", NEVER),
                    ("skipaccount", NEVER),
                    ("live_transfer", LIVE),
                    ("xferpoint", LIVE),
                    ("shared_mysql_server", "The databases always come with the account."),
                    ("ip", ADDRESS),
                    ("customip", ADDRESS),
                    ("replaceip", ADDRESS),
                    ("copypoint", "The archive goes straight from one server to the other."),
                    ("cpmovefile", "The archive goes straight from one server to the other."),
                ],
            )?;
            let session = session(c, &id)?;
            let right = if session.kind == Kind::Server { "AccountRemoteRoot" } else { "AccountRemoteUser" };
            if module != right {
                return Err(format!("Accounts of this session need the module “{right}”.").into());
            }
            text = reason(c, &[("detected_remote_user", ""), ("mail_location", ".local"), ("skipbwdata", "1")]);
            let skip = Skip { home: flag(c, "skiphomedir")?, databases: flag(c, "skipacctdb")?, ..Skip::default() };
            let wanted = flag(c, "reseller")? && !flag(c, "skipres")?;
            if wanted && !session.resellers {
                text += " The session does not copy reseller privileges.";
            }
            What::Account(Account {
                user: named("user")?,
                local: named("localuser")?,
                skip,
                reseller: wanted && session.resellers,
                switch: flag(c, "panelkeel_switch_dns")?,
            })
        }
        "AccountLocal" | "LegacyAccountBackup" => {
            return Err("Archives on this server are restored with “start_local_cpmove_restore”.".into());
        }
        _ => return Err("This server has no such module.".into()),
    };
    call(c, Op::Enqueue { id, item })?;
    Ok((text, None, None))
}

fn validate_user(c: &Ctx) -> Handled {
    let op = Op::Name { user: c.params.required("user")?.into() };
    let Reply::Name { exists, reserved, valid } = call(c, op)? else { return Err(unexpected()) };
    // Both kinds of accounts have the same rules here.
    let good = valid && !reserved;
    data(json!({
        "exists": exists as u8, "reserved": reserved as u8, "valid_for_new": good as u8,
        "valid_for_transfer": good as u8,
    }))
}

// ---- the panel's own ----

fn identify(c: &Ctx) -> Handled {
    let op = Op::Identify { host: c.params.required("host")?.into(), port: number(c, "port")?.unwrap_or(2087) };
    let Reply::Identity { trusted, fingerprint } = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "trusted": trusted as u8, "fingerprint": fingerprint }))
}

fn fingerprint(c: &Ctx) -> Handled {
    let Reply::Fingerprint(f) = call(c, Op::Fingerprint)? else { return Err(unexpected()) };
    data(json!({ "fingerprint": f }))
}

fn step(s: Step) -> &'static str {
    match s {
        Step::Pending => "pending",
        Step::Fetching => "fetching",
        Step::Restoring => "restoring",
        Step::Checking => "checking",
        Step::Done => "done",
        Step::Failed => "failed",
        Step::Aborted => "aborted",
        Step::Undone => "undone",
    }
}

fn result(o: Outcome) -> &'static str {
    match o {
        Outcome::Restored => "restored",
        Outcome::Altered => "altered",
        Outcome::Skipped => "skipped",
        Outcome::Dangerous => "dangerous",
        Outcome::Failed => "failed",
    }
}

fn item(s: &Session, i: &Item) -> Value {
    let (local, switch) = match &i.what {
        What::Account(a) => (a.local.as_str(), a.switch),
        _ => ("", false),
    };
    let findings: Vec<Value> =
        i.findings.iter().map(|f| json!({ "module": f.module, "result": result(f.result), "text": f.text })).collect();
    json!({
        "module": module_of(s, &i.what), "name": name_of(&i.what), "localuser": local, "state": step(i.step),
        "start_time": i.started, "end_time": i.finished, "bytes": i.bytes, "expected_bytes": i.expected,
        "findings": findings, "checked": i.checked, "problem": i.problem, "log": log_name(s, &i.what),
        "exists_here": i.uid.is_some() as u8, "switch_dns": switch as u8,
        "dns_switched": i.switched.is_some() as u8,
    })
}

/// All sessions without their items, or one with everything.
fn sessions(c: &Ctx) -> Handled {
    let one = c.params.text("transfer_session_id").map(str::to_owned);
    let details = one.is_some();
    let Reply::Sessions(all) = call(c, Op::Sessions { id: one })? else { return Err(unexpected()) };
    let row = |s: &Session| {
        let count = |test: &dyn Fn(Step) -> bool| s.items.iter().filter(|i| test(i.step)).count();
        let items: Vec<Value> = s.items.iter().filter(|_| details).map(|i| item(s, i)).collect();
        json!({
            "transfer_session_id": s.id, "kind": if s.kind == Kind::Server { "server" } else { "accounts" },
            "host": s.host, "port": s.port, "user": s.user, "state": stage(s.stage), "create_time": s.created,
            "start_time": s.started, "end_time": s.finished, "threads": s.threads,
            "unrestricted": s.trusted as u8, "copy_reseller_privs": s.resellers as u8,
            "keep_incomplete": s.keep_incomplete as u8, "signed_in": s.signed_in as u8,
            "item_count": s.items.len(), "done_count": count(&|x| x == Step::Done),
            "failed_count": count(&|x| x == Step::Failed), "items": items,
        })
    };
    data(json!({ "sessions": all.iter().map(row).collect::<Vec<_>>() }))
}

fn switch(c: &Ctx) -> Handled {
    let back = flag(c, "back")?;
    done(c, Op::Switch { id: id(c)?, user: c.params.required("user")?.into(), back })
}

/// For the server that gets the accounts.
fn overview(c: &Ctx) -> Handled {
    let Reply::Overview(o) = call(c, Op::Overview)? else { return Err(unexpected()) };
    data(json!({ "overview": o }))
}

fn receipt(c: &Ctx) -> Handled {
    let op = Op::Sent { account: c.params.required("account")?.into(), id: c.params.required("id")?.into() };
    let Reply::Receipt(r) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "receipt": r }))
}

fn readdress(c: &Ctx) -> Handled {
    let address = |name: &str| -> Result<std::net::Ipv4Addr, Stop> {
        let text = c.params.required(name)?;
        text.parse().map_err(|_| format!("“{name}” must be an IPv4 address.").into())
    };
    let op =
        Op::Readdress { account: c.params.required("account")?.into(), from: address("from")?, to: address("to")? };
    let Reply::Readdressed(zones) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "zones": zones }))
}
