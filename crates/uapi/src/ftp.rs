//! `Ftp`: logins for file programs, each in a folder of the account.

use crate::{Ctx, Handled, Handler, Stop, api2, fileman, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::files::{Content, Reply as FilesReply, Work};
use panelkeel_proto::ftp::{Login, Op, Reply, State};
use panelkeel_proto::mail::NewPassword;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_ftp", |c| add(c, None)),
    ("allows_anonymous_ftp", |c| Ok(json!({ "allows": visitors(c, None)? as u8 }))),
    ("allows_anonymous_ftp_incoming", |_| Ok(json!({ "allows": 0 }))),
    ("delete_ftp", delete),
    ("ftp_exists", |c| {
        let login = login(c, "user")?;
        find(c, &login).map(|_| Value::Null)
    }),
    ("get_ftp_daemon_info", |c| {
        let (running, _) = server(c)?;
        Ok(json!({ "enabled": running as u8, "name": NAME, "supports": { "login_without_domain": 0, "quota": 1 } }))
    }),
    ("get_port", |c| Ok(json!({ "port": server(c)?.1 }))),
    ("get_quota", |c| {
        let login = login(c, "account")?;
        Ok(match find(c, &login)?.quota_mb {
            0 => json!("unlimited"),
            mb => json!(mb.to_string()),
        })
    }),
    ("get_welcome_message", |c| match fileman::work(c, Work::Read { dir: "/".into(), file: BANNER.into() }) {
        Ok(FilesReply::Content { content, .. }) => Ok(json!(String::from_utf8_lossy(&content.0))),
        Ok(_) => Err(unexpected()),
        // Nobody wrote one yet.
        Err(Stop::Message(_)) => Ok(json!("")),
        Err(e) => Err(e),
    }),
    ("kill_session", |c| {
        let login = c.params.text("login").filter(|l| *l != "all").map(str::to_owned);
        match ask(c, Op::End { account: c.user.into(), login })? {
            Reply::Ended(0) => c.warn("There was no such session."),
            Reply::Ended(_) => {}
            _ => return Err(unexpected()),
        }
        Ok(Value::Null)
    }),
    ("list_ftp", |c| {
        let row = |l: Login| json!({ "homedir": path(c, &l.dir), "type": kind(&l), "user": short(&l.login) });
        Ok(chosen(c)?.into_iter().map(row).collect())
    }),
    ("list_ftp_with_disk", |c| Ok(with_disk(c)?.into())),
    ("list_sessions", |c| Ok(sessions(c)?.into())),
    ("passwd", |c| {
        let password = Secret(c.params.required("pass")?.into());
        change(c, Op::Password { account: c.user.into(), login: login(c, "user")?, password })
    }),
    ("server_name", |c| Ok(json!(if server(c)?.0 { NAME } else { "disabled" }))),
    ("set_anonymous_ftp", |c| {
        // Undocumented: without “set”, nothing changes.
        let set = c.params.flag("set")?;
        if set == Some(true) {
            fileman::work(c, Work::Prepare { dir: PUBLIC.into(), count: false })?;
        }
        visitors(c, set).map(|_| Value::Null)
    }),
    ("set_anonymous_ftp_incoming", |c| match c.params.flag("set")? {
        Some(true) => Err("Visitors without a password cannot upload files on this server.".into()),
        _ => Ok(Value::Null),
    }),
    ("set_homedir", |c| {
        let login = login(c, "user")?;
        let old = find(c, &login)?;
        // Documented: without one it is a folder with the name of the login.
        let dir = c.params.text("homedir").unwrap_or(&login).to_owned();
        change(c, Op::Dir { account: c.user.into(), login: login.clone(), dir })?;
        let now = find(c, &login)?;
        prepare(c, &now).inspect_err(|_| {
            let _ = ask(c, Op::Dir { account: c.user.into(), login: login.clone(), dir: old.dir.clone() });
        })?;
        Ok(Value::Null)
    }),
    ("set_quota", |c| {
        let none = c.params.flag("kill")? == Some(true);
        let quota_mb = if none { 0 } else { number(c.params, "quota")? };
        set_quota(c, quota_mb)
    }),
    ("set_welcome_message", |c| {
        let message = c.params.get("message").ok_or("The “message” parameter is missing.")?;
        // The server shows no more.
        if message.len() > 3000 {
            return Err("The message can have 3000 bytes at most.".into());
        }
        let content = Content(message.into());
        fileman::work(c, Work::Save { dir: "/".into(), file: BANNER.into(), content })?;
        Ok(Value::Null)
    }),
];

pub(crate) const API2: &[(&str, api2::Handler)] = &[
    // Documented: here, the home folder is what a caller gets who names none.
    ("addftp", |c| done(add(c, Some("/")))),
    ("delftp", |c| done(delete(c))),
    ("listftp", |c| {
        let row = |l: Login| json!({ "homedir": path(c, &l.dir), "type": kind(&l), "user": short(&l.login) });
        Ok(logins(c)?.into_iter().map(row).collect())
    }),
    ("listftpsessions", |c| {
        Ok(sessions(c)?
            .into_iter()
            .map(|mut s| {
                s["pid"] = json!(s["pid"].to_string());
                s
            })
            .collect())
    }),
    ("listftpwithdisk", |c| {
        let web = c.params.text("dirhtml");
        let numbers = |mut row: Value| {
            for name in ["_diskquota", "_diskused", "diskused", "diskquota"] {
                if let Some(n) = row[name].as_str().and_then(|n| n.parse::<f64>().ok()) {
                    row[name] = json!(n);
                }
            }
            row["htmldir"] =
                web.map_or(Value::Null, |w| json!(format!("{w}{}", row["dir"].as_str().unwrap_or_default())));
            row
        };
        Ok(with_disk(c)?.into_iter().map(numbers).collect())
    }),
    ("passwd", |c| {
        let password = Secret(c.params.required("pass")?.into());
        done(change(c, Op::Password { account: c.user.into(), login: login(c, "user")?, password }))
    }),
    ("setquota", |c| {
        c.params.required("quota")?;
        done(set_quota(c, number(c.params, "quota")?))
    }),
];

const NAME: &str = "pure-ftpd";
/// What visitors without a password see.
const PUBLIC: &str = "public_ftp";
/// The server shows this file of the folder in which a session begins.
const BANNER: &str = ".banner";

/// Documented: a row that says how it went.
fn done(what: Handled) -> api2::Rows {
    match what {
        Ok(_) => Ok(vec![json!({ "reason": "OK", "result": 1 })]),
        Err(e) => Err(e),
    }
}

fn ask(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Ftp(op))? {
        AnyReply::Ftp(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn change(c: &Ctx, op: Op) -> Handled {
    ask(c, op).map(|_| Value::Null)
}

pub(crate) fn server(c: &Ctx) -> Result<(bool, u16), Stop> {
    match ask(c, Op::Server)? {
        Reply::Server { running, port } => Ok((running, port)),
        _ => Err(unexpected()),
    }
}

pub(crate) fn logins(c: &Ctx) -> Result<Vec<Login>, Stop> {
    match ask(c, Op::List { account: c.user.into() })? {
        Reply::Logins(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn find(c: &Ctx, login: &str) -> Result<Login, Stop> {
    let found = logins(c)?.into_iter().find(|l| l.login == login);
    found.ok_or_else(|| format!("There is no FTP account “{login}”.").into())
}

/// `name@domain`. A name that has a domain already is taken as it is.
fn login(c: &Ctx, parameter: &str) -> Result<String, Stop> {
    let user = c.params.required(parameter)?;
    if user.contains('@') {
        return Ok(user.into());
    }
    let domain = match c.params.text("domain") {
        Some(domain) => domain.to_ascii_lowercase(),
        None => crate::domains::account(c)?.websites.first().ok_or_else(unexpected)?.domain.clone(),
    };
    Ok(format!("{user}@{domain}"))
}

fn number(p: &Params, name: &str) -> Result<u64, String> {
    match p.text(name) {
        None | Some("unlimited") => Ok(0),
        Some(n) => n.parse().map_err(|_| format!("“{name}” must be a whole number of megabytes, or 0 for no limit.")),
    }
}

fn add(c: &Ctx, default_dir: Option<&str>) -> Handled {
    // Documented: dots go, unless the caller wants them.
    let strip = c.params.flag("disallowdot")? != Some(false) && default_dir.is_none();
    let login = login(c, "user")?;
    let (name, domain) = login.split_once('@').ok_or_else(unexpected)?;
    let name = if strip { name.replace('.', "") } else { name.into() };
    let login = format!("{name}@{domain}");
    let password = match (c.params.get("pass"), c.params.text("pass_hash")) {
        (Some(_), Some(_)) => return Err("Use either “pass” or “pass_hash”, not both.".into()),
        (Some(p), None) => NewPassword::Plain(Secret(p.into())),
        (None, Some(h)) => NewPassword::Hash(Secret(h.into())),
        (None, None) => return Err("The “pass” parameter is missing.".into()),
    };
    let dir = c.params.text("homedir").or(default_dir).unwrap_or(&name).to_owned();
    let quota_mb = number(c.params, "quota")?;
    change(c, Op::Add { account: c.user.into(), login: login.clone(), password, dir, quota_mb })?;
    let now = find(c, &login)?;
    prepare(c, &now).inspect_err(|_| {
        let _ = ask(c, Op::Delete { account: c.user.into(), login: login.clone(), destroy: false });
    })?;
    Ok(Value::Null)
}

/// Makes the folder, and counts what is in it for the limit.
fn prepare(c: &Ctx, l: &Login) -> Result<(), Stop> {
    fileman::work(c, Work::Prepare { dir: l.dir.clone(), count: l.quota_mb > 0 }).map(|_| ())
}

fn set_quota(c: &Ctx, quota_mb: u64) -> Handled {
    let login = login(c, "user")?;
    change(c, Op::Quota { account: c.user.into(), login: login.clone(), quota_mb })?;
    prepare(c, &find(c, &login)?)?;
    Ok(Value::Null)
}

fn delete(c: &Ctx) -> Handled {
    let login = login(c, "user")?;
    let destroy = c.params.flag("destroy")? == Some(true);
    let old = find(c, &login)?;
    change(c, Op::Delete { account: c.user.into(), login, destroy })?;
    if destroy && let Err(Stop::Message(why)) = fileman::work(c, Work::Delete { path: old.dir }) {
        c.warn(format!("The FTP account is gone, but its folder is not: {why}"));
    }
    Ok(Value::Null)
}

fn visitors(c: &Ctx, set: Option<bool>) -> Result<bool, Stop> {
    match ask(c, Op::Visitors { account: c.user.into(), set })? {
        Reply::Visitors(open) => Ok(open),
        _ => Err(unexpected()),
    }
}

fn kind(l: &Login) -> &'static str {
    if l.main { "main" } else { "sub" }
}

fn short(login: &str) -> &str {
    login.split('@').next().unwrap_or(login)
}

fn path(c: &Ctx, dir: &str) -> String {
    // Every home folder is here.
    if dir.is_empty() { format!("/home/{}", c.user) } else { format!("/home/{}/{dir}", c.user) }
}

/// Leaves out what `include_acct_types` and `skip_acct_types` say.
fn chosen(c: &Ctx) -> Result<Vec<Login>, Stop> {
    let types = |name: &str| -> Result<Option<Vec<&str>>, Stop> {
        let Some(text) = c.params.text(name) else { return Ok(None) };
        let all: Vec<_> = text.split('|').collect();
        match all.iter().find(|t| !["anonymous", "logaccess", "main", "sub"].contains(t)) {
            Some(bad) => Err(format!("“{bad}” is not a type of FTP account.").into()),
            None => Ok(Some(all)),
        }
    };
    let (only, not) = (types("include_acct_types")?, types("skip_acct_types")?.unwrap_or_default());
    let mut all = logins(c)?;
    all.retain(|l| only.as_ref().is_none_or(|o| o.contains(&kind(l))) && !not.contains(&kind(l)));
    Ok(all)
}

fn with_disk(c: &Ctx) -> Result<Vec<Value>, Stop> {
    let all = chosen(c)?;
    let dirs = all.iter().filter(|l| !l.main).map(|l| l.dir.clone()).collect::<Vec<_>>();
    let mut sizes = match dirs.is_empty() {
        true => vec![],
        false => match fileman::work(c, Work::Measure { dirs })? {
            FilesReply::Sizes(sizes) => sizes,
            _ => return Err(unexpected()),
        },
    }
    .into_iter();
    let mut rows = vec![];
    for l in all {
        let (bytes, quota_mb) = match l.main {
            true => {
                let (bytes, _, limit) = crate::quota::usage(c)?;
                (bytes, limit)
            }
            // A folder that is gone holds nothing.
            false => (sizes.next().flatten().map_or(0, |(bytes, _)| bytes), l.quota_mb),
        };
        let used = bytes as f64 / 1048576.0;
        let percent = if quota_mb == 0 { 0 } else { (used / quota_mb as f64 * 100.0) as u64 };
        rows.push(json!({
            "accttype": kind(&l), "deleteable": !l.main as u8, "dir": path(c, &l.dir), "reldir": l.dir, "htmldir": null,
            "login": short(&l.login), "serverlogin": l.login,
            "_diskused": format!("{used:.2}"), "diskused": format!("{used:.2}"),
            "humandiskused": format!("{} MB", used.round()),
            "_diskquota": format!("{quota_mb}.00"),
            "diskquota": if quota_mb == 0 { "unlimited".into() } else { format!("{quota_mb}.00") },
            "humandiskquota": if quota_mb == 0 { "None".into() } else { format!("{quota_mb} MB") },
            "diskusedpercent": percent, "diskusedpercent20": (percent + 10) / 20 * 20,
        }));
    }
    Ok(rows)
}

fn sessions(c: &Ctx) -> Result<Vec<Value>, Stop> {
    let Reply::Sessions(all) = ask(c, Op::Sessions { account: c.user.into() })? else { return Err(unexpected()) };
    let row = |s: panelkeel_proto::ftp::Session| {
        let status = match s.state {
            State::Idle => "IDLE",
            State::Download => "DL",
            State::Upload => "UL",
        };
        let since = chrono::DateTime::from_timestamp(s.since, 0).unwrap_or_default().with_timezone(&chrono::Local);
        json!({
            "cmdline": format!("{NAME} ({status})"), "file": s.file, "host": s.from,
            "login": since.format("%a %b %e %H:%M:%S %Y").to_string(), "pid": s.pid, "status": status, "user": s.login,
        })
    };
    Ok(all.into_iter().map(row).collect())
}
