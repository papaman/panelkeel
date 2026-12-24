//! UAPI `WebDisk` and `Passwd`: logins that open a folder of the account like a drive.

use crate::{Ctx, Handled, Handler, Stop, api2, fileman, unexpected};
use panelkeel_proto::files::Work;
use panelkeel_proto::mail::NewPassword;
use panelkeel_proto::webdisk::{Login, Op, PLAIN_PORT, Reply, TLS_PORT};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_user", |c| {
        let password = NewPassword::Plain(Secret(c.params.required("password")?.into()));
        let mut row = add(c, c.params.required("user")?, c.params.required("homedir")?, password)?;
        row["enabledigest"] = json!((row["enabledigest"] == 1) as u8);
        Ok(row)
    }),
    ("delete_user", |c| {
        let destroy = c.params.flag("destroy")?.ok_or("The “destroy” parameter is missing.")?;
        delete(c, c.params.required("user")?, destroy)
    }),
    ("list_users", |c| list(c, c.params.text("regex")).map(Into::into)),
    ("set_digest_auth", |c| set_digest(c, c.params.required("login")?)),
    ("set_homedir", |c| set_dir(c, c.params.required("user")?).map(|dir| json!({ "reldir": dir }))),
    ("set_password", |c| set_password(c, c.params.required("user")?)),
    ("set_permissions", |c| set_permissions(c, c.params.required("user")?)),
];

/// For the account's own login.
pub const PASSWD: &[(&str, Handler)] = &[
    ("has_digest_auth", |c| Ok(json!({ "hasdigest": has_digest(c)? as u8 }))),
    ("set_digest_auth", |c| set_digest(c, c.user)),
];

pub(crate) const API2: &[(&str, api2::Handler)] = &[
    ("addwebdisk", |c| {
        if c.params.text("digest_auth_hash").is_some() {
            return Err("“digest_auth_hash” is not supported. Use “password” with “enabledigest=1”.".into());
        }
        let password = match (c.params.text("password"), c.params.text("password_hash")) {
            (Some(p), None) => NewPassword::Plain(Secret(p.into())),
            (None, Some(h)) => NewPassword::Hash(Secret(h.into())),
            _ => return Err("Use either “password” or “password_hash”.".into()),
        };
        Ok(vec![add(c, c.params.required("user")?, c.params.required("homedir")?, password)?])
    }),
    ("delwebdisk", |c| {
        let login = c.params.required("login")?;
        // Undocumented whether the folder goes too. It stays.
        delete(c, login, false)?;
        Ok(vec![json!({ "login": login })])
    }),
    ("hasdigest", |c| Ok(vec![json!({ "hasdigest": has_digest(c)? as u8 })])),
    ("listwebdisks", |c| list(c, c.params.text("regex"))),
    ("passwdwebdisk", |c| {
        let login = c.params.required("login")?;
        set_password(c, login)?;
        Ok(vec![json!({ "login": login })])
    }),
    ("set_digest_auth", |c| set_digest(c, c.params.required("login")?).map(|_| done())),
    ("set_homedir", |c| {
        let dir = set_dir(c, c.params.required("login")?)?;
        Ok(vec![json!({ "reason": "OK", "result": 1, "reldir": dir })])
    }),
    ("setstatus", |c| {
        let login = find(c, c.params.required("login")?)?;
        let private = c.params.flag("on")?.ok_or("The “on” parameter is missing.")?;
        let op = Op::Dir { account: c.user.into(), login: login.login, dir: login.dir, private: Some(private) };
        ask(c, op)?;
        Ok(vec![json!({ "private": private as u8 })])
    }),
    ("set_perms", |c| set_permissions(c, c.params.required("login")?).map(|_| done())),
];

fn done() -> Vec<Value> {
    vec![json!({ "reason": "OK", "result": 1 })]
}

fn ask(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::WebDisk(op))? {
        AnyReply::WebDisk(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn change(c: &Ctx, op: Op) -> Handled {
    ask(c, op).map(|_| Value::Null)
}

fn logins(c: &Ctx) -> Result<Vec<Login>, Stop> {
    match ask(c, Op::List { account: c.user.into() })? {
        Reply::Logins(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn find(c: &Ctx, login: &str) -> Result<Login, Stop> {
    let login = login.to_ascii_lowercase();
    let found = logins(c)?.into_iter().find(|l| l.login == login);
    found.ok_or_else(|| format!("There is no web disk login “{}”.", login.escape_debug()).into())
}

pub(crate) fn read_only(perms: &str) -> Result<bool, String> {
    match perms {
        "ro" => Ok(true),
        "rw" => Ok(false),
        _ => Err("The permissions must be “ro” or “rw”.".into()),
    }
}

fn perms(read_only: bool) -> &'static str {
    if read_only { "ro" } else { "rw" }
}

fn add(c: &Ctx, user: &str, dir: &str, password: NewPassword) -> Handled {
    // Documented: these go away before the name is checked.
    let user: String = user.chars().filter(|c| !matches!(c, '@' | '+') && !c.is_whitespace()).collect();
    let domain = c.params.required("domain")?.to_ascii_lowercase();
    let digest = c.params.flag("enabledigest")? == Some(true);
    let read_only = read_only(c.params.text("perms").unwrap_or("rw"))?;
    let login = format!("{user}@{domain}").to_ascii_lowercase();
    let op = Op::Add {
        account: c.user.into(),
        login: login.clone(),
        password,
        dir: dir.into(),
        read_only,
        private: c.params.flag("private")? == Some(true),
        digest,
    };
    ask(c, op)?;
    let user = login.split('@').next().unwrap_or_default();
    Ok(json!({
        "domain": domain, "enabledigest": digest as u8, "login": login, "perms": perms(read_only), "user": user,
    }))
}

fn delete(c: &Ctx, login: &str, destroy: bool) -> Handled {
    let old = find(c, login)?;
    change(c, Op::Delete { account: c.user.into(), login: old.login, destroy })?;
    if destroy && let Err(Stop::Message(why)) = fileman::work(c, Work::Delete { path: old.dir }) {
        c.warn(format!("The web disk login is gone, but its folder is not: {why}"));
    }
    Ok(Value::Null)
}

fn list(c: &Ctx, pattern: Option<&str>) -> Result<Vec<Value>, Stop> {
    // Documented: `0` is no pattern.
    let pattern = match pattern.filter(|p| *p != "0") {
        None => None,
        Some(p) => match regex::RegexBuilder::new(p).case_insensitive(true).build() {
            Ok(r) => Some(r),
            Err(_) => {
                c.metadata.borrow_mut().insert("invalid_regex".into(), json!(1));
                return Err("“regex” is not a valid regular expression.".into());
            }
        },
    };
    let row = |l: Login| {
        let (user, domain) = l.login.split_once('@').unwrap_or((&l.login, ""));
        json!({
            "domain": domain, "user": user, "login": l.login, "hasdigest": l.digest as u8,
            // Every home folder is here.
            "homedir": format!("/home/{}/{}", c.user, l.dir), "reldir": l.dir,
            "mainport": PLAIN_PORT.to_string(), "sslport": TLS_PORT.to_string(), "perms": perms(l.read_only), "private": l.private as u8,
        })
    };
    let all = logins(c)?.into_iter().filter(|l| !l.main);
    Ok(all.filter(|l| pattern.as_ref().is_none_or(|p| p.is_match(&l.login))).map(row).collect())
}

fn has_digest(c: &Ctx) -> Result<bool, Stop> {
    Ok(logins(c)?.into_iter().any(|l| l.main && l.digest))
}

/// Documented: `digestauth` wins.
fn digest_flag(c: &Ctx) -> Result<Option<bool>, String> {
    Ok(c.params.flag("digestauth")?.or(c.params.flag("enabledigest")?))
}

fn set_digest(c: &Ctx, login: &str) -> Handled {
    let on = digest_flag(c)?.ok_or("The “enabledigest” parameter is missing.")?;
    let password = if on { Some(Secret(c.params.required("password")?.into())) } else { None };
    change(c, Op::Digest { account: c.user.into(), login: login.to_ascii_lowercase(), password, on })
}

fn set_dir(c: &Ctx, login: &str) -> Result<String, Stop> {
    let login = login.to_ascii_lowercase();
    let op = Op::Dir {
        account: c.user.into(),
        login: login.clone(),
        dir: c.params.required("homedir")?.into(),
        // Documented: without it, the folder is open.
        private: Some(c.params.flag("private")? == Some(true)),
    };
    ask(c, op)?;
    Ok(find(c, &login)?.dir)
}

fn set_password(c: &Ctx, login: &str) -> Handled {
    let password = Secret(c.params.required("password")?.into());
    // Documented: without it, it is off.
    let digest = Some(c.params.flag("enabledigest")? == Some(true));
    change(c, Op::Password { account: c.user.into(), login: login.to_ascii_lowercase(), password, digest })
}

fn set_permissions(c: &Ctx, login: &str) -> Handled {
    let read_only = read_only(c.params.required("perms")?)?;
    change(c, Op::Permissions { account: c.user.into(), login: login.to_ascii_lowercase(), read_only })
}
