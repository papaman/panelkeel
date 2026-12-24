//! UAPI `Session` and `WebmailApps`: opening the webmail of a mailbox.

use crate::{Ctx, Handled, Handler, unexpected};
use panelkeel_proto::{Op, Reply, Secret, session};
use serde_json::json;

pub const SESSION: &[(&str, Handler)] = &[
    ("create_temp_user", temp_user),
    ("create_webmail_session_for_mail_user", for_mail_user),
    ("create_webmail_session_for_mail_user_check_password", for_mail_user_with_password),
    ("create_webmail_session_for_self", for_self),
];

pub const WEBMAIL_APPS: &[(&str, Handler)] = &[("list_webmail_apps", list_webmail_apps)];

/// Documented for sessions that somebody else opened, whose database tools need a user of their own.
fn temp_user(c: &Ctx) -> Handled {
    c.call(Op::Session(session::Op::WhoAmI))?;
    Err("This server makes no such users: its database tools sign in on their own, in every session.".into())
}

fn for_mail_user(c: &Ctx) -> Handled {
    open(c, address(c)?, None)
}

fn for_mail_user_with_password(c: &Ctx) -> Handled {
    let password = Secret(c.params.required("password")?.into());
    open(c, address(c)?, Some(password))
}

/// The account's own mailbox.
fn for_self(c: &Ctx) -> Handled {
    open(c, c.user.into(), None)
}

fn address(c: &Ctx) -> Result<String, crate::Stop> {
    Ok(format!("{}@{}", c.params.required("login")?, c.params.required("domain")?))
}

fn open(c: &Ctx, login: String, password: Option<Secret>) -> Handled {
    let ip = match c.params.text("remote_address") {
        None => None,
        Some(ip) => Some(ip.parse().map_err(|_| "“remote_address” must be an IP address.")?),
    };
    if c.params.text("locale").is_some() {
        c.warn("“locale” had no effect: webmail follows the browser's language.");
    }
    let Reply::ServerInfo { hostname, .. } = c.call(Op::ServerInfo)? else { return Err(unexpected()) };
    let op = session::Op::CreateMailAddress { account: Some(c.user.into()), login, password, ip, security_token: None };
    let Reply::Session(session::Reply::Session { id, security_token, .. }) = c.call(Op::Session(op))? else {
        return Err(unexpected());
    };
    // With the slash, because the documented scripts put it right behind the port.
    Ok(json!({ "hostname": hostname, "session": id.0, "token": format!("/{}", security_token.0) }))
}

fn list_webmail_apps(c: &Ctx) -> Handled {
    if c.params.text("theme").is_some() {
        c.warn("“theme” had no effect.");
    }
    let Reply::Session(session::Reply::HasWebmail(on)) = c.call(Op::Session(session::Op::HasWebmail))? else {
        return Err(unexpected());
    };
    let icon = "/static.php/skins/elastic/images/logo.svg";
    // Undocumented: what "url" builds on. Here, on the address of a webmail session.
    let app = json!({ "displayname": "Roundcube", "icon": icon, "id": "roundcube", "url": "/" });
    Ok(if on { json!([app]) } else { json!([]) })
}
