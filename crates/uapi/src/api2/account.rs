//! API 2 functions about the account itself.

use super::{Handler, Rows, all, uapi};
use crate::{Ctx, Stop, personal};
use panelkeel_proto::personal::Notice;
use serde_json::{Map, Value, json};

pub const CUST_INFO: &[(&str, Handler)] = &[
    ("contactemails", contact),
    ("contactprefs", messages),
    ("displaycontactinfo", contact),
    ("savecontactinfo", save_messages),
];

pub const PASSWD: &[(&str, Handler)] = &[
    ("change_password", |c| {
        own(c, "user")?;
        uapi(c, "Users", "change_password", &[])?;
        let text = format!("The password of “{}” was changed.", c.user);
        Ok(vec![json!({ "passwdoutput": text, "statustxt": text, "status": 1, "applist": [{ "app": "system" }] })])
    }),
    ("set_digest_auth", |c| {
        own(c, "user")?;
        // Documented as required, also to turn it off.
        c.params.required("password")?;
        uapi(c, "Passwd", "set_digest_auth", &[])?;
        let on = c.params.flag("enabledigest")? == Some(true);
        let text = if on { "Digest sign-in is on." } else { "Digest sign-in is off." };
        Ok(vec![json!({ "reason": text, "result": 1 })])
    }),
];

pub const RESELLERS: &[(&str, Handler)] = &[("get_sub_accounts", |c| all(uapi(c, "Resellers", "list_accounts", &[])))];

fn own(c: &Ctx, name: &str) -> Result<(), Stop> {
    match c.params.required(name)? {
        user if user == c.user => Ok(()),
        _ => Err(format!("“{name}” must be the account itself.").into()),
    }
}

fn addresses(c: &Ctx) -> Result<[String; 2], Stop> {
    if c.params.text("username").is_some() {
        own(c, "username")?;
    }
    let mut all = personal::contacts(c)?.into_iter();
    Ok([all.next().unwrap_or_default(), all.next().unwrap_or_default()])
}

fn contact(c: &Ctx) -> Rows {
    let [first, second] = addresses(c)?;
    let row = |name: &str, value: &str, about: &str| json!({ "name": name, "value": value, "descp": about, "type": "string", "enabled": 1 });
    Ok(vec![
        row("email", &first, "The address where the server writes to about this account."),
        row("second_email", &second, "A second address."),
    ])
}

fn messages(c: &Ctx) -> Rows {
    let (all, problem) = personal::notices(c)?;
    if let Some(problem) = problem {
        c.warn(problem);
    }
    let row = |n: &Notice| {
        json!({
            "descp": n.about, "enabled": n.on as u8, "name": n.name, "type": "boolean", "value": (n.on as u8).to_string(),
            // Documented: a message about turning another one off belongs to that one.
            "onchangeparent": n.name.strip_suffix("_notification_disabled"),
        })
    };
    Ok(all.iter().map(row).collect())
}

/// Undocumented: a message that is not named stays as it is. The documentation gives
/// each a default of 1, which would turn on what a customer turned off.
fn save_messages(c: &Ctx) -> Rows {
    for (name, now) in ["email", "second_email"].into_iter().zip(addresses(c)?) {
        // Whoever holds a session could otherwise send the next password to themselves.
        if c.params.get(name).is_some_and(|new| new.trim() != now) {
            return Err(format!(
                "“{name}” cannot change here, because that needs the account's password. \
                 Use UAPI ContactInformation/set_email_addresses."
            )
            .into());
        }
    }
    let given = c.params.iter().filter(|(n, _)| n.starts_with("notify_"));
    let mut wanted = Map::new();
    for (name, _) in given {
        wanted.insert(name.into(), json!(c.params.flag(name)? == Some(true)));
    }
    if !wanted.is_empty() {
        uapi(c, "ContactInformation", "set_notification_preferences", &[("preferences", &json!(wanted).to_string())])?;
    }
    let rows = messages(c)?.into_iter().filter(|r| r["name"].as_str().is_some_and(|n| wanted.contains_key(n)));
    let shown = |r: &Value| if r["enabled"] == 1 { "On" } else { "Off" };
    Ok(rows
        .map(|r| json!({ "descp": r["descp"], "display_value": shown(&r), "name": r["name"], "value": r["value"] }))
        .collect())
}
