//! What customers decide for themselves, and what the panel tells them: UAPI
//! `ContactInformation`, `News`, `Locale`, `LastLogin`, `CacheBuster`,
//! `Personalization`, `UserData` and `Themes`.

use crate::fileman::work;
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::files::{Reply as Files, Work, tools};
use panelkeel_proto::personal::{LANGUAGES, NewsKind, Notice, Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const ONLY_MAIL: &str = "This server sends its messages by mail only, so it keeps no access token of another service.";
pub const PUSH: &[(&str, Handler)] = &[("send_test_message", |c| {
    c.params.required("access_token")?;
    Err(ONLY_MAIL.into())
})];
pub const CONTACT_INFORMATION: &[(&str, Handler)] = &[
    ("get_pushbullet_access_token", |_| Ok(json!(""))),
    ("set_pushbullet_access_token", |c| {
        c.params.required("pushbullet_access_token")?;
        Err(ONLY_MAIL.into())
    }),
    ("get_notification_preferences", list_notices),
    ("set_email_addresses", |c| {
        let new = texts(c, "address")?;
        if new.is_empty() {
            return Err("The “address” parameter is required.".into());
        }
        set_addresses(c, new)
    }),
    ("set_notification_preferences", set_notices),
    ("unset_email_addresses", |c| set_addresses(c, vec![])),
];
pub const CONTACT_US: &[(&str, Handler)] = &[
    // Customers have no form for messages to their provider here.
    ("is_enabled", |_| Ok(json!({ "enabled": 0 }))),
];
pub const NEWS: &[(&str, Handler)] = &[
    ("does_news_exist", |c| {
        let kinds = [NewsKind::Everyone, NewsKind::OfResellers, NewsKind::Owner];
        for kind in kinds {
            if has_text(&news(c, kind)?) {
                return Ok(json!([1]));
            }
        }
        // Documented, instead of 0.
        Ok(json!([""]))
    }),
    ("does_news_type_exist", |c| Ok(json!([has_text(&news(c, news_kind(c)?)?) as u8]))),
    ("get_news", |c| Ok(news(c, news_kind(c)?)?.into_iter().collect())),
];
pub const NOTIFICATIONS: &[(&str, Handler)] = &[
    // Messages go by email. None wait here to be read.
    ("get_notifications_count", |_| Ok(json!(0))),
];
pub const LAST_LOGIN: &[(&str, Handler)] = &[("get_last_or_current_logged_in_ip", last_address)];
pub const LOCALE: &[(&str, Handler)] = &[
    ("get_attributes", attributes),
    ("list_locales", |_| Ok(LANGUAGES.iter().map(language).collect())),
    ("set_locale", set_language),
];
pub const CACHE_BUSTER: &[(&str, Handler)] = &[("read", |c| cache_id(c, false)), ("update", |c| cache_id(c, true))];
pub const PERSONALIZATION: &[(&str, Handler)] = &[("get", values), ("set", set_values)];
pub const USER_DATA: &[(&str, Handler)] = &[("get_scoped_userdata", scoped), ("set_scoped_userdata", set_scoped)];
pub const THEMES: &[(&str, Handler)] = &[
    ("get_default_theme", |_| Ok(json!(THEME))),
    ("get_theme_base", |_| Ok(json!(THEME))),
    ("list", |c| {
        // Mailboxes have no themes of their own.
        c.params.flag("show_mail_themes")?;
        Ok(json!([THEME]))
    }),
    ("update", |c| match c.params.required("theme")? {
        THEME => Ok(Value::Null),
        other => Err(format!("There is no theme “{}”. The only one is “{THEME}”.", other.escape_debug()).into()),
    }),
];

/// The name that other tools expect. The screens are our own.
pub const THEME: &str = "jupiter";

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Personal(op))? {
        AnyReply::Personal(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

/// A list, as one parameter for each value or as one JSON array.
pub fn texts(c: &Ctx, name: &str) -> Result<Vec<String>, Stop> {
    let all = c.params.list(name);
    match all.as_slice() {
        [one] if one.starts_with('[') => {
            serde_json::from_str(one).map_err(|_| format!("“{name}” must be a list of texts.").into())
        }
        _ => Ok(all),
    }
}

/// A JSON object of plain values. As this is what screens and plugins store, a number is stored as its text.
fn object(c: &Ctx, name: &str) -> Result<BTreeMap<String, String>, Stop> {
    let wrong = || format!("“{name}” must be a JSON object of texts.");
    let all: Map<String, Value> = serde_json::from_str(c.params.required(name)?).map_err(|_| wrong())?;
    let plain = |(key, value): (String, Value)| match value {
        Value::String(s) => Ok((key, s)),
        Value::Number(n) => Ok((key, n.to_string())),
        Value::Bool(b) => Ok((key, u8::from(b).to_string())),
        Value::Null => Ok((key, String::new())),
        Value::Array(_) | Value::Object(_) => Err(wrong().into()),
    };
    all.into_iter().map(plain).collect()
}

// ---- addresses and messages ----

pub(crate) fn contacts(c: &Ctx) -> Result<Vec<String>, Stop> {
    match call(c, Op::Contacts { account: c.user.into() })? {
        Reply::Contacts(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// The messages, and why none can go out now, if that is so.
pub(crate) fn notices(c: &Ctx) -> Result<(Vec<Notice>, Option<String>), Stop> {
    match call(c, Op::Notices { account: c.user.into() })? {
        Reply::Notices { all, problem } => Ok((all, problem)),
        _ => Err(unexpected()),
    }
}

fn list_notices(c: &Ctx) -> Handled {
    let (all, problem) = notices(c)?;
    if let Some(problem) = problem {
        c.warn(problem);
    }
    Ok(all.iter().map(notice).collect())
}

fn notice(n: &Notice) -> Value {
    json!({ "name": n.name, "descp": n.about, "enabled": n.on as u8 })
}

fn set_addresses(c: &Ctx, new: Vec<String>) -> Handled {
    let password = Secret(c.params.required("password")?.into());
    let op = Op::SetContacts { account: c.user.into(), password, old: texts(c, "old_address")?, new };
    call(c, op)?;
    Ok(Value::Null)
}

fn set_notices(c: &Ctx) -> Handled {
    let mut changes = BTreeMap::new();
    for (name, value) in object(c, "preferences")? {
        let on = match value.as_str() {
            "1" => true,
            "0" => false,
            _ => return Err(format!("“{}” must be 1 or 0.", name.escape_debug()).into()),
        };
        changes.insert(name, on);
    }
    call(c, Op::SetNotices { account: c.user.into(), changes })?;
    list_notices(c)
}

fn news_kind(c: &Ctx) -> Result<NewsKind, Stop> {
    match c.params.required("type")? {
        "global" => Ok(NewsKind::Everyone),
        "resold" => Ok(NewsKind::OfResellers),
        "cpanel" => Ok(NewsKind::Owner),
        _ => Err("“type” must be global, resold or cpanel.".into()),
    }
}

fn news(c: &Ctx, kind: NewsKind) -> Result<Option<String>, Stop> {
    match call(c, Op::News { account: c.user.into(), kind })? {
        Reply::News(text) => Ok(text),
        _ => Err(unexpected()),
    }
}

fn has_text(news: &Option<String>) -> bool {
    news.as_ref().is_some_and(|n| !n.trim().is_empty())
}

fn last_address(c: &Ctx) -> Handled {
    match call(c, Op::LastSignIn { account: c.user.into() })? {
        Reply::Address(at) => Ok(at.map(|a| a.to_string()).into_iter().collect()),
        _ => Err(unexpected()),
    }
}

// ---- language ----

fn language((id, own, english): &(&str, &str, &str)) -> Value {
    json!({ "locale": id, "name": english, "local_name": own, "direction": "ltr" })
}

fn attributes(c: &Ctx) -> Handled {
    let wanted = crate::account::account(c)?.0.limits.language;
    let (id, _, name) = LANGUAGES.iter().find(|(id, ..)| *id == wanted).unwrap_or(&LANGUAGES[0]);
    Ok(json!({ "locale": id, "name": name, "direction": "ltr", "encoding": "utf-8" }))
}

fn set_language(c: &Ctx) -> Handled {
    let language = c.params.required("locale")?.into();
    call(c, Op::SetLanguage { account: c.user.into(), language })?;
    Ok(Value::Null)
}

fn cache_id(c: &Ctx, renew: bool) -> Handled {
    match call(c, Op::CacheId { account: c.user.into(), renew })? {
        Reply::CacheId(id) => Ok(json!({ "cache_id": id })),
        _ => Err(unexpected()),
    }
}

// ---- values that screens and plugins keep ----

fn stored(c: &Ctx, what: tools::Work) -> Result<BTreeMap<String, String>, Stop> {
    match work(c, Work::Tool(what))? {
        Files::Tool(tools::Reply::Values(all)) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn values(c: &Ctx) -> Handled {
    let names = texts(c, "names")?;
    if names.is_empty() {
        return Err("The “names” parameter is required.".into());
    }
    let found = stored(c, tools::Work::Values { names: names.clone() })?;
    let row = |n: String| {
        // Documented: null for a key that has no value.
        let value = found.get(&n);
        (n, json!({ "reason": "OK", "success": 1, "value": value }))
    };
    Ok(json!({ "personalization": names.into_iter().map(row).collect::<Map<_, _>>() }))
}

fn set_values(c: &Ctx) -> Handled {
    let values = object(c, "personalization")?;
    work(c, Work::Tool(tools::Work::SetValues { values: values.clone() }))?;
    let row = |(k, v): (String, String)| (k, json!({ "reason": "OK", "success": 1, "value": v }));
    Ok(json!({ "personalization": values.into_iter().map(row).collect::<Map<_, _>>() }))
}

fn scoped(c: &Ctx) -> Handled {
    Ok(json!(stored(c, tools::Work::Scope { scope: c.params.required("scope")?.into() })?))
}

fn set_scoped(c: &Ctx) -> Handled {
    let p = c.params;
    let values = match (p.text("json"), p.text("key")) {
        (Some(_), None) if p.get("value").is_none() => object(c, "json")?,
        (Some(_), _) => return Err("“json” cannot be used together with “key” or “value”.".into()),
        (None, Some(key)) => {
            let value = p.get("value").ok_or("The “value” parameter is required.")?;
            BTreeMap::from([(key.to_owned(), value.to_owned())])
        }
        (None, None) => return Err("Give “json”, or “key” and “value”.".into()),
    };
    let scope = p.required("scope")?.to_owned();
    Ok(json!(stored(c, tools::Work::SetScope { scope, values })?))
}
