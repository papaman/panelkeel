//! UAPI `BoxTrapper`.

use crate::protection::call;
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::protection::{Op, Reply};
use panelkeel_proto::verify::{self, Action, List, Processed, Settings, TEMPLATES, Template, Work};
use regex::RegexBuilder;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub const WAITING: &[(&str, Handler)] = &[
    ("blacklist_messages", |c| process(c, vec![Action::Blacklist])),
    ("delete_messages", |c| like(c, Action::Delete, Action::DeleteAll)),
    ("deliver_messages", |c| like(c, Action::Deliver, Action::DeliverAll)),
    ("get_allowlist", |c| lines(c, Work::List(List::Allow))),
    ("get_blocklist", |c| lines(c, Work::List(List::Block))),
    ("get_configuration", configuration),
    ("get_email_template", template_text),
    ("get_forwarders", |c| lines(c, Work::Forwarders)),
    ("get_ignorelist", |c| lines(c, Work::List(List::Ignore))),
    ("get_log", log),
    ("get_message", message),
    ("get_status", |c| {
        let name = c.params.required("email")?;
        let found = accounts(c)?.into_iter().find(|(a, _)| a.eq_ignore_ascii_case(name));
        found.map(|(_, on)| json!(on as u8)).ok_or_else(|| "There is no such mailbox.".into())
    }),
    ("ignore_messages", |c| process(c, vec![Action::Ignore])),
    ("list_accounts", |c| {
        Ok(matching(c)?.into_iter().map(|(a, on)| json!({ "account": a, "enabled": on as u8 })).collect())
    }),
    ("list_email_templates", |_| Ok(json!(TEMPLATES))),
    ("list_queued_messages", queue),
    ("process_messages", |c| {
        let actions = c.params.list("action");
        process(c, actions.iter().map(|a| known("action", a)).collect::<Result<_, _>>()?)
    }),
    ("reset_email_template", |c| done(c, Work::SetTemplate(template(c)?, None))),
    ("save_configuration", save),
    ("save_email_template", |c| done(c, Work::SetTemplate(template(c)?, Some(c.params.required("contents")?.into())))),
    ("set_allowlist", |c| set_list(c, List::Allow)),
    ("set_blocklist", |c| set_list(c, List::Block)),
    ("set_forwarders", |c| {
        // Undocumented: its text says “adds”, its name and its screen that these take the place of the old ones.
        done(c, Work::SetForwarders(values(c, "forwarder")?))
    }),
    ("set_ignorelist", |c| set_list(c, List::Ignore)),
    ("set_status", |c| {
        let on = c.params.flag("enabled")?.ok_or("The “enabled” parameter is required.")?;
        let address = c.params.required("email")?.into();
        call(c, Op::SetWaiting { account: c.user.into(), address, on }).map(|_| Value::Null)
    }),
    ("whitelist_messages", |c| process(c, vec![Action::Whitelist])),
];

pub(crate) const API2: &[(&str, crate::api2::Handler)] = &[("accountmanagelist", |c| {
    if c.params.text("Input").is_some() {
        c.warn("“Input” had no effect: it is not documented.");
    }
    let row = |(n, (account, on)): (usize, (String, bool))| {
        json!({
            "accounturi": account.replace('%', "%25").replace('+', "%2B").replace('@', "%40"), "account": account,
            "status": if on { "enabled" } else { "disabled" }, "enabled": on as u8,
            // Documented as the name of a style for every other row.
            "bg": if n % 2 == 0 { "even" } else { "odd" },
        })
    };
    Ok(matching(c)?.into_iter().enumerate().map(row).collect())
})];

fn known<T: DeserializeOwned>(parameter: &str, value: &str) -> Result<T, Stop> {
    serde_json::from_value(value.into())
        .map_err(|_| format!("“{}” is not a value for “{parameter}”.", value.escape_debug()).into())
}

fn ask(c: &Ctx, work: Work) -> Result<verify::Reply, Stop> {
    let address = c.params.required("email")?.into();
    match call(c, Op::Waiting { account: c.user.into(), address, work })? {
        Reply::Waiting(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, work: Work) -> Handled {
    ask(c, work).map(|_| Value::Null)
}

fn lines(c: &Ctx, work: Work) -> Handled {
    match ask(c, work)? {
        verify::Reply::Lines(lines) => Ok(json!(lines)),
        _ => Err(unexpected()),
    }
}

/// The parameter must be there, but an empty one empties the list.
fn values(c: &Ctx, key: &str) -> Result<Vec<String>, Stop> {
    let all = c.params.list(key);
    let there = |k: &str| k.strip_prefix(key).is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
    if !c.params.keys().any(there) {
        return Err(format!("The “{key}” parameter is required. Leave it empty for an empty list.").into());
    }
    Ok(all)
}

fn set_list(c: &Ctx, list: List) -> Handled {
    done(c, Work::SetList(list, values(c, "rules")?))
}

fn template(c: &Ctx) -> Result<Template, Stop> {
    known("template", c.params.required("template")?)
}

fn template_text(c: &Ctx) -> Handled {
    match ask(c, Work::Template(template(c)?))? {
        verify::Reply::Text(text) => Ok(json!(text)),
        _ => Err(unexpected()),
    }
}

fn accounts(c: &Ctx) -> Result<Vec<(String, bool)>, Stop> {
    match call(c, Op::WaitingBoxes { account: c.user.into() })? {
        Reply::WaitingBoxes(mut all) => {
            all.sort();
            Ok(all)
        }
        _ => Err(unexpected()),
    }
}

/// Those that the parameter `regex` leaves.
pub(crate) fn matching(c: &Ctx) -> Result<Vec<(String, bool)>, Stop> {
    let mut all = accounts(c)?;
    if let Some(wanted) = c.params.text("regex").filter(|r| *r != "0") {
        let wanted = RegexBuilder::new(wanted).case_insensitive(true).size_limit(1 << 20).build();
        let wanted = wanted.map_err(|_| "The “regex” parameter is not a pattern that this server can use.")?;
        all.retain(|(a, _)| wanted.is_match(a));
    }
    Ok(all)
}

fn settings(c: &Ctx) -> Result<Settings, Stop> {
    match ask(c, Work::Settings)? {
        verify::Reply::Settings(s) => Ok(s),
        _ => Err(unexpected()),
    }
}

fn configuration(c: &Ctx) -> Handled {
    let s = settings(c)?;
    Ok(json!({
        "enable_auto_whitelist": s.allow_recipients as u8, "from_addresses": s.from_addresses.join(","),
        "from_name": s.from_name, "queue_days": s.queue_days, "spam_score": s.spam_score,
        "whitelist_by_association": s.allow_associates as u8,
    }))
}

fn save(c: &Ctx) -> Handled {
    let old = settings(c)?;
    let flag = |key: &str| c.params.flag(key)?.ok_or(format!("The “{key}” parameter is required."));
    let from = c.params.required("from_addresses")?.split(',').map(|a| a.trim().to_ascii_lowercase());
    let new = Settings {
        from_addresses: from.filter(|a| !a.is_empty()).collect(),
        // Undocumented for this one. The other parameter that can be left out keeps its value.
        from_name: c.params.get("from_name").map_or(old.from_name, |n| n.trim().into()),
        queue_days: c.params.required("queue_days")?.parse().map_err(|_| "“queue_days” must be a whole number.")?,
        spam_score: match c.params.text("spam_score") {
            Some(s) => s.parse().map_err(|_| "“spam_score” must be a number.")?,
            None => old.spam_score,
        },
        allow_recipients: flag("enable_auto_whitelist")?,
        allow_associates: flag("whitelist_by_association")?,
    };
    done(c, Work::Save(new))
}

fn date(c: &Ctx) -> Result<Option<i64>, Stop> {
    let date = c.params.text("date").map(|d| d.parse::<i64>()).transpose();
    date.map_err(|_| "“date” must be the seconds since 1970.".into())
}

fn log(c: &Ctx) -> Handled {
    match ask(c, Work::Log(date(c)?))? {
        verify::Reply::Log { date, path, lines } => Ok(json!({ "date": date, "path": path, "lines": lines })),
        _ => Err(unexpected()),
    }
}

fn message(c: &Ctx) -> Handled {
    let file = c.params.required("queuefile")?;
    match ask(c, Work::Message(file.into()))? {
        verify::Reply::Text(text) => {
            // The second name is undocumented beside the first, without a word on what it holds.
            Ok(json!({ "queuefile": file, "content": text, "contents": text }))
        }
        _ => Err(unexpected()),
    }
}

fn queue(c: &Ctx) -> Handled {
    let verify::Reply::Queue(all) = ask(c, Work::Queue(date(c)?))? else { return Err(unexpected()) };
    let row =
        |w: &verify::Waiting| json!({ "from": w.from, "queuefile": w.file, "subject": w.subject, "time": w.time });
    Ok(all.iter().map(row).collect())
}

fn like(c: &Ctx, one: Action, all: Action) -> Handled {
    process(c, vec![if c.params.flag("all_like")? == Some(true) { all } else { one }])
}

fn process(c: &Ctx, actions: Vec<Action>) -> Handled {
    let files = c.params.list("queuefile");
    if files.is_empty() || actions.is_empty() {
        let missing = if files.is_empty() { "queuefile" } else { "action" };
        return Err(format!("The “{missing}” parameter is required.").into());
    }
    let verify::Reply::Processed(all) = ask(c, Work::Process { actions, files })? else { return Err(unexpected()) };
    let row = |p: &Processed| {
        let mut row = json!({ "email": p.email, "operator": p.action, "matches": p.files });
        // Documented as a sender, which is not known if the message is gone.
        if let Some(why) = &p.problem {
            row["reason"] = json!(why);
            row[if p.files.is_empty() { "failed" } else { "warning" }] = json!(1);
        }
        row
    };
    Ok(all.iter().map(row).collect())
}
