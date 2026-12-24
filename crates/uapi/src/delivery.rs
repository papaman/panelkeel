//! What became of messages, for the account whose they are.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::delivery::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};

/// Ours. The documentation has no function in this form for what the screen shows.
pub const OWN: &[(&str, Handler)] = &[("deliveries", deliveries)];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Delivery(op))? {
        AnyReply::Delivery(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

pub const CUT: &str = "There are more deliveries than fit in one answer. These are the newest.";

fn deliveries(c: &Ctx) -> Handled {
    let filter = filter(c.params)?;
    let Reply::Found { rows, cut } = call(c, Op::Search { account: Some(c.user.into()), filter })? else {
        return Err(unexpected());
    };
    if cut {
        c.warn(CUT);
    }
    Ok(rows.iter().map(row).collect())
}

pub(crate) fn trace_delivery(c: &Ctx) -> Handled {
    let address = c.params.required("recipient")?.into();
    match call(c, Op::Trace { account: Some(c.user.into()), address })? {
        Reply::Route(way) => Ok(step(&way)),
        _ => Err(unexpected()),
    }
}

/// Documented: whether the store of the reports can be asked. Here that is the
/// mail server's own log, which is always there.
pub(crate) fn stats_db_status(c: &Ctx) -> Handled {
    call(c, Op::Search { account: Some(c.user.into()), filter: Filter { most: 1, end: 1, ..Filter::default() } })?;
    Ok(json!("active"))
}

/// The first of these names that is given, as a Unix time. Without one, 0.
pub fn time(params: &Params, names: &[&str]) -> Result<i64, String> {
    let Some((name, text)) = names.iter().find_map(|n| Some((n, params.text(n)?))) else { return Ok(0) };
    text.trim().parse().ok().filter(|t| *t >= 0).ok_or_else(|| format!("“{name}” must be a Unix time."))
}

/// The documented names of a search, and ours for the times and texts.
pub fn filter(params: &Params) -> Result<Filter, String> {
    let mut kinds = vec![];
    for kind in Kind::ALL {
        if params.flag(kind.name())? == Some(true) {
            kinds.push(kind);
        }
    }
    let text = |name: &str| params.text(name).unwrap_or_default().trim().to_owned();
    Ok(Filter {
        // Undocumented: without any of them, all.
        kinds,
        place: place(params)?,
        most: match params.text("max_results_by_type") {
            None => 0,
            Some(n) => n.trim().parse().map_err(|_| "“max_results_by_type” must be a number.")?,
        },
        start: time(params, &["starttime", "startdate"])?,
        end: time(params, &["endtime", "enddate"])?,
        sender: text("sender"),
        recipient: text("recipient"),
        host: text("host"),
        id: text("msgid"),
        user: text("user"),
    })
}

pub fn place(params: &Params) -> Result<Where, String> {
    Ok(match params.text("deliverytype") {
        None | Some("all") => Where::Everywhere,
        Some("remote") => Where::Remote,
        Some("local") => Where::Local,
        Some("remote-or-faildefer") => Where::RemoteOrFailed,
        Some(_) => return Err("“deliverytype” must be “all”, “local”, “remote” or “remote-or-faildefer”.".into()),
    })
}

fn domain(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

/// The documented form of a delivery.
pub fn row(d: &Delivery) -> Value {
    let time = chrono::DateTime::from_timestamp(d.time, 0).map(|t| t.with_timezone(&chrono::Local));
    let time = time.map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string());
    json!({
        "actiontime": time.unwrap_or_default(),
        "actionunixtime": d.time,
        "deliveredto": d.delivered_to,
        "deliverydomain": domain(&d.delivered_to),
        "deliveryuser": d.delivery_user,
        "domain": domain(&d.sender),
        "host": d.host,
        "ip": d.ip,
        "message": d.message,
        "msgid": d.id,
        "recipient": d.recipient,
        "router": d.router,
        "sender": d.sender,
        "senderauth": d.auth,
        "senderhost": d.sender_host,
        "senderip": d.sender_ip,
        "sendunixtime": d.sent,
        "size": d.size,
        // Points, not the tenths that the mail server counts.
        "spamscore": d.spam.unwrap_or(0) / 10,
        "transport": d.transport,
        "transport_is_remote": d.remote as u8,
        "type": d.kind.name(),
        "user": d.user,
    })
}

/// The documented tree. Its root is always a way with stations, even if there is only one.
pub fn step(way: &Step) -> Value {
    // Documented, and the file is there. A reader cannot open it, but knows the domain that decided.
    let source = |from: &str| format!("/etc/valiases/{}", domain(from));
    let node = |to: &Place| match to {
        Place::Address(next) => {
            let mut next_step = step(next);
            next_step["aliasfile"] = json!(source(&way.address));
            next_step
        }
        Place::Mailbox(mailbox) => json!({ "type": "local_delivery", "mailbox": mailbox }),
        Place::File(path) => json!({ "type": "local_delivery", "mailbox": path }),
        Place::Command(command) => json!({ "type": "command", "command": command }),
        Place::Discarded => json!({ "type": "discard", "aliasfile": source(&way.address) }),
        Place::Refused(message) => json!({ "type": "bounce", "message": message }),
        Place::Unknown(message) => json!({ "type": "defer", "message": message }),
        Place::Servers(all) => {
            let line = |(name, ip, priority): &(String, String, Option<u32>)| {
                let priority = priority.map_or(String::new(), |n| format!(" MX={n}"));
                format!("{name} [{ip}]{priority}")
            };
            json!({ "type": "remote_delivery", "mx": all.iter().map(line).collect::<Vec<_>>() })
        }
        // Undocumented: another account's address ends the way here.
        Place::Private => json!({ "type": "local_delivery", "mailbox": way.address }),
    };
    json!({ "address": way.address, "type": "routed", "destinations": way.to.iter().map(node).collect::<Vec<_>>() })
}
