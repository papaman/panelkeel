//! What became of messages: of all accounts, or of a reseller's.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::delivery::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use panelkeel_uapi::delivery::{CUT, filter, row, step, time};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("emailtrack_search", search),
    ("emailtrack_stats", stats),
    ("emailtrack_user_stats", user_stats),
    ("get_unique_recipient_count_per_sender_for_user", recipients),
    ("get_unique_sender_recipient_count_per_user", pairs),
    // Ours.
    ("panelkeel_mail_deliveries", search),
    ("panelkeel_mail_route", route),
    ("panelkeel_mail_summary", summary),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Delivery(op))? {
        AnyReply::Delivery(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// Also takes the names of our own function for times and texts, which are not documented for the other.
fn search(c: &Ctx) -> Handled {
    let Reply::Found { rows, cut } = call(c, Op::Search { account: None, filter: filter(c.params)? })? else {
        return Err(unexpected());
    };
    let rows = json!({ "records": rows.iter().map(row).collect::<Vec<_>>() });
    Ok((if cut { CUT } else { "OK" }.into(), Some(rows), None))
}

/// Senders of this server. What comes from elsewhere was not sent here.
fn senders(c: &Ctx, account: Option<String>, filter: Filter) -> Result<Vec<Sender>, Stop> {
    match call(c, Op::Senders { account, filter })? {
        Reply::Senders(all) => Ok(all.into_iter().filter(|s| !s.user.is_empty()).collect()),
        _ => Err(unexpected()),
    }
}

fn counts(n: &Counts) -> Value {
    json!({
        "DEFERCOUNT": n.defer,
        // Undocumented: the sum of both.
        "DEFERFAILCOUNT": n.defer + n.failure,
        "FAILCOUNT": n.failure,
        "SENDCOUNT": n.sent,
        "SUCCESSCOUNT": n.success,
        "TOTALSIZE": n.bytes,
    })
}

fn stats(c: &Ctx) -> Handled {
    let mut wanted = filter(c.params)?;
    let user = Some(std::mem::take(&mut wanted.user)).filter(|u| !u.is_empty());
    let mut sum = Counts::default();
    for Counts { sent, success, defer, failure, in_progress, bytes } in
        senders(c, user, wanted)?.into_iter().map(|s| s.counts)
    {
        sum.sent += sent;
        sum.success += success;
        sum.defer += defer;
        sum.failure += failure;
        sum.in_progress += in_progress;
        sum.bytes += bytes;
    }
    let mut row = counts(&sum);
    row["INPROGRESSCOUNT"] = json!(sum.in_progress);
    // Documented: leaves the field away.
    for (name, field) in [("nosize", "TOTALSIZE"), ("nosuccess", "SUCCESSCOUNT")] {
        if c.params.flag(name)? == Some(true) {
            row.as_object_mut().and_then(|r| r.remove(field));
        }
    }
    data(json!({ "records": [row] }))
}

fn user_stats(c: &Ctx) -> Handled {
    let row = |s: Sender| {
        let mut row = counts(&s.counts);
        row["DOMAIN"] = json!(s.domain);
        row["OWNER"] = json!(s.owner);
        row["PRIMARY_DOMAIN"] = json!(s.main_domain);
        // There is no such limit here.
        row["REACHED_MAXDEFERFAIL"] = json!(0);
        row["REACHED_MAXEMAILS"] = json!(s.reached_limit as u8);
        row["USER"] = json!(s.user);
        row
    };
    data(json!({ "records": senders(c, None, filter(c.params)?)?.into_iter().map(row).collect::<Vec<_>>() }))
}

/// Both are documented as required.
fn period(c: &Ctx) -> Result<(i64, i64), String> {
    for name in ["start_time", "end_time"] {
        c.params.required(name)?;
    }
    Ok((time(c.params, &["start_time"])?, time(c.params, &["end_time"])?))
}

fn numbers(c: &Ctx, op: Op, name: &str, number: &str) -> Handled {
    let Reply::Numbers(all) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "payload": all.into_iter().map(|(who, n)| json!({ name: who, number: n })).collect::<Vec<_>>() }))
}

fn recipients(c: &Ctx) -> Handled {
    let (start, end) = period(c)?;
    let account = c.params.required("user")?.into();
    numbers(c, Op::Recipients { account, start, end }, "sender", "unique_recipient_count")
}

fn pairs(c: &Ctx) -> Handled {
    let (start, end) = period(c)?;
    numbers(c, Op::Pairs { start, end }, "user", "unique_sender_recipient_count")
}

fn route(c: &Ctx) -> Handled {
    let address = c.params.required("address")?.into();
    match call(c, Op::Trace { account: None, address })? {
        Reply::Route(way) => data(json!({ "route": step(&way) })),
        _ => Err(unexpected()),
    }
}

fn summary(c: &Ctx) -> Handled {
    let (start, end) = (time(c.params, &["starttime"])?, time(c.params, &["endtime"])?);
    let Reply::Summary(s) = call(c, Op::Summary { start, end })? else { return Err(unexpected()) };
    let big = |all: &[(String, u64, u64)]| -> Value {
        all.iter().map(|(name, n, bytes)| json!({ "name": name, "messages": n, "bytes": bytes })).collect()
    };
    let often = |all: &[(String, u64)]| -> Value {
        all.iter().map(|(text, n)| json!({ "message": text, "count": n })).collect()
    };
    // None as the most stands for longer than all others.
    let waiting =
        s.waiting.iter().map(|(most, n)| json!({ "most": Some(*most).filter(|m| *m < u64::MAX), "messages": n }));
    data(json!({
        "messages": s.received.sent, "bytes": s.received.bytes, "delivered": s.received.success,
        "deferred": s.received.defer, "failed": s.received.failure, "in_progress": s.received.in_progress,
        "refused": s.refused, "transports": big(&s.transports),
        "hours": s.hours.iter().map(|(a, b)| json!({ "received": a, "delivered": b })).collect::<Vec<_>>(),
        "waiting": waiting.collect::<Vec<_>>(), "senders": big(&s.senders), "sending_hosts": big(&s.sending_hosts),
        "destinations": big(&s.destinations), "refusals": often(&s.refusals), "errors": often(&s.errors),
    }))
}
