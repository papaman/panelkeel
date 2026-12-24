//! Server functions (API 1) for ranges of IPv6 addresses and the addresses of accounts.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Reply as AnyReply;
use panelkeel_proto::ipv6::{Op, Range, Reply};
use serde_json::{Map, Value, json};
use std::net::Ipv6Addr;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("ipv6_disable_account", disable),
    ("ipv6_enable_account", enable),
    ("ipv6_range_add", add),
    ("ipv6_range_edit", edit),
    ("ipv6_range_list", list),
    ("ipv6_range_remove", remove),
    ("ipv6_range_usage", usage),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Ipv6(op))? {
        AnyReply::Ipv6(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

/// All eight groups with four digits, as in the published examples.
pub(crate) fn full(a: Ipv6Addr) -> String {
    a.segments().map(|s| format!("{s:04x}")).join(":")
}

/// Some accounts can have failed while others were changed. The answer then
/// names each, and must not count as a success.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    if !["ipv6_disable_account", "ipv6_enable_account"].contains(&function) {
        return;
    }
    let line = |name: &str, reason: &Value| format!("{name}: {}", reason.as_str().unwrap_or_default());
    let failed: Vec<String> = match &answer["data"]["failures"] {
        Value::Object(all) => all.iter().map(|(name, reason)| line(name, reason)).collect(),
        Value::Array(all) => all.iter().map(|f| line(f["name"].as_str().unwrap_or_default(), &f["reason"])).collect(),
        _ => return,
    };
    if !failed.is_empty() {
        answer["metadata"]["result"] = json!(0);
        answer["metadata"]["reason"] = json!(format!("Not changed: {}", failed.join(" ")));
    }
}

fn name(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("name")?.to_owned())
}

fn users(c: &Ctx) -> Result<Vec<String>, Stop> {
    let list = c.params.required("user")?.split(',').map(str::trim).filter(|u| !u.is_empty());
    Ok(list.map(Into::into).collect())
}

fn add(c: &Ctx) -> Handled {
    let range = c.params.required("range")?.to_owned();
    let available = c.params.flag("enabled")?.unwrap_or(true);
    let note = c.params.text("note").unwrap_or_default().trim().to_owned();
    done(c, Op::AddRange { name: name(c)?, range, available, note })
}

fn edit(c: &Ctx) -> Handled {
    let new_name = c.params.text("new_name").map(Into::into);
    // An empty one takes the note away.
    let note: Option<String> = c.params.get("note").map(|n| n.trim().into());
    if new_name.is_none() && note.is_none() {
        return Err("Give a “new_name” or a “note”, or nothing changes.".into());
    }
    done(c, Op::EditRange { name: name(c)?, new_name, note })
}

fn remove(c: &Ctx) -> Handled {
    done(c, Op::RemoveRange { name: name(c)? })
}

fn list(c: &Ctx) -> Handled {
    let Reply::Ranges(all) = call(c, Op::Ranges)? else { return Err(unexpected()) };
    let row = |r: Range| {
        json!({
            "name": r.name, "CIDR": r.range, "first": full(r.first), "last": full(r.last), "enabled": r.available as u8,
            // Undocumented: empty while no account got one.
            "mostrecent": r.latest.map(full).unwrap_or_default(),
            // Only root can have ranges.
            "note": r.note, "owner": "root", "range_users": r.users,
            "reclaimed": r.reclaimed.into_iter().map(full).collect::<Vec<_>>(),
        })
    };
    data(json!({ "range": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn usage(c: &Ctx) -> Handled {
    let Reply::Usage(u) = call(c, Op::Usage { name: name(c)? })? else { return Err(unexpected()) };
    data(json!({ "usage": u }))
}

fn enable(c: &Ctx) -> Handled {
    let op = Op::Enable { users: users(c)?, range: c.params.required("range")?.into() };
    let Reply::Enabled { addresses, kept, failures } = call(c, op)? else { return Err(unexpected()) };
    let ipv6: Map<_, _> = addresses.into_iter().map(|(user, a)| (user, json!(full(a)))).collect();
    let reason = if kept.is_empty() {
        "OK".into()
    } else {
        format!("OK. These accounts keep the address that they had: {}.", kept.join(", "))
    };
    Ok((reason, Some(json!({ "fail_cnt": failures.len(), "failures": failures, "ipv6": ipv6 })), None))
}

fn disable(c: &Ctx) -> Handled {
    let Reply::Disabled { failures } = call(c, Op::Disable { users: users(c)? })? else { return Err(unexpected()) };
    // Documented: both only if there are failures.
    if failures.is_empty() {
        return data(json!({}));
    }
    let rows: Vec<_> = failures.iter().map(|(name, reason)| json!({ "name": name, "reason": reason })).collect();
    data(json!({ "fail_cnt": rows.len(), "failures": rows }))
}
