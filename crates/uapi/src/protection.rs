//! UAPI `cPGreyList`.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::protection::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};

pub const GREYLIST: &[(&str, Handler)] = &[
    ("disable_all_domains", |c| switch(c, None, false)),
    ("disable_domains", |c| switch(c, Some(domains(c)?), false)),
    ("enable_all_domains", |c| switch(c, None, true)),
    ("enable_domains", |c| switch(c, Some(domains(c)?), true)),
    ("has_greylisting_enabled", has_greylisting),
    ("list_domains", list_domains),
];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Protection(op))? {
        AnyReply::Protection(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn domains(c: &Ctx) -> Result<Vec<String>, Stop> {
    // Documented as one name for each use of the parameter.
    let all = c.params.list("domains");
    let all: Vec<String> = all
        .iter()
        .flat_map(|d| d.split(','))
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if all.is_empty() { Err("The “domains” parameter is required.".into()) } else { Ok(all) }
}

fn rows(all: &[MailDomain]) -> Value {
    all.iter()
        .map(|d| {
            json!({
                "domain": d.domain, "enabled": d.on as u8, "type": if d.main { "main" } else { "sub" },
                // Each domain is switched for itself.
                "dependencies": [], "searchhint": "",
            })
        })
        .collect()
}

fn switch(c: &Ctx, domains: Option<Vec<String>>, on: bool) -> Handled {
    match call(c, Op::SetGreylistDomains { account: c.user.into(), domains, on })? {
        Reply::MailDomains { domains, .. } => Ok(rows(&domains)),
        _ => Err(unexpected()),
    }
}

fn list_domains(c: &Ctx) -> Handled {
    let Reply::MailDomains { domains, .. } = call(c, Op::GreylistDomains { account: c.user.into() })? else {
        return Err(unexpected());
    };
    let on = domains.iter().filter(|d| d.on).count();
    let totals = json!({ "total_enabled": on, "total_disabled": domains.len() - on });
    // Documented inside each domain, and in the similar functions beside them.
    c.metadata.borrow_mut().insert("cPGreyList".into(), totals.clone());
    let mut rows = rows(&domains);
    rows.as_array_mut().into_iter().flatten().for_each(|r| r["cPGreyList"] = totals.clone());
    Ok(rows)
}

/// Undocumented: whether the server does it at all, or whether a domain takes part. This is the first.
fn has_greylisting(c: &Ctx) -> Handled {
    match call(c, Op::GreylistDomains { account: c.user.into() })? {
        Reply::MailDomains { server, .. } => Ok(json!({ "enabled": server as u8 })),
        _ => Err(unexpected()),
    }
}
