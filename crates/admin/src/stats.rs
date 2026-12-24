//! Server functions (API 1) for the traffic of accounts.

use crate::{Ctx, Handled, Handler, Stop, data, search_by, unexpected};
use chrono::{Datelike, Local};
use panelkeel_proto::stats::{AccountTraffic, Op, Reply};
use panelkeel_proto::{Limit, SearchBy};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[("limitbw", limit), ("showbw", show)];

const MB: u64 = 1 << 20;

pub(crate) fn traffic(c: &Ctx, year: i32, month: u32) -> Result<Vec<AccountTraffic>, Stop> {
    match c.call(panelkeel_proto::Op::Stats(Op::TrafficOfAll { year, month }))? {
        panelkeel_proto::Reply::Stats(Reply::TrafficOfAll(all)) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn limit(c: &Ctx) -> Handled {
    let user = c.params.required("user")?.to_owned();
    let megabytes: Limit = match c.params.text("bwlimit") {
        None | Some("0" | "unlimited") => None,
        Some(n) => Some(n.parse().map_err(|_| "“bwlimit” must be a whole number or “unlimited”.")?),
    };
    c.call(panelkeel_proto::Op::Stats(Op::Limit { user: user.clone(), megabytes }))?;
    let now = Local::now();
    let op = panelkeel_proto::domains::Op::List { account: Some(user.clone()) };
    let panelkeel_proto::Reply::Domains(panelkeel_proto::domains::Reply::Accounts(accounts)) =
        c.call(panelkeel_proto::Op::Domains(op))?
    else {
        return Err(unexpected());
    };
    let domains: Vec<&str> = accounts.iter().flat_map(|a| a.domains()).map(|(_, d, _)| d).collect();
    let all = traffic(c, now.year(), now.month())?;
    let used = all.iter().find(|a| a.user == user).map_or(0, used);
    let megabytes = megabytes.unwrap_or(0);
    data(json!({ "bwlimits": [{
        "bwlimit": megabytes, "bwlimitenable": (megabytes > 0) as u8, "unlimited": (megabytes == 0) as u8,
        "domains": domains,
        "human_bwlimit": if megabytes == 0 { "unlimited".into() } else { format!("{megabytes} MB") },
        "human_bwused": if used == 0 { "none".into() } else { format!("{} MB", used.div_ceil(MB)) },
    }] }))
}

pub(crate) fn used(a: &AccountTraffic) -> u64 {
    a.websites.iter().map(|(_, bytes, _)| bytes).sum()
}

/// The month that the call asks for, or this one.
pub(crate) fn month(c: &Ctx) -> Result<(i32, u32), Stop> {
    let (p, now) = (c.params, Local::now());
    let (Ok(year), Ok(month)) =
        (p.text("year").map_or(Ok(now.year()), str::parse), p.text("month").map_or(Ok(now.month()), str::parse::<u32>))
    else {
        return Err("“year” and “month” must be whole numbers.".into());
    };
    if !(1..=12).contains(&month) || !(1970..=9999).contains(&year) {
        return Err("There is no such month.".into());
    }
    Ok((year, month))
}

/// Accounts that were removed are not here, because their numbers went with them.
fn show(c: &Ctx) -> Handled {
    let p = c.params;
    let (year, month) = month(c)?;
    let filter = match (p.text("search"), p.text("searchtype")) {
        (Some(text), Some(by)) => {
            let pattern = regex::RegexBuilder::new(text).size_limit(1 << 20).build();
            Some((
                pattern.map_err(|_| "“search” is not a regular expression that this server understands.")?,
                search_by(by)?,
            ))
        }
        _ => None,
    };
    let owner = p.text("showres");
    let fits = |a: &AccountTraffic| {
        let text = |by: &SearchBy| match by {
            SearchBy::User => &a.user,
            SearchBy::Domain => &a.domain,
            SearchBy::Owner => &a.owner,
            SearchBy::Ip => &a.ip,
            SearchBy::Package => &a.package,
        };
        owner.is_none_or(|o| a.owner == o) && filter.as_ref().is_none_or(|(p, by)| p.is_match(text(by)))
    };
    let all: Vec<AccountTraffic> = traffic(c, year, month)?.into_iter().filter(fits).collect();
    let row = |a: &AccountTraffic| {
        let site = |(name, bytes, gone): &(String, u64, bool)| json!({ "domain": name, "usage": bytes, "deleted": *gone as u8 });
        json!({
            "user": a.user, "maindomain": a.domain, "owner": a.owner, "reseller": 0, "deleted": 0,
            // In bytes, and 0 for unlimited.
            "limit": a.limit_mb.unwrap_or(0).saturating_mul(MB), "totalbytes": used(a),
            "bwusage": a.websites.iter().map(site).collect::<Vec<Value>>(),
        })
    };
    data(json!({
        "acct": all.iter().map(row).collect::<Vec<_>>(), "month": month, "year": year,
        "reseller": owner.unwrap_or("root"), "totalused": all.iter().map(used).sum::<u64>(),
    }))
}
