//! UAPI `Bandwidth`, `Stats` and `LogManager`, and our own functions for the screens.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use chrono::{Datelike, Duration, Local, NaiveDate, NaiveDateTime, TimeZone};
use panelkeel_proto::Limit;
use panelkeel_proto::stats::{ErrorFile, LogFile, Op, Reply, Traffic, Visitor, Visits};
use panelkeel_proto::web::Choice;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const BANDWIDTH: &[(&str, Handler)] =
    &[("get_enabled_protocols", protocols), ("get_retention_periods", retention), ("query", query)];
pub const STATS: &[(&str, Handler)] = &[
    ("get_bandwidth", bandwidth),
    ("get_site_errors", site_errors),
    ("get_stats_daily", daily),
    ("list_sites", crate::facts::LIST_SITES),
    ("list_stats_by_domain", crate::facts::LIST_STATS_BY_DOMAIN),
];
pub const LOG_MANAGER: &[(&str, Handler)] = &[
    ("delete_archive", delete_archive),
    ("get_settings", archive_settings),
    ("list_archives", archives),
    ("list_error_logs", error_files),
    ("set_settings", set_archive),
    ("view_error_log", error_file),
];
pub const PANEL_KEEL: &[(&str, Handler)] = &[
    ("get_traffic_summary", summary),
    ("get_visits_summary", visits_summary),
    ("last_visitors", last_visitors),
    ("list_visit_counting", counting),
    ("set_visit_counting", set_counting),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Stats(op))? {
        panelkeel_proto::Reply::Stats(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn traffic(c: &Ctx) -> Result<(Traffic, String, Limit), Stop> {
    match call(c, Op::Traffic { account: c.user.into() })? {
        Reply::Traffic { traffic, today, limit_mb } => Ok((traffic, today, limit_mb)),
        _ => Err(unexpected()),
    }
}

fn domain(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("domain")?.to_owned())
}

/// When a day began in the server's time zone.
fn start_of(day: NaiveDate) -> i64 {
    let midnight = day.and_time(chrono::NaiveTime::MIN);
    // Clocks that change at midnight skip its first hour.
    let local = Local.from_local_datetime(&midnight).earliest();
    local.or(Local.from_local_datetime(&(midnight + Duration::hours(1))).earliest()).map_or(0, |t| t.timestamp())
}

fn local(at: i64) -> NaiveDateTime {
    Local.timestamp_opt(at, 0).earliest().map(|t| t.naive_local()).unwrap_or_default()
}

/// Bytes of this month, and the limit.
pub(crate) fn this_month(c: &Ctx) -> Result<(u64, Limit), Stop> {
    let (traffic, today, limit) = traffic(c)?;
    Ok((traffic.month(&today[..7]).map(|(_, b)| b).sum(), limit))
}

// ---- Bandwidth ----

/// Mail and files are not counted yet.
fn protocols(c: &Ctx) -> Handled {
    traffic(c)?;
    Ok(json!(["http"]))
}

fn retention(c: &Ctx) -> Handled {
    traffic(c)?;
    Ok(json!([
        { "interval": "daily", "retention": 731 * 86_400 },
        { "interval": "hourly", "retention": 31 * 86_400 },
    ]))
}

fn own_zone_only(c: &Ctx) -> Result<(), Stop> {
    let own = std::fs::read_link("/etc/localtime").ok();
    let own = own.as_ref().and_then(|p| p.to_str()).and_then(|p| p.split_once("zoneinfo/")).map(|(_, n)| n);
    match c.params.text("timezone") {
        Some(zone) if Some(zone) != own => {
            Err("Traffic is counted in the server's time zone, so leave out “timezone”.".into())
        }
        _ => Ok(()),
    }
}

fn query(c: &Ctx) -> Handled {
    let p = c.params;
    own_zone_only(c)?;
    let words = |name: &str| -> Vec<String> {
        p.text(name).unwrap_or_default().split('|').filter(|w| !w.is_empty()).map(str::to_owned).collect()
    };
    let grouping = words("grouping");
    let is_time = |g: &String| g.starts_with("year");
    let known = ["domain", "protocol", "year", "year_month", "year_month_day", "year_month_day_hour"];
    let once = |g: &String| grouping.iter().filter(|o| *o == g).count() == 1;
    if !(1..=3).contains(&grouping.len())
        || !grouping.iter().all(|g| known.contains(&g.as_str()) && once(g))
        || grouping.iter().filter(|g| is_time(g)).count() > 1
    {
        return Err(
            format!("“grouping” takes up to three of these, but only one with a time: {}.", known.join(", ")).into()
        );
    }
    let hourly = match p.text("interval") {
        None | Some("daily") => false,
        Some("hourly") => true,
        Some("5min") => return Err("Traffic is counted by hour and by day, not every five minutes.".into()),
        Some(_) => return Err("“interval” must be “daily” or “hourly”.".into()),
    };
    if !hourly && grouping.iter().any(|g| g == "year_month_day_hour") {
        return Err("Grouping by hour needs the “hourly” interval.".into());
    }
    let time =
        |name: &str| p.text(name).map(|v| v.parse::<i64>().map_err(|_| format!("“{name}” must be a Unix time.")));
    let (from, to) = (time("start").transpose()?.unwrap_or(i64::MIN), time("end").transpose()?.unwrap_or(i64::MAX));
    let (domains, protocols) = (words("domains"), words("protocols"));
    let traffic = traffic(c)?.0;
    let mut data = Value::Object(Map::new());
    if !protocols.is_empty() && !protocols.iter().any(|p| p == "http") {
        return Ok(data);
    }
    let mut add = |site: &str, at: i64, bytes: u64| {
        if at < from || at > to || !domains.is_empty() && !domains.iter().any(|d| d == site) {
            return;
        }
        let day = local(at).date();
        let mut place = &mut data;
        for g in &grouping {
            let key = match g.as_str() {
                "domain" => site.to_owned(),
                "protocol" => "http".to_owned(),
                "year" => start_of(day.with_ordinal(1).unwrap_or(day)).to_string(),
                "year_month" => start_of(day.with_day(1).unwrap_or(day)).to_string(),
                "year_month_day" => start_of(day).to_string(),
                _ => at.to_string(),
            };
            place = &mut place[key];
        }
        *place = json!(place.as_u64().unwrap_or(0) + bytes);
    };
    if hourly {
        traffic.hours.iter().for_each(|(site, hours)| hours.iter().for_each(|(at, bytes)| add(site, *at, *bytes)));
    } else {
        for (site, days) in &traffic.days {
            for (day, bytes) in days {
                if let Ok(day) = day.parse() {
                    add(site, start_of(day), *bytes);
                }
            }
        }
    }
    Ok(data)
}

// ---- Stats ----

/// One row for each website and month.
fn bandwidth(c: &Ctx) -> Handled {
    own_zone_only(c)?;
    let traffic = traffic(c)?.0;
    let mut rows = Vec::new();
    for (site, days) in &traffic.days {
        let mut months: Vec<&str> = days.keys().filter_map(|d| d.get(..7)).collect();
        months.dedup();
        for month in months {
            let bytes: u64 = traffic.month(month).filter(|(s, _)| s == site).map(|(_, b)| b).sum();
            let start = format!("{month}-01").parse().map_or(0, start_of);
            rows.push(json!({ "bytes": bytes, "domain": site, "month_start": start, "protocol": "http" }));
        }
    }
    Ok(rows.into())
}

/// `[Fri Feb 13 19:58:24.420593 2009] ...`, in the server's time zone.
fn error_time(line: &str) -> Option<i64> {
    let (date, _) = line.strip_prefix('[')?.split_once(']')?;
    let at = NaiveDateTime::parse_from_str(date, "%a %b %d %H:%M:%S%.f %Y").ok()?;
    Some(Local.from_local_datetime(&at).earliest()?.timestamp())
}

fn site_errors(c: &Ctx) -> Handled {
    match c.params.text("log") {
        None | Some("error") => {}
        Some("suexec") => return Err("This server does not use suEXEC, so it has no such log.".into()),
        Some(_) => return Err("“log” must be “error”.".into()),
    }
    let most = c.params.text("maxlines").map_or(Ok(300), str::parse).ok().filter(|n| (1..=5000).contains(n));
    let most = most.ok_or("“maxlines” must be from 1 to 5000.")?;
    let Reply::Lines(lines) = call(c, Op::WebErrors { account: c.user.into(), domain: domain(c)?, most })? else {
        return Err(unexpected());
    };
    c.notes.borrow_mut().push("The websites of an account share one error log.".into());
    let mut last = 0;
    let row = |line: &String| {
        // A line without a date continues the one before it.
        last = error_time(line).unwrap_or(last);
        json!({ "date": last, "entry": line })
    };
    Ok(lines.iter().map(row).collect())
}

fn visits(c: &Ctx) -> Result<(String, Visits, NaiveDate), Stop> {
    match call(c, Op::Visits { account: c.user.into(), domain: domain(c)? })? {
        Reply::Visits { site, visits, today } => Ok((site, visits, today.parse().map_err(|_| unexpected())?)),
        _ => Err(unexpected()),
    }
}

fn daily(c: &Ctx) -> Handled {
    let (_, visits, today) = visits(c)?;
    let row = |day: &str| {
        let d = visits.days.get(day).copied().unwrap_or_default();
        json!({ "bandwidth": d.bytes, "hits": d.hits, "pages": d.pages, "visits": d.visits })
    };
    let first = (today - Duration::days(45)).to_string();
    let first = visits.days.keys().find(|d| **d >= first).and_then(|d| d.parse::<NaiveDate>().ok());
    let mut stats = Map::new();
    for day in first.iter().flat_map(|f| f.iter_days()).take_while(|d| *d <= today) {
        let name = day.to_string();
        // Today without visits is not filled in, as documented.
        if day != today || visits.days.contains_key(&name) {
            stats.insert(name.clone(), row(&name));
        }
    }
    // Neither of the two documented programs counted these.
    let source = if stats.is_empty() { Value::Null } else { json!("panelkeel") };
    Ok(json!({ "domain": c.params.required("domain")?, "source": source, "stats": stats }))
}

// ---- LogManager ----

fn archive_settings(c: &Ctx) -> Handled {
    let Reply::Archive { choice: a, server_days } = call(c, Op::ArchiveSettings { account: c.user.into() })? else {
        return Err(unexpected());
    };
    Ok(json!({
        "archive_logs": a.on as u8, "prune_archive": a.only_this_month as u8,
        "retention_days": a.days.unwrap_or(server_days), "using_default": a.days.is_none() as u8,
    }))
}

fn set_archive(c: &Ctx) -> Handled {
    let p = c.params;
    let (archive, only_this_month) = (p.flag("archive_logs")?, p.flag("prune_archive")?);
    let days = match p.text("retention_days") {
        None => None,
        Some("-1") => Some(Choice::Server),
        Some(n) => {
            Some(Choice::Own(n.parse().map_err(|_| "“retention_days” must be a whole number, or -1 for the default.")?))
        }
    };
    if archive.is_none() && only_this_month.is_none() && days.is_none() {
        return Err("Give at least one of “archive_logs”, “prune_archive” and “retention_days”.".into());
    }
    call(c, Op::SetArchive { account: c.user.into(), archive, only_this_month, days })?;
    Ok(Value::Null)
}

fn archives(c: &Ctx) -> Handled {
    let Reply::Archives(all) = call(c, Op::Archives { account: c.user.into() })? else { return Err(unexpected()) };
    Ok(all.into_iter().map(|(file, path, at)| json!({ "file": file, "path": path, "mtime": at })).collect())
}

fn delete_archive(c: &Ctx) -> Handled {
    call(c, Op::DeleteArchive { account: c.user.into(), file: c.params.required("file")?.into() })?;
    Ok(Value::Null)
}

const PLACES: &[(&str, ErrorFile)] = &[
    ("php_fpm_error_log", ErrorFile::Panel),
    ("docroot_error_log", ErrorFile::Docroot),
    ("homedir_error_log", ErrorFile::Home),
];

fn file_row(f: &LogFile) -> Value {
    let id = PLACES.iter().find(|(_, w)| *w == f.which).map(|(n, _)| *n);
    let mut row = json!({ "file_id": id, "path": f.path });
    match &f.found {
        Ok((size, at)) => {
            row["size"] = json!(size);
            row["mtime"] = json!(at);
            row["modified_today"] = json!((local(*at).date() == Local::now().date_naive()) as u8);
        }
        Err(why) => row["error"] = json!(why),
    }
    row
}

fn error_files(c: &Ctx) -> Handled {
    match call(c, Op::ErrorFiles { account: c.user.into(), domain: domain(c)? })? {
        Reply::Files(all) => Ok(all.iter().map(file_row).collect()),
        _ => Err(unexpected()),
    }
}

fn error_file(c: &Ctx) -> Handled {
    let id = c.params.required("file_id")?;
    let Some((_, which)) = PLACES.iter().find(|(n, _)| *n == id) else {
        return Err("“file_id” is not one that “list_error_logs” shows.".into());
    };
    let most = c.params.text("limit").map_or(Ok(100), str::parse).ok().filter(|n| *n > 0);
    let most = most.ok_or("“limit” must be a whole number above 0.")?;
    let op = Op::ErrorFile { account: c.user.into(), domain: domain(c)?, which: *which, most };
    let Reply::File { file, lines, partial } = call(c, op)? else { return Err(unexpected()) };
    if let Err(why) = file.found {
        return Err(why.into());
    }
    let mut row = file_row(&file);
    row["lines_read"] = json!(lines.len());
    row["log_content"] = json!(lines);
    row["partial"] = json!(partial as u8);
    Ok(row)
}

// ---- for the screens, and API 2 ----

pub(crate) fn visitors(c: &Ctx, most: usize) -> Result<Vec<Visitor>, Stop> {
    match call(c, Op::Visitors { account: c.user.into(), domain: domain(c)?, most })? {
        Reply::Visitors(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// The same as API 2 shows it.
pub(crate) const API2: &[(&str, crate::api2::Handler)] = &[
    ("getmonthlybandwidth", |c| {
        Ok(months(c)?.iter().map(|(m, s)| json!({ "date": m, "bw": { "http": s.values().sum::<u64>() } })).collect())
    }),
    ("getmonthlydomainbandwidth", |c| {
        Ok(months(c)?.iter().map(|(month, sites)| json!({ "date": month, "bw": sites })).collect())
    }),
    // Undocumented how several websites are shown. Here, each has a row.
    ("getthismonthsbwusage", |c| {
        let (traffic, today, _) = traffic(c)?;
        Ok(traffic.month(&today[..7]).map(|(site, bytes)| json!({ "bw": format!("{site}:{bytes}") })).collect())
    }),
    ("lastapachehits", |c| {
        let row = |(n, v): (usize, Visitor)| {
            let at = Local.timestamp_opt(v.at, 0).earliest().unwrap_or_default();
            json!({
                "agent": v.agent, "httpdate": at.format("%d/%b/%Y:%H:%M:%S").to_string(), "ip": v.ip, "line": n + 1,
                "method": v.method, "protocol": v.version, "referer": v.referrer, "size": v.bytes,
                "status": v.code.to_string(), "timestamp": v.at, "tz": at.format("%z").to_string(), "url": v.path,
            })
        };
        // Undocumented how many.
        Ok(visitors(c, 300)?.into_iter().enumerate().map(row).collect())
    }),
    ("lastvisitors", |c| {
        let row = |(n, v): (usize, Visitor)| {
            json!({
                "ip": v.ip, "version": v.version, "path": v.path, "referrer": v.referrer, "size": v.bytes.to_string(),
                "timestamp": v.at, "agent": v.agent, "code": v.code.to_string(), "line": n + 1,
            })
        };
        // Undocumented how many.
        Ok(visitors(c, 300)?.into_iter().enumerate().map(row).collect())
    }),
    ("listanalog", other_program),
    ("listawstats", other_program),
    ("listlastvisitors", |c| {
        let row = |w: panelkeel_proto::domains::Website| json!({ "domain": w.domain, "ssl": (w.https as u8).to_string(), "txt": w.domain });
        Ok(crate::domains::account(c)?.websites.into_iter().map(row).collect())
    }),
    ("listwebalizer", other_program),
];

/// The bytes of each month and website.
fn months(c: &Ctx) -> Result<BTreeMap<String, BTreeMap<String, u64>>, Stop> {
    let mut months = BTreeMap::<String, BTreeMap<String, u64>>::new();
    for (site, days) in traffic(c)?.0.days {
        for (day, bytes) in days {
            if let Some(month) = day.get(..7) {
                *months.entry(month.into()).or_default().entry(site.clone()).or_default() += bytes;
            }
        }
    }
    Ok(months)
}

fn other_program(c: &Ctx) -> crate::api2::Rows {
    crate::domains::account(c)?;
    c.warn("The panel counts visits itself, so no other program has reports here.");
    Ok(vec![])
}

fn last_visitors(c: &Ctx) -> Handled {
    let row = |v: Visitor| {
        json!({
            "ip": v.ip, "time": v.at, "method": v.method, "path": v.path, "protocol": v.version, "status": v.code,
            "bytes": v.bytes, "referrer": v.referrer, "agent": v.agent, "https": v.secure as u8,
        })
    };
    Ok(visitors(c, 300)?.into_iter().map(row).collect())
}

/// This month's bytes, the limit in bytes, and whether the websites are stopped.
fn summary(c: &Ctx) -> Handled {
    let (traffic, today, limit) = traffic(c)?;
    let sites: Map<String, Value> = traffic.month(&today[..7]).map(|(s, b)| (s.to_owned(), json!(b))).collect();
    let used: u64 = sites.values().filter_map(Value::as_u64).sum();
    let limit = limit.map(|mb| mb.saturating_mul(1 << 20));
    let mut months: std::collections::BTreeMap<&str, u64> = Default::default();
    for (day, bytes) in traffic.days.values().flatten() {
        *months.entry(day.get(..7).unwrap_or_default()).or_default() += bytes;
    }
    Ok(json!({
        "used": used, "limit": limit, "stopped": limit.is_some_and(|l| used >= l) as u8, "websites": sites,
        "months": months,
    }))
}

fn counting(c: &Ctx) -> Handled {
    let all = counted_websites(c)?;
    Ok(all.into_iter().map(|(website, on)| json!({ "website": website, "counted": on as u8 })).collect())
}

/// Which websites have their visitors counted.
pub(crate) fn counted_websites(c: &Ctx) -> Result<Vec<(String, bool)>, Stop> {
    match call(c, Op::Counting { account: c.user.into() })? {
        Reply::Counting(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn set_counting(c: &Ctx) -> Handled {
    let on = c.params.flag("counted")?.ok_or("The “counted” parameter is required.")?;
    call(c, Op::SetCounting { account: c.user.into(), domain: domain(c)?, on })?;
    Ok(json!(1))
}

fn visits_summary(c: &Ctx) -> Handled {
    let (site, visits, today) = visits(c)?;
    let this_month = today.to_string()[..7].to_owned();
    let month = c.params.text("month").unwrap_or(&this_month);
    let m = visits.months.get(month).cloned().unwrap_or_default();
    let top = |all: std::collections::BTreeMap<String, u64>| {
        let mut all: Vec<_> = all.into_iter().collect();
        all.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        all.truncate(20);
        all.into_iter().map(|(name, count)| json!({ "name": name, "count": count })).collect::<Vec<_>>()
    };
    let days: Map<String, Value> = visits
        .days
        .iter()
        .filter(|(d, _)| d.starts_with(month))
        .map(|(d, v)| (d.clone(), json!({ "hits": v.hits, "pages": v.pages, "visits": v.visits, "bytes": v.bytes })))
        .collect();
    let codes: Map<String, Value> = m.codes.iter().map(|(c, n)| (c.to_string(), json!(n))).collect();
    Ok(json!({
        "website": site, "month": month, "months": visits.months.keys().collect::<Vec<_>>(), "days": days,
        "pages": top(m.paths), "referrers": top(m.referrers), "codes": codes, "robots": m.robots,
    }))
}
