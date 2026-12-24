//! API 2 `ZoneEdit`: the records of the account's zones, with lines that count from 1.

use super::{Handler, Rows, all, uapi};
use crate::records::{class, dumped, ttl, values};
use crate::{Ctx, Stop, domains, unexpected};
use panelkeel_proto::dns::{Line, LineKind, Op, Record, Reply, StoredRecord};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, domains::Kind};
use serde_json::{Map, Value, json};

pub const ZONE_EDIT: &[(&str, Handler)] = &[
    ("add_zone_record", add),
    ("edit_zone_record", edit),
    ("fetch_cpanel_generated_domains", |c| {
        let domain = match c.params.text("domain") {
            Some(domain) => domain.to_owned(),
            None => domains::account(c)?.websites.first().map(|w| w.domain.clone()).ok_or_else(unexpected)?,
        };
        // Documented: the first one is empty.
        let mut rows = vec![json!({ "domain": "" })];
        rows.extend(all(uapi(c, "DNS", "fetch_cpanel_generated_domains", &[("domain", &domain)]))?);
        Ok(rows)
    }),
    ("fetchzone", fetch_zone),
    ("fetchzone_records", |c| Ok(rows(c)?.1)),
    ("fetchzones", fetch_zones),
    ("remove_zone_record", remove),
    ("resetzone", |c| all(uapi(c, "ZoneEdit", "resetzone", &[]))),
];

pub const NET: &[(&str, Handler)] = &[("dnszone", |c| {
    // Documented with addresses and name servers. Only the account's own zones, which the panel knows.
    let host = c.params.required("host")?.trim_end_matches('.').to_ascii_lowercase();
    let op = Op::Records { account: Some(c.user.into()), zone: host.clone(), only_mx: false };
    let Reply::Records { records, .. } = call(c, op)? else { return Err(unexpected()) };
    let own =
        |r: &&StoredRecord| r.name.trim_end_matches('.') == host && ["A", "AAAA", "NS"].contains(&&*r.record_type);
    let line = |r: &StoredRecord| json!({ "line": format!("{}\t\t{}\tIN\t{}\t{}", r.name, r.ttl, r.record_type, r.data.join(" ")) });
    Ok(records.iter().filter(own).map(line).collect())
})];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(op))? {
        AnyReply::Dns(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

/// The zone, its serial number and its records.
fn records(c: &Ctx) -> Result<(String, u32, Vec<StoredRecord>), Stop> {
    let zone = c.params.required("domain")?.to_owned();
    match call(c, Op::Records { account: Some(c.user.into()), zone: zone.clone(), only_mx: false })? {
        Reply::Records { serial, records } => Ok((zone, serial, records)),
        _ => Err(unexpected()),
    }
}

fn lines(c: &Ctx, zone: &str) -> Result<Vec<Line>, Stop> {
    match call(c, Op::ParseZone { account: Some(c.user.into()), zone: zone.into() })? {
        Reply::Lines(lines) => Ok(lines),
        _ => Err(unexpected()),
    }
}

fn changed(c: &Ctx, op: Op) -> Rows {
    let Reply::Changed { serial, served } = call(c, op)? else { return Err(unexpected()) };
    let message = if served {
        "The zone was saved."
    } else {
        "The zone was saved. No supported name server is running here, so it is not served."
    };
    Ok(vec![json!({ "result": { "newserial": serial, "statusmsg": message, "status": 1 } })])
}

fn change(c: &Ctx, zone: String, serial: Option<u32>, add: Vec<Record>, edit: Vec<Record>, remove: Vec<u32>) -> Rows {
    let (account, serial) = (Some(c.user.into()), serial.map(Into::into));
    changed(c, Op::EditZone { account, zone, serial, add, edit, remove })
}

fn add(c: &Ctx) -> Rows {
    let p = c.params;
    class(p)?;
    let zone = p.required("domain")?.to_owned();
    let record_type = p.required("type")?.to_ascii_uppercase();
    let record = Record {
        line_index: None,
        dname: p.required("name")?.into(),
        // Undocumented. The other records of a new zone have it.
        ttl: ttl(p, 14400)?,
        data: values(p, &record_type, None)?,
        record_type,
    };
    change(c, zone, None, vec![record], vec![], vec![])
}

/// The record that starts at the line in `line`.
fn at_line(c: &Ctx) -> Result<(String, u32, StoredRecord), Stop> {
    let line: u32 = c.params.required("line")?.parse().map_err(|_| "“line” must be a line number.")?;
    let (zone, serial, all) = records(c)?;
    let found = all.into_iter().find(|r| Some(r.line_index) == line.checked_sub(1));
    Ok((zone, serial, found.ok_or_else(|| format!("No record starts at line {line}."))?))
}

fn edit(c: &Ctx) -> Rows {
    let p = c.params;
    class(p)?;
    let (zone, serial, old) = at_line(c)?;
    let record_type = p.text("type").unwrap_or(&old.record_type).to_ascii_uppercase();
    let record = Record {
        line_index: Some(old.line_index),
        dname: p.text("name").unwrap_or(&old.name).into(),
        ttl: ttl(p, old.ttl)?,
        data: values(p, &record_type, Some(&old))?,
        record_type,
    };
    // The serial number makes sure that the line still means the same record.
    change(c, zone, Some(serial), vec![], vec![record], vec![])
}

fn remove(c: &Ctx) -> Rows {
    let (zone, serial, old) = at_line(c)?;
    change(c, zone, Some(serial), vec![], vec![], vec![old.line_index])
}

fn fetch_zone(c: &Ctx) -> Rows {
    let (serial, rows) = rows(c)?;
    Ok(vec![json!({
        "record": rows, "serialnum": serial.to_string(), "status": 1, "statusmsg": "The zone was read.",
    })])
}

fn text(base64: &str) -> String {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let letters: Vec<u32> = base64.bytes().filter_map(value).map(Into::into).collect();
    let mut bytes = vec![];
    for four in letters.chunks(4) {
        let all = four.iter().fold(0, |sum, n| sum << 6 | n) << (6 * (4 - four.len()));
        bytes.extend_from_slice(&all.to_be_bytes()[1..four.len()]);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A record as `fetchzone` shows it.
fn shown(r: &StoredRecord) -> Value {
    let mut row = dumped(r);
    row["line"] = row["Line"].clone();
    // Only these have it filled in the documentation, and one kind does not have it at all.
    row["record"] = match r.record_type.as_str() {
        "A" | "AAAA" => row["address"].clone(),
        "CNAME" => row["cname"].clone(),
        "TXT" => row["txtdata"].clone(),
        _ => Value::Null,
    };
    let Some(fields) = row.as_object_mut() else { return row };
    fields.retain(|name, _| !name.starts_with("flatten"));
    match r.record_type.as_str() {
        "CAA" => drop(fields.remove("record")),
        // The two functions document it with different types. A text with a number fits both.
        "MX" => drop(fields.insert("preference".into(), json!(r.data.first()))),
        "SOA" => drop(fields.insert("minimum".into(), json!(r.data.get(6)))),
        // Undocumented what it means. It is 1 in the example.
        "TXT" => drop(fields.insert("unencoded".into(), json!(1))),
        _ => {}
    }
    row
}

/// Everything in the zone that fits the parameters, in the order of the file.
fn rows(c: &Ctx) -> Result<(u32, Vec<Value>), Stop> {
    let p = c.params;
    let (zone, serial, all) = records(c)?;
    let mut rows: Vec<Value> = all.iter().map(shown).collect();
    for line in lines(c, &zone)? {
        let number = line.line_index + 1;
        let mut row = json!({ "Line": number, "line": number, "record": null, "ttl": null });
        match line.kind {
            LineKind::Record { .. } => continue,
            LineKind::Comment { text_b64 } => (row["type"], row["raw"]) = (json!(":RAW"), json!(text(&text_b64))),
            LineKind::Control { text_b64 } => {
                let line = text(&text_b64);
                let (name, value) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
                row["type"] = json!(name);
                if name == "$TTL" {
                    row["ttl"] = json!(value.trim());
                } else {
                    row["raw"] = json!(line);
                }
            }
        }
        rows.push(row);
    }
    rows.sort_by_key(|r| r["line"].as_u64());

    let bare = |v: &str| v.trim_end_matches('.').to_ascii_lowercase();
    for name in ["address", "class", "exchange", "line", "name", "preference", "ttl", "txtdata", "type"] {
        let Some(wanted) = p.text(name) else { continue };
        rows.retain(|r| match &r[name] {
            Value::String(s) if name == "txtdata" => s == wanted,
            Value::String(s) => bare(s) == bare(wanted),
            Value::Number(n) => n.to_string() == wanted,
            _ => false,
        });
    }
    if p.flag("customonly")? == Some(true) {
        // Documented: addresses and other names that are not part of what the server sets up itself.
        let own: Vec<String> = domains::account(c)?.domains().iter().map(|(_, d, _)| d.to_string()).collect();
        let usual = |name: &str| {
            let name = bare(name);
            let below = |prefix: &str| name.strip_prefix(prefix).is_some_and(|d| own.iter().any(|o| o == d));
            own.contains(&name)
                || ["cpanel.", "ftp.", "localhost.", "mail.", "webmail.", "whm.", "www."].into_iter().any(below)
        };
        rows.retain(|r| {
            matches!(r["type"].as_str(), Some("A" | "CNAME")) && !usual(r["name"].as_str().unwrap_or_default())
        });
    }
    Ok((serial, rows))
}

/// The text of every zone. Records are written on one line each.
fn fetch_zones(c: &Ctx) -> Rows {
    let account = domains::account(c)?;
    let mut zones = Map::new();
    // Subdomains are part of another zone.
    for (_, domain, _) in account.domains().into_iter().filter(|(kind, ..)| *kind != Kind::Sub) {
        let written = |line: Line| match line.kind {
            LineKind::Comment { text_b64 } | LineKind::Control { text_b64 } => text(&text_b64),
            LineKind::Record { dname_b64, ttl, record_type, data_b64 } => {
                let quote = |t: &String| match record_type.as_str() {
                    "TXT" => format!("\"{}\"", text(t).replace('\\', "\\\\").replace('"', "\\\"")),
                    _ => text(t),
                };
                let data: Vec<String> = data_b64.iter().map(quote).collect();
                format!("{}\t{ttl}\tIN\t{record_type}\t{}", text(&dname_b64), data.join(" "))
            }
        };
        match lines(c, domain) {
            Ok(all) => zones.insert(domain.into(), all.into_iter().map(written).collect()),
            // A domain can be without a zone here, if an administrator removed it.
            Err(Stop::Message(_)) => continue,
            Err(other) => return Err(other),
        };
    }
    Ok(vec![json!({ "statusmsg": "The zones were read.", "status": 1, "zones": zones })])
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64() {
        for (coded, plain) in [("", ""), ("YQ==", "a"), ("YWI=", "ab"), ("YWJj", "abc"), ("4oKsLg==", "€.")] {
            assert_eq!(super::text(coded), plain);
        }
    }
}
