//! UAPI `DNS` and `ZoneEdit`: the zones of one account.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::dns::{Authority, Op, Record, Reply, StoredRecord, mass_edit};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("ensure_domains_reside_only_locally", crate::lookup::local),
    ("ensure_domains_use_recognized_nameservers", crate::lookup::name_servers),
    ("fetch_cpanel_generated_domains", usual_names),
    ("has_local_authority", authority),
    ("is_alias_available", alias),
    ("is_https_available", https),
    ("is_svcb_available", svcb),
    ("lookup", crate::lookup::name),
    ("mass_edit_zone", mass_edit_zone),
    ("parse_zone", parse_zone),
    ("swap_ip_in_zones", swap_ip),
];

pub const ZONE_EDIT: &[(&str, Handler)] = &[("resetzone", reset_zone)];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(op))? {
        AnyReply::Dns(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn parse_zone(c: &Ctx) -> Handled {
    let op = Op::ParseZone { account: Some(c.user.into()), zone: c.params.required("zone")?.into() };
    let Reply::Lines(lines) = call(c, op)? else { return Err(unexpected()) };
    Ok(json!(lines))
}

fn mass_edit_zone(c: &Ctx) -> Handled {
    let p = c.params;
    let (zone, serial) = (p.required("zone")?, p.required("serial")?);
    let op = mass_edit(Some(c.user.into()), zone, serial, &p.list("add"), &p.list("edit"), &p.list("remove"))?;
    let Reply::Changed { serial, .. } = call(c, op)? else { return Err(unexpected()) };
    Ok(json!({ "new_serial": serial }))
}

fn reset_zone(c: &Ctx) -> Handled {
    let zone = c.params.required("domain")?.to_owned();
    let text = format!("The zone {zone} has its default records again.");
    let Reply::Changed { served, .. } = call(c, Op::ResetOwnZone { account: c.user.into(), zone })? else {
        return Err(unexpected());
    };
    if !served {
        c.warn("No supported name server is running here, so the zone is not served.");
    }
    // Mail routing follows the zone by itself, so there is no result of a check to report.
    Ok(json!([{ "result": { "checkmx": null, "status": 1, "statusmsg": text } }]))
}

/// The documented function asks the domain's name servers. We have no resolver for this,
/// so the zone itself must name this server. The server function answers the same.
pub fn authority_row(domain: &str, answer: Result<Authority, String>) -> Value {
    match answer {
        Ok(a) => {
            json!({ "domain": domain, "local_authority": a.local as u8, "nameservers": a.nameservers, "zone": a.zone })
        }
        Err(m) => json!({ "domain": domain, "local_authority": 0, "nameservers": [], "zone": null, "error": m }),
    }
}

fn authority(c: &Ctx) -> Handled {
    let mut rows = vec![];
    for name in crate::dnssec::domains(c.params)? {
        let op = Op::Authority { account: Some(c.user.into()), name: name.clone() };
        let answer = match call(c, op) {
            Ok(Reply::Authority(a)) => Ok(a),
            Ok(_) => return Err(unexpected()),
            Err(Stop::Message(m)) => Err(m),
            Err(other) => return Err(other),
        };
        rows.push(authority_row(&name, answer));
    }
    Ok(json!(rows))
}

fn usual_names(c: &Ctx) -> Handled {
    let op = Op::UsualNames { account: c.user.into(), domain: c.params.required("domain")?.into() };
    let Reply::Names(names) = call(c, op)? else { return Err(unexpected()) };
    Ok(names.iter().map(|n| json!({ "domain": format!("{n}.") })).collect())
}

/// Such a record makes the name server ask other servers, so we do not offer them.
pub fn alias_answer() -> Value {
    json!({ "alias": 0, "aname": 0, "resolver": "" })
}

/// PowerDNS has these record types, but the panel does not write them yet.
pub fn unavailable(record_type: &str) -> Value {
    json!({ record_type: 0, "dns_server": "pdns" })
}

fn alias(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    Ok(alias_answer())
}

fn https(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    Ok(unavailable("https"))
}

fn svcb(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    Ok(unavailable("svcb"))
}

fn swap_ip(c: &Ctx) -> Handled {
    let p = c.params;
    let ip = |name: &str| -> Result<Option<String>, String> {
        let read = |t: &str| t.parse::<Ipv4Addr>().map(|i| i.to_string());
        p.text(name).map(|t| read(t).map_err(|_| format!("“{name}” is not a valid IPv4 address."))).transpose()
    };
    p.required("dest_ip")?;
    let new = ip("dest_ip")?.unwrap_or_default();
    let (source, ftp) = (ip("source_ip")?, ip("ftp_ip")?);
    let domain = p.required("domain")?.to_ascii_lowercase();
    let account = Some(c.user.to_owned());
    let Reply::Authority(Authority { zone, .. }) =
        call(c, Op::Authority { account: account.clone(), name: domain.clone() })?
    else {
        return Err(unexpected());
    };
    let op = Op::Records { account: account.clone(), zone: zone.clone(), only_mx: false };
    let Reply::Records { serial, records } = call(c, op)? else { return Err(unexpected()) };
    let full = format!("{domain}.");
    // Undocumented: which records count as the domain's. Here, those of the name itself and of names below it.
    let mine = |r: &&StoredRecord| {
        r.record_type == "A" && r.name.strip_suffix(&full).is_some_and(|p| p.is_empty() || p.ends_with('.'))
    };
    let all: Vec<&StoredRecord> = records.iter().filter(mine).collect();
    let now = all.iter().find(|r| r.name == full).and_then(|r| r.data.first()).cloned();
    // Undocumented: the old address if nobody names it. The domain's own is the only one that can be meant.
    let Some(old) = source.or(now) else {
        return Err("The domain has no IPv4 address in its zone. Give “source_ip”.".into());
    };
    let ftp_name = format!("ftp.{full}");
    let (mut edit, mut rows) = (vec![], vec![]);
    for r in all.iter().filter(|r| r.data == [old.as_str()]) {
        let value = ftp.as_ref().filter(|_| r.name == ftp_name).unwrap_or(&new);
        if *value == old {
            continue;
        }
        edit.push(Record {
            line_index: Some(r.line_index),
            dname: r.name.clone(),
            ttl: r.ttl,
            record_type: "A".into(),
            data: vec![value.clone()],
        });
        rows.push(json!({
            "zone_name": zone, "record_name": r.name, "record_type": "A", "old_value": old, "new_value": value,
        }));
    }
    if edit.is_empty() {
        c.warn(format!("No record of {domain} had to change."));
        return Ok(json!([]));
    }
    call(c, Op::EditZone { account, zone, serial: Some(serial.into()), add: vec![], edit, remove: vec![] })?;
    Ok(json!(rows))
}
