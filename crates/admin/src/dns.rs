//! Server functions (API 1) for DNS zones and records.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::dns::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use panelkeel_uapi::records::{class, dumped, ttl, values};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("adddns", add_zone),
    ("addzonerecord", add_record),
    ("dumpzone", dump_zone),
    ("editzonerecord", edit_record),
    ("export_zone_files", export_zones),
    ("get_nameserver_config", nameservers),
    ("getzonerecord", get_record),
    ("has_local_authority", authority),
    ("is_alias_available", alias),
    ("is_https_available", https),
    ("is_svcb_available", svcb),
    ("killdns", kill_zone),
    ("listmxs", list_mxs),
    ("listzones", list_zones),
    ("mass_edit_dns_zone", mass_edit_zone),
    ("panelkeel_clean_dns", clean),
    ("panelkeel_dns_templates", templates),
    ("panelkeel_name_server_report", name_server_report),
    ("panelkeel_remove_dns_template", remove_template),
    ("panelkeel_save_dns_template", save_template),
    ("panelkeel_set_zone_ttl", set_ttl),
    ("parse_dns_zone", parse_zone),
    ("removezonerecord", remove_record),
    ("resetzone", reset_zone),
    ("savemxs", save_mx),
    ("update_nameservers_config", set_nameservers),
];

fn set_ttl(c: &Ctx) -> Handled {
    let ttl = c.params.required("ttl")?.parse().map_err(|_| "“ttl” must be a number of seconds.")?;
    let zones = c.params.list("zone");
    let count = zones.len();
    change(
        c,
        Op::SetTtl { zones, ttl },
        format!("Every record now has a time to live of {ttl} seconds. Zones: {count}."),
    )
}

fn clean(c: &Ctx) -> Handled {
    let Reply::Cleaned { repaired, removed, served } = call(c, Op::CleanUp)? else { return Err(unexpected()) };
    let reason = if served { "OK" } else { "No supported name server runs here, so there was nothing to clean up." };
    Ok((reason.into(), Some(json!({ "repaired": repaired, "removed": removed })), None))
}

fn name_server_report(c: &Ctx) -> Handled {
    let Reply::NameServerReport(all) = call(c, Op::NameServerReport)? else { return Err(unexpected()) };
    let row = |n: &NameServerUse| {
        let address = n.address.as_deref().unwrap_or_default();
        json!({ "name": n.name, "address": address, "configured": n.configured as u8, "zones": n.zones })
    };
    data(json!({ "name_servers": all.iter().map(row).collect::<Vec<_>>() }))
}

/// The fields of the `createacct` answer.
pub fn nameserver_fields(dns: &Created) -> impl Iterator<Item = (String, Value)> {
    dns.nameservers.iter().zip(["", "2", "3", "4"]).flat_map(|((name, address), n)| {
        [("nameserver", name), ("nameservera", address), ("nameserverentry", name)]
            .map(|(k, v)| (format!("{k}{n}"), json!(v)))
    })
}

/// What the raw output of `createacct` says about DNS.
pub fn report(dns: &Created) -> String {
    let mut out: String =
        dns.nameservers.iter().filter(|(n, _)| !n.is_empty()).map(|(n, _)| format!("NameServer: {n}\n")).collect();
    if out.is_empty() {
        out += "NameServer: none configured, see update_nameservers_config\n";
    }
    if !dns.served {
        out += "DNS zone: saved, but not served, because no supported name server is running here\n";
    }
    out
}

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(op))? {
        AnyReply::Dns(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

/// Runs a change and says if no name server answers with it.
fn change(c: &Ctx, op: Op, reason: String) -> Handled {
    let Reply::Changed { served, .. } = call(c, op)? else { return Err(unexpected()) };
    let note = if served { "" } else { " No supported name server is running here, so the zone is not served." };
    Ok((reason + note, None, None))
}

fn add_zone(c: &Ctx) -> Handled {
    let p = c.params;
    let zone = p.required("domain")?.to_owned();
    let template = p.text("template").map_or(Template::Standard, Template::named);
    let owner = p.text("trueowner").map(str::to_owned);
    let reason = format!("Added the zone {zone}{}.", owner.as_ref().map_or(String::new(), |o| format!(" for {o}")));
    let (ip, ipv6) = (p.required("ip")?.into(), p.text("ipv6").map(Into::into));
    change(c, Op::AddZone { zone, ip, ipv6, template, owner }, reason)
}

fn kill_zone(c: &Ctx) -> Handled {
    let zone = c.params.required("domain")?.to_owned();
    let raw = format!("{zone}: zone removed\n");
    call(c, Op::RemoveZone { zone })?;
    Ok(("Zone removed".into(), None, Some(raw)))
}

fn reset_zone(c: &Ctx) -> Handled {
    let p = c.params;
    let zone = p.text("domain").or_else(|| p.text("zone")).ok_or("Give a domain or a zone.")?.to_owned();
    let reason = format!("The zone {zone} has its default records again.");
    change(c, Op::ResetZone { zone: Some(zone), owner: p.text("user").map(Into::into) }, reason)
}

fn list_zones(c: &Ctx) -> Handled {
    let Reply::Zones(names) = call(c, Op::ListZones)? else { return Err(unexpected()) };
    let rows: Vec<_> = names.iter().map(|n| json!({ "domain": n, "zonefile": format!("{n}.db") })).collect();
    data(json!({ "zone": rows }))
}

fn export_zones(c: &Ctx) -> Handled {
    let zones = c.params.list("zone");
    if zones.is_empty() {
        return Err("Give at least one “zone”.".into());
    }
    let mut rows = vec![];
    for zone in zones {
        let Reply::Text(text) = call(c, Op::ZoneText { zone: zone.clone() })? else { return Err(unexpected()) };
        rows.push(json!({ "zone": zone, "text_b64": text }));
    }
    data(json!({ "payload": rows }))
}

fn authority(c: &Ctx) -> Handled {
    let mut rows = vec![];
    for name in panelkeel_uapi::dnssec::domains(c.params)? {
        let answer = match call(c, Op::Authority { account: None, name: name.clone() }) {
            Ok(Reply::Authority(a)) => Ok(a),
            Ok(_) => return Err(unexpected()),
            Err(Stop::Message(m)) => Err(m),
            Err(denied) => return Err(denied),
        };
        rows.push(panelkeel_uapi::dns::authority_row(&name, answer));
    }
    data(json!({ "records": rows }))
}

fn alias(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    data(panelkeel_uapi::dns::alias_answer())
}

fn https(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    data(panelkeel_uapi::dns::unavailable("https"))
}

fn svcb(c: &Ctx) -> Handled {
    c.call(AnyOp::Privileges)?;
    data(panelkeel_uapi::dns::unavailable("svcb"))
}

fn templates(c: &Ctx) -> Handled {
    let Reply::Templates(all) = call(c, Op::Templates)? else { return Err(unexpected()) };
    let row = |t: &TemplateText| {
        json!({
            "name": t.name, "text": t.text, "built_in": t.built_in as u8,
            "changed": t.changed as u8, "zones": t.zones,
        })
    };
    data(json!({ "templates": all.iter().map(row).collect::<Vec<_>>() }))
}

fn save_template(c: &Ctx) -> Handled {
    let (name, text) = (c.params.required("name")?.to_owned(), c.params.required("text")?.to_owned());
    let reason = format!("Saved the template {name}. It is for new zones and for those that are reset.");
    call(c, Op::SetTemplate { name, text: Some(text) })?;
    Ok((reason, None, None))
}

fn remove_template(c: &Ctx) -> Handled {
    let name = c.params.required("name")?.to_owned();
    let reason = match Template::named(&name) {
        Template::Own(_) => format!("Removed the template {name}."),
        _ => format!("The template {name} is as it was when the panel was installed."),
    };
    call(c, Op::SetTemplate { name, text: None })?;
    Ok((reason, None, None))
}

fn parse_zone(c: &Ctx) -> Handled {
    let op = Op::ParseZone { account: None, zone: c.params.required("zone")?.into() };
    let Reply::Lines(lines) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "payload": lines }))
}

fn mass_edit_zone(c: &Ctx) -> Handled {
    let p = c.params;
    let (zone, serial) = (p.required("zone")?, p.required("serial")?);
    let op = mass_edit(None, zone, serial, &p.list("add"), &p.list("edit"), &p.list("remove"))?;
    let Reply::Changed { serial, .. } = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "new_serial": serial }))
}

fn records(c: &Ctx, zone: &str, only_mx: bool) -> Result<(u32, Vec<StoredRecord>), Stop> {
    match call(c, Op::Records { account: None, zone: zone.into(), only_mx })? {
        Reply::Records { serial, records } => Ok((serial, records)),
        _ => Err(unexpected()),
    }
}

fn dump_zone(c: &Ctx) -> Handled {
    let zone = c.params.text("domain").or_else(|| c.params.text("zone")).ok_or("Give a domain or a zone.")?;
    let rows: Vec<_> = records(c, zone, false)?.1.iter().map(dumped).collect();
    // Comments and directives have no documented shape here, so only their line numbers show.
    data(json!({ "zone": rows }))
}

/// The serial number of the zone, and the record at the 1-based line in `parameter`.
fn at_line(c: &Ctx, zone: &str, parameter: &str) -> Result<(u32, StoredRecord), Stop> {
    let line: u32 =
        c.params.required(parameter)?.parse().map_err(|_| format!("“{parameter}” must be a line number."))?;
    let (serial, all) = records(c, zone, false)?;
    let found = all.into_iter().find(|r| Some(r.line_index) == line.checked_sub(1));
    Ok((serial, found.ok_or_else(|| format!("No record starts at line {line}."))?))
}

fn get_record(c: &Ctx) -> Handled {
    let (_, record) = at_line(c, c.params.required("domain")?, "line")?;
    data(json!({ "record": [dumped(&record)] }))
}

fn list_mxs(c: &Ctx) -> Handled {
    let rows: Vec<_> = records(c, c.params.required("domain")?, true)?.1.iter().map(dumped).collect();
    data(json!({ "record": rows }))
}

fn edit(zone: &str, serial: Option<u64>) -> Op {
    Op::EditZone { account: None, zone: zone.into(), serial, add: vec![], edit: vec![], remove: vec![] }
}

fn add(c: &Ctx, zone: &str, record: Record, note: &str) -> Handled {
    let mut op = edit(zone, None);
    if let Op::EditZone { add, .. } = &mut op {
        add.push(record);
    }
    change(c, op, format!("Record added to {zone}.{note}"))
}

fn add_record(c: &Ctx) -> Handled {
    let p = c.params;
    class(p)?;
    let record_type = p.required("type")?.to_ascii_uppercase();
    // PTR records name their reverse zone separately.
    let zone = p.text("zone").filter(|_| record_type == "PTR").or(p.text("domain")).ok_or("A domain is required.")?;
    let record = Record {
        line_index: None,
        dname: p.required("name")?.into(),
        ttl: ttl(p, 86400)?,
        data: values(p, &record_type, None)?,
        record_type,
    };
    // Listed as required without a description. The place of a record has no meaning in DNS.
    let note = if p.text("line").is_some() { " “line” had no effect: new records go to the end." } else { "" };
    add(c, zone, record, note)
}

fn save_mx(c: &Ctx) -> Handled {
    let p = c.params;
    class(p)?;
    let record = Record {
        line_index: None,
        dname: p.required("name")?.into(),
        ttl: ttl(p, 14400)?,
        record_type: "MX".into(),
        data: vec![p.required("preference")?.into(), p.required("exchange")?.into()],
    };
    add(c, p.required("domain")?, record, "")
}

fn edit_record(c: &Ctx) -> Handled {
    let p = c.params;
    class(p)?;
    let zone = p.required("domain")?;
    let (serial, old) = at_line(c, zone, "line")?;
    let record_type = p.text("type").unwrap_or(&old.record_type).to_ascii_uppercase();
    p.required("ttl")?;
    let record = Record {
        line_index: Some(old.line_index),
        dname: p.text("name").unwrap_or(&old.name).into(),
        ttl: ttl(p, old.ttl)?,
        data: values(p, &record_type, Some(&old))?,
        record_type,
    };
    // The serial number makes sure that the line still means the same record.
    let mut op = edit(zone, Some(serial.into()));
    if let Op::EditZone { edit, .. } = &mut op {
        edit.push(record);
    }
    change(c, op, format!("Record changed in {zone}."))
}

fn remove_record(c: &Ctx) -> Handled {
    let zone = c.params.required("zone")?;
    let (current, old) = at_line(c, zone, "line")?;
    let serial = match c.params.text("serialnum") {
        None => current.into(),
        Some(s) => s.parse().map_err(|_| "“serialnum” must be a whole number.".to_owned())?,
    };
    let mut op = edit(zone, Some(serial));
    if let Op::EditZone { remove, .. } = &mut op {
        remove.push(old.line_index);
    }
    change(c, op, format!("Record removed from {zone}."))
}

fn nameservers(c: &Ctx) -> Handled {
    let Reply::NameServers(all) = call(c, Op::NameServers)? else { return Err(unexpected()) };
    data(json!({ "nameservers": all.iter().filter(|n| !n.is_empty()).collect::<Vec<_>>() }))
}

fn set_nameservers(c: &Ctx) -> Handled {
    let new = ["nameserver", "nameserver2", "nameserver3", "nameserver4"].map(|k| c.params.text(k).map(Into::into));
    if new.iter().all(Option::is_none) {
        return Err("Give at least one name server.".into());
    }
    call(c, Op::SetNameServers(new))?;
    Ok(("Name servers saved. Existing zones keep theirs until they are reset.".into(), None, None))
}
