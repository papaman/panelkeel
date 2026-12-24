//! UAPI functions that ask public DNS.

use crate::{Ctx, Handled, Stop, unexpected};
use panelkeel_proto::lookup::{Op, PointerCheck, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};
use std::net::IpAddr;

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Lookup(op))? {
        AnyReply::Lookup(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn domains(c: &Ctx) -> Result<Vec<String>, Stop> {
    let all = c.params.list("domain");
    if all.is_empty() { Err("The “domain” parameter is required.".into()) } else { Ok(all) }
}

/// Any name, because public DNS tells it to everyone.
pub(crate) fn name(c: &Ctx) -> Handled {
    let mut name = c.params.required("domain")?.trim_end_matches('.').to_ascii_lowercase();
    let Reply::Name(found) = call(c, Op::Name { name: name.clone(), mail: true })? else { return Err(unexpected()) };
    let mut lines = vec![];
    // Undocumented: the lines for a name that stands for another one.
    for next in found.aliases {
        lines.push(format!("{name} is an alias for {next}."));
        name = next;
    }
    lines.extend(found.addresses.iter().map(|a| match a {
        IpAddr::V4(a) => format!("{name} has address {a}"),
        IpAddr::V6(a) => format!("{name} has IPv6 address {a}"),
    }));
    // A single point stands for no server at all.
    lines.extend(found.mail.iter().map(|(p, server)| format!("{name} mail is handled by {p} {server}.")));
    if lines.is_empty() {
        c.warn(format!("“{name}” has no addresses and no mail servers in public DNS."));
    }
    Ok(json!(lines))
}

/// The first address of a name.
pub(crate) fn address(c: &Ctx, name: &str) -> Result<Option<IpAddr>, Stop> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    match call(c, Op::Name { name, mail: false })? {
        // Older programs expect the older kind.
        Reply::Name(found) => Ok(found.addresses.iter().find(|a| a.is_ipv4()).or(found.addresses.first()).copied()),
        _ => Err(unexpected()),
    }
}

pub(crate) fn local(c: &Ctx) -> Handled {
    match call(c, Op::Local { account: c.user.into(), domains: domains(c)? })? {
        Reply::Local(all) => Ok(json!(all)),
        _ => Err(unexpected()),
    }
}

pub(crate) fn name_servers(c: &Ctx) -> Handled {
    let op = Op::NameServers { account: c.user.into(), domains: domains(c)? };
    let Reply::NameServers(all) = call(c, op)? else { return Err(unexpected()) };
    let row = |problem: Option<panelkeel_proto::lookup::NotOurs>| {
        problem.map(|p| {
            let kind = if p.unregistered { "domain_not_registered" } else { "unrecognized_nameservers" };
            json!({ "type": kind, "message": p.message })
        })
    };
    Ok(json!(all.into_iter().map(row).collect::<Vec<_>>()))
}

pub(crate) fn pointers(c: &Ctx) -> Handled {
    match call(c, Op::Pointers { account: Some(c.user.into()), domains: domains(c)? })? {
        Reply::Pointers(all) => Ok(all.iter().map(pointer_check).collect()),
        _ => Err(unexpected()),
    }
}

/// Shared with the function for administrators.
pub fn pointer_check(check: &PointerCheck) -> Value {
    let pointer = |p: &panelkeel_proto::lookup::Pointer| json!({ "domain": p.name, "forward_records": p.addresses, "state": p.state(check.address) });
    let mut row = json!({
        "domain": check.domain, "helo": check.helo, "ip_address": check.address,
        "ip_version": if check.address.is_ipv4() { 4 } else { 6 }, "arpa_domain": check.arpa,
        "nameservers": check.nameservers, "ptr_records": check.pointers.iter().map(pointer).collect::<Vec<_>>(),
        "state": check.state(),
    });
    if let Some(e) = &check.error {
        row["error"] = json!(e);
    }
    row
}

/// Our own. The documentation has the screen, and no function for it.
pub(crate) fn route(c: &Ctx) -> Handled {
    let Reply::Route { to, hops, reached } = call(c, Op::Route { account: c.user.into() })? else {
        return Err(unexpected());
    };
    let hops = hops.iter().map(|h| {
        let address = h.address.map(|a| a.to_string()).unwrap_or_default();
        json!({ "address": address, "milliseconds": h.milliseconds })
    });
    Ok(json!({ "to": to, "reached": reached as u8, "hops": hops.collect::<Vec<_>>() }))
}
