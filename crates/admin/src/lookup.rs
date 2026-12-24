//! Server functions (API 1) that ask public DNS.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::lookup::{Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Map, json};
use std::net::IpAddr;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("lookupnsip", |c| ipv4(c, "host")),
    ("lookupnsips", both),
    ("resolvedomainname", |c| ipv4(c, "domain")),
    ("set_up_dns_resolver_workarounds", workarounds),
    ("update_reverse_dns_cache", |c| {
        call(c, Op::RememberPointers)?;
        Ok(("OK".into(), None, None))
    }),
    ("validate_current_ptrs", pointers),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Lookup(op))? {
        AnyReply::Lookup(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

/// In public DNS, as everyone else sees it.
fn addresses(c: &Ctx, key: &str) -> Result<(String, Vec<IpAddr>), Stop> {
    let name = c.params.required(key)?.to_owned();
    match call(c, Op::Name { name: name.clone(), mail: false })? {
        Reply::Name(found) => Ok((name, found.addresses)),
        _ => Err(unexpected()),
    }
}

fn ipv4(c: &Ctx, key: &str) -> Handled {
    let (name, all) = addresses(c, key)?;
    match all.iter().find(|a| a.is_ipv4()) {
        Some(ip) => data(json!({ "ip": ip })),
        None => Err(format!("“{name}” has no IPv4 address in public DNS.").into()),
    }
}

fn both(c: &Ctx) -> Handled {
    let (name, all) = addresses(c, "host")?;
    if all.is_empty() {
        return Err(format!("“{name}” has no address in public DNS.").into());
    }
    let mut row = Map::new();
    for (key, ip) in [("ipv4", all.iter().find(|a| a.is_ipv4())), ("ipv6", all.iter().find(|a| a.is_ipv6()))] {
        row.extend(ip.map(|ip| (key.to_owned(), json!(ip))));
    }
    data(row.into())
}

/// The panel asks other name servers itself and has no resolver to configure. So
/// this tells what is wrong, and that nothing was written.
fn workarounds(c: &Ctx) -> Handled {
    let Reply::Obstacles { ipv6, udp } = call(c, Op::Obstacles)? else { return Err(unexpected()) };
    if udp {
        return Err(
            "No name server on the internet answers this server over UDP, and the panel has no way around that. \
                    Allow outgoing UDP packets to port 53 in the firewall."
                .into(),
        );
    }
    let mut flags = Map::new();
    if ipv6 {
        flags.insert("do-ip6".into(), json!("no"));
    }
    let reason = "OK. No configuration was written: the panel asks name servers itself, needs no large answers over \
                  UDP and leaves out IPv6 where the server has none.";
    Ok((reason.into(), Some(json!({ "flags": flags })), None))
}

fn pointers(c: &Ctx) -> Handled {
    match call(c, Op::Pointers { account: None, domains: c.params.list("domain") })? {
        Reply::Pointers(all) => {
            data(json!({ "payload": all.iter().map(panelkeel_uapi::lookup::pointer_check).collect::<Vec<_>>() }))
        }
        _ => Err(unexpected()),
    }
}
