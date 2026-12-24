//! Server functions (API 1) for servers that copy zones from each other.
//!
//! The documentation describes the functions of other products' clusters only in part, and
//! they carry the credentials of a whole server. Ours give a partner nothing but zones.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::dns::{Op, PartnerInfo, PartnerOp, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("cluster_member_has_trust_with", has_trust),
    ("panelkeel_add_dns_partner", add),
    ("panelkeel_change_dns_partner", change),
    ("panelkeel_check_dns_partners", check),
    ("panelkeel_dns_partner_zones", zones),
    ("panelkeel_dns_partners", list),
    ("panelkeel_remove_dns_partner", remove),
    ("set_nameserver", set_nameserver),
];

fn call(c: &Ctx, op: PartnerOp) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(Op::Partner(op)))? {
        AnyReply::Dns(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn partners(c: &Ctx, op: PartnerOp) -> Result<(bool, Vec<PartnerInfo>), Stop> {
    let Reply::Partners { ready, partners } = call(c, op)? else { return Err(unexpected()) };
    Ok((ready, partners))
}

fn shown(c: &Ctx, op: PartnerOp) -> Handled {
    let (ready, all) = partners(c, op)?;
    let row = |p: &PartnerInfo| {
        json!({
            "id": p.id, "name": p.name, "address": p.address, "port": p.port,
            "sends": p.sends as u8, "receives": p.receives as u8,
            "zones": p.zones, "refused": p.refused, "news": p.news.unwrap_or(0),
        })
    };
    data(json!({ "ready": ready as u8, "partners": all.iter().map(row).collect::<Vec<Value>>() }))
}

fn list(c: &Ctx) -> Handled {
    shown(c, PartnerOp::List)
}

fn check(c: &Ctx) -> Handled {
    shown(c, PartnerOp::Check)
}

fn zones(c: &Ctx) -> Handled {
    let Reply::PartnerZones { zones, refused } = call(c, PartnerOp::Zones { id: c.params.required("id")?.into() })?
    else {
        return Err(unexpected());
    };
    let refused: Vec<_> = refused.iter().map(|(zone, reason)| json!({ "zone": zone, "reason": reason })).collect();
    data(json!({ "zones": zones, "refused": refused }))
}

fn port(c: &Ctx) -> Result<Option<u16>, String> {
    c.params.text("port").map(|p| p.parse().map_err(|_| "“port” is not a valid number.".to_owned())).transpose()
}

fn add(c: &Ctx) -> Handled {
    let p = c.params;
    let op = PartnerOp::Add {
        name: p.required("name")?.into(),
        address: p.required("address")?.into(),
        port: port(c)?,
        sends: p.flag("sends")?.unwrap_or(true),
        receives: p.flag("receives")?.unwrap_or(true),
        key: p.text("key").map(|k| Secret(k.into())),
    };
    let Reply::PartnerAdded { id, key } = call(c, op)? else { return Err(unexpected()) };
    let reason = match key {
        Some(_) => "Added the server. Enter this key there. It is not shown again.",
        None => "Added the server.",
    };
    Ok((reason.into(), Some(json!({ "id": id, "key": key.map_or(String::new(), |k| k.0) })), None))
}

fn change(c: &Ctx) -> Handled {
    let p = c.params;
    let op = PartnerOp::Change {
        id: p.required("id")?.into(),
        name: p.text("name").map(Into::into),
        address: p.text("address").map(Into::into),
        port: port(c)?,
        sends: p.flag("sends")?,
        receives: p.flag("receives")?,
    };
    call(c, op)?;
    Ok(("Saved.".into(), None, None))
}

fn remove(c: &Ctx) -> Handled {
    call(c, PartnerOp::Remove { id: c.params.required("id")?.into() })?;
    Ok(("Removed the server, and the copies of its zones.".into(), None, None))
}

/// Whether the partner may bring its zones here.
fn has_trust(c: &Ctx) -> Handled {
    let hosts = [Some(c.params.required("host")?), c.params.text("althost")];
    let (_, all) = partners(c, PartnerOp::List)?;
    let trusted = all.iter().any(|p| p.receives && hosts.contains(&Some(p.address.as_str())));
    data(json!({ "has_trust": trusted as u8 }))
}

fn set_nameserver(c: &Ctx) -> Handled {
    let (ready, _) = partners(c, PartnerOp::List)?;
    match c.params.required("nameserver")?.to_ascii_lowercase().as_str() {
        "powerdns" if ready => {
            data(json!({ "message": "PowerDNS is the name server of this server already.", "nameserver": "powerdns" }))
        }
        "powerdns" => Err("PowerDNS is not set up on this server. Run the panel's setup again.".into()),
        "bind" | "disabled" => Err("This panel works with PowerDNS only.".into()),
        _ => Err("“nameserver” must be PowerDNS, BIND or Disabled.".into()),
    }
}
