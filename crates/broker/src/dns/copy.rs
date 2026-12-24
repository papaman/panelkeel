//! The DNS zones of one account, for its backups.

use super::{StoredZone, change, defaults, find, is_address6, may_have, put, today, with_address6};
use crate::backup::{Move, Notes};
use crate::zone::Zone;
use crate::{Inner, internal, ipv6, mail, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::dns::{Record, StoredRecord, Template};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

const MODULE: &str = "ZoneFile";
/// More than any account needs. Checking takes time while others wait.
const MOST_RECORDS: usize = 20_000;

/// The zone files, by zone.
pub(crate) type Copy = BTreeMap<String, String>;

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let mine = p.store.state.dns.zones.iter().filter(|(_, z)| z.owner == user);
    mine.map(|(n, z)| (n.clone(), z.text.clone())).collect()
}

/// Reads the records and writes them anew, so nothing else of an archive's text reaches the name server.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, copy: Copy, notes: &mut Notes) {
    for (name, text) in copy {
        match one(p, to, &name, &text, notes) {
            Ok(()) => notes.add(MODULE, Outcome::Restored, format!("The zone {name} was restored.")),
            Err(e) => {
                notes.failure::<()>(MODULE, &format!("The zone {name}"), Err(e));
            }
        }
    }
    if let Err(e) = mail::refresh(p) {
        panelkeel_log::error!("mail: the new routing is not in use: {e}");
    }
}

fn one<S: system::System>(
    p: &mut Inner<S>,
    to: &Move,
    name: &str,
    text: &str,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let name = crate::validate::domain(name).map_err(Failure::Rejected)?;
    let old = Zone::parse(&name, text).map_err(Failure::Rejected)?;
    let there = p.store.state.dns.zones.get(&name).cloned();
    let ip = to.ip.parse().map_err(|_| Failure::Rejected("The account has no valid IPv4 address.".into()))?;
    let base = match there {
        Some(z) if z.owner == to.user => z,
        _ => {
            may_have(p, &to.user, &name, crate::domains::By::Checked)?;
            let ipv6 = ipv6::of(&p.store.state, &to.user);
            StoredZone { owner: to.user.clone(), ip, ipv6, template: Template::Standard, text: String::new() }
        }
    };
    let fresh = Zone::new(&name, &defaults(p, &to.user, base.ip, base.ipv6, &base.template)?, today())
        .map_err(Failure::Rejected)?;
    let root = format!("{name}.");
    let made: Vec<String> = fresh.stored().iter().map(|r| r.name.clone()).collect();
    // This server's own name servers and start of authority stay.
    let ours = |r: &StoredRecord| r.record_type == "SOA" || r.record_type == "NS" && r.name == root;
    let mut moved = 0;
    let mut add = Vec::new();
    let mut foreign = Vec::new();
    let mut without = 0;
    for r in old.stored() {
        if ours(&r) {
            if r.record_type == "NS" && !fresh.stored().iter().any(|f| f.record_type == "NS" && f.data == r.data) {
                foreign.push(r.data.concat());
            }
            continue;
        }
        let may_move = !to.options.only_own_records || made.contains(&r.name);
        if may_move && is_gone(&r, to) {
            without += 1;
            continue;
        }
        let data: Vec<String> =
            r.data.iter().map(|d| if may_move { address(&r.record_type, d, to) } else { d.clone() }).collect();
        moved += usize::from(data != r.data);
        add.push(Record { line_index: None, dname: r.name, ttl: r.ttl, record_type: r.record_type, data });
    }
    if add.len() > MOST_RECORDS {
        return Err(Failure::Rejected(format!("It has more than {MOST_RECORDS} records.")));
    }
    let remove: Vec<u32> = fresh.stored().iter().filter(|r| !ours(r)).map(|r| r.line_index).collect();
    let new = fresh.edit(&add, &[], &remove, today()).or_else(|_| {
        // Only then one by one, because this takes much longer.
        let mut zone = fresh.edit(&[], &[], &remove, today())?;
        for record in &add {
            match zone.edit(std::slice::from_ref(record), &[], &[], today()) {
                Ok(z) => zone = z,
                Err(e) => {
                    let text = format!("{}: the {} record was left out. {e}", record.dname, record.record_type);
                    notes.add(MODULE, Outcome::Failed, text);
                }
            }
        }
        Ok(zone)
    });
    let mut new = new.map_err(Failure::Rejected)?;
    if to.ipv6.is_some() {
        // The archive can come from a time or a server without IPv6.
        new = with_address6(p, &new, &to.ip, None, to.ipv6)?.unwrap_or(new);
    }
    if p.store.state.dns.zones.contains_key(&name) {
        let (name, stored, _) = find(p, Some(&to.user), &name)?;
        change(p, name, stored, &new)?;
    } else {
        let stored = StoredZone { text: new.text().into(), ..base };
        put(p, [(name.clone(), Some(stored))]).map_err(internal("publish the zone"))?;
    }
    if moved > 0 {
        let text = format!("{name}: {moved} records had the address {} and now have {}.", to.old_ip, to.ip);
        notes.add(MODULE, Outcome::Altered, text);
    }
    if without > 0 {
        let text = format!(
            "{name}: {without} records with the account's old IPv6 address were left out, because it has none here."
        );
        notes.add(MODULE, Outcome::Altered, text);
    }
    if !foreign.is_empty() {
        let text = format!("{name}: the zone now names this server's name servers, not {}.", foreign.join(", "));
        notes.add(MODULE, Outcome::Altered, text);
    }
    Ok(())
}

/// Changes an address in every zone of the account, for a move to another server or back. All zones or none.
pub(crate) fn readdress<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    from: Ipv4Addr,
    to: Ipv4Addr,
) -> Result<BTreeMap<String, u64>, Failure> {
    let here = p.account(user)?.ip.clone();
    // The other server has other IPv6 addresses or none. Visitors would still come here with ours.
    let v6 = ipv6::of(&p.store.state, user);
    let (leaves, returns) = (from.to_string() == here, to.to_string() == here);
    let to = Move { old_ip: from.to_string(), ip: to.to_string(), ..Move::default() };
    let (mut counts, mut changes) = (BTreeMap::new(), Vec::new());
    for name in p.store.state.dns.zones.iter().filter(|(_, z)| z.owner == user).map(|(n, _)| n) {
        let (name, stored, zone) = find(p, Some(user), name)?;
        let mut edits = Vec::new();
        for r in zone.stored() {
            let data: Vec<String> = r.data.iter().map(|d| address(&r.record_type, d, &to)).collect();
            if data != r.data {
                let line_index = Some(r.line_index);
                edits.push(Record { line_index, dname: r.name, ttl: r.ttl, record_type: r.record_type, data });
            }
        }
        counts.insert(name.clone(), edits.len() as u64);
        if !edits.is_empty() {
            let mut new = zone.edit(&[], &edits, &[], today()).map_err(Failure::Rejected)?;
            if v6.is_some() && (leaves || returns) {
                let (old, now) = if leaves { (v6, None) } else { (None, v6) };
                new = with_address6(p, &new, &here, old, now)?.unwrap_or(new);
            }
            changes.push((name, Some(StoredZone { text: new.text().into(), ..stored })));
        }
    }
    if !changes.is_empty() {
        put(p, changes).map_err(internal("publish the zones"))?;
    }
    Ok(counts)
}

/// How the records of a zone file look here, without the start of authority and the zone's own name servers.
pub(crate) fn records(name: &str, text: &str, to: &Move) -> Result<BTreeSet<(String, String, Vec<String>)>, String> {
    let root = format!("{name}.");
    let all = Zone::parse(name, text)?.stored().into_iter();
    let all = all.filter(|r| r.record_type != "SOA" && !(r.record_type == "NS" && r.name == root));
    Ok(all
        .filter(|r| !is_gone(r, to))
        .map(|r| {
            let data = r.data.iter().map(|d| address(&r.record_type, d, to)).collect();
            (r.name, r.record_type, data)
        })
        .collect())
}

/// Whether the record leads to an IPv6 address that the account had, and has no other instead.
fn is_gone(r: &StoredRecord, to: &Move) -> bool {
    to.ipv6.is_none() && to.old_ipv6.is_some_and(|old| is_address6(r, old))
}

/// The account's old address becomes its new one, also where a record says who may send mail.
fn address(kind: &str, value: &str, to: &Move) -> String {
    match kind {
        "AAAA" => match (to.old_ipv6, to.ipv6) {
            (Some(old), Some(new)) if value.parse() == Ok(old) => new.to_string(),
            _ => value.into(),
        },
        _ if to.old_ip.is_empty() || to.old_ip == to.ip => value.into(),
        "A" if value == to.old_ip => to.ip.clone(),
        "TXT" if value.starts_with("v=spf1 ") => {
            let part = |w: &str| {
                if w.trim_start_matches('+') == format!("ip4:{}", to.old_ip) {
                    w.replace(&to.old_ip, &to.ip)
                } else {
                    w.into()
                }
            };
            value.split(' ').map(part).collect::<Vec<_>>().join(" ")
        }
        _ => value.into(),
    }
}

/// A zone that did not go with its domain.
pub(crate) fn drop_zone<S: system::System>(p: &mut Inner<S>, name: &str) -> Result<(), Failure> {
    if !p.store.state.dns.zones.contains_key(name) {
        return Ok(());
    }
    put(p, [(name.to_owned(), None)]).map(|_| ()).map_err(internal("remove the zone"))
}
