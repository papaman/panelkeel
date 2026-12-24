//! The administrator's functions for greylisting and the other parts of the protection.

mod hardening;
pub(crate) mod rule_sets;
mod viruses;

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::object;
use panelkeel_proto::protection::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("allow_all_whm_root_access", hardening::allow_root),
    ("cpgreylist_is_server_netblock_trusted", neighbours),
    ("cpgreylist_list_entries_for_common_mail_provider", provider_entries),
    ("cpgreylist_load_common_mail_providers_config", |c| data(providers(&greylist(c)?))),
    ("cpgreylist_save_common_mail_providers_config", save_providers),
    ("cpgreylist_status", status),
    ("cpgreylist_trust_entries_for_common_mail_provider", |c| trust_providers(c, true)),
    ("cpgreylist_untrust_entries_for_common_mail_provider", |c| trust_providers(c, false)),
    ("create_cpgreylist_trusted_host", trust_hosts),
    ("delete_cpgreylist_trusted_host", distrust_hosts),
    ("disable_cpgreylist", |c| switch(c, false)),
    ("enable_cpgreylist", |c| switch(c, true)),
    ("fetch_security_advice", hardening::advice),
    ("get_countries_with_known_ip_ranges", hardening::countries),
    ("load_cpgreylist_config", |c| data(config(&greylist(c)?))),
    ("modsec_add_vendor", rule_sets::add),
    ("modsec_disable_vendor_updates", |c| rule_sets::follow(c, false)),
    ("modsec_enable_vendor_updates", |c| rule_sets::follow(c, true)),
    ("modsec_preview_vendor", rule_sets::preview),
    ("modsec_remove_vendor", rule_sets::remove),
    ("modsec_report_rule", rule_sets::report),
    ("modsec_update_vendor", rule_sets::update),
    ("panelkeel_hardening", hardening::show),
    ("panelkeel_port_rules", hardening::ports),
    ("panelkeel_set_administrator", hardening::set_administrator),
    ("panelkeel_set_hardening", hardening::set),
    ("panelkeel_set_port_rules", hardening::set_ports),
    ("panelkeel_set_scan_paths", viruses::set_account),
    ("panelkeel_set_virus_settings", viruses::set),
    ("panelkeel_virus_settings", viruses::show),
    ("read_cpgreylist_deferred_entries", entries),
    ("read_cpgreylist_trusted_hosts", trusted_hosts),
    ("restrict_whm_root_access", hardening::restrict_root),
    ("save_cpgreylist_config", save_config),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Protection(op))? {
        AnyReply::Protection(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn greylist(c: &Ctx) -> Result<Greylist, Stop> {
    match call(c, Op::Greylist)? {
        Reply::Greylist(g) => Ok(*g),
        _ => Err(unexpected()),
    }
}

fn time(seconds: i64) -> String {
    let time = chrono::DateTime::from_timestamp(seconds, 0).unwrap_or_default();
    time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// These describe a pool of processes that this server does not have. Its program answers all by itself.
const CHILDREN: [&str; 2] = ["child_timeout_secs", "max_child_procs"];

fn config(g: &Greylist) -> Value {
    json!({ "cpgreylist_config": {
        "is_enabled": g.enabled as u8, "is_exim_enabled": g.mail as u8, "spf_bypass": g.spf as u8,
        "initial_block_time_mins": g.times.initial, "must_try_time_mins": g.times.must_try,
        "record_exp_time_mins": g.times.remember, "purge_interval_mins": g.times.purge,
        "child_timeout_secs": 5, "max_child_procs": 1,
    } })
}

fn status(c: &Ctx) -> Handled {
    let g = greylist(c)?;
    data(json!({ "is_enabled": g.enabled as u8, "is_exim_enabled": g.mail as u8, "service": "cPGreyList" }))
}

fn switch(c: &Ctx, on: bool) -> Handled {
    call(c, Op::SetGreylist(GreylistChange { enabled: Some(on), ..Default::default() }))?;
    Ok(("OK".into(), None, None))
}

fn save_config(c: &Ctx) -> Handled {
    let number = |name: &str| match c.params.text(name) {
        None => Ok(None),
        Some(text) => text.parse::<u32>().map(Some).map_err(|_| format!("“{name}” must be a whole number.")),
    };
    let change = GreylistChange {
        enabled: None,
        spf: c.params.flag("spf_bypass")?,
        initial: number("initial_block_time_mins")?,
        must_try: number("must_try_time_mins")?,
        remember: number("record_exp_time_mins")?,
        purge: number("purge_interval_mins")?,
    };
    let mut ignored = vec![];
    for name in CHILDREN {
        if number(name)?.is_some() {
            ignored.push(name);
        }
    }
    let numbers = [change.initial, change.must_try, change.remember, change.purge];
    let nothing = change.spf.is_none() && numbers.iter().all(Option::is_none);
    if nothing && ignored.is_empty() {
        return Err("Give at least one setting.".into());
    }
    let Reply::Greylist(g) = call(c, Op::SetGreylist(change))? else { return Err(unexpected()) };
    let mut reason = "OK".to_owned();
    if !ignored.is_empty() {
        let names = ignored.join(", ");
        reason = format!("This server needs no other processes for this, so these had no effect: {names}.");
    }
    Ok((reason, Some(config(&g)), None))
}

fn entries(c: &Ctx) -> Handled {
    let Reply::Entries { entries, zone, offset } = call(c, Op::GreylistEntries)? else { return Err(unexpected()) };
    let rows: Vec<Value> = entries
        .entries
        .iter()
        .map(|e| {
            json!({
                "id": e.id, "sender_ip": e.ip, "from_addr": e.from, "to_addr": e.to,
                "create_time": time(e.created), "block_exp_time": time(e.blocked_until),
                "must_retry_by": time(e.retry_until), "record_exp_time": time(e.expires),
                "deferred_count": e.deferred, "accepted_count": e.accepted,
            })
        })
        .collect();
    data(json!({
        "limit": rows.len(), "offset": 0, "total_rows": entries.total,
        "server_timezone": zone, "server_tzoffset": offset, "greylist_deferred_entries": rows,
    }))
}

fn host_row(h: &TrustedHost) -> Value {
    json!({ "id": h.id, "host_ip": h.host, "comment": h.comment, "create_time": time(h.created) })
}

fn trusted_hosts(c: &Ctx) -> Handled {
    data(json!({ "greylist_trusted_hosts": greylist(c)?.trusted.iter().map(host_row).collect::<Vec<_>>() }))
}

fn hosts(c: &Ctx, op: impl FnOnce(Vec<String>) -> Op) -> Result<(Vec<TrustedHost>, BTreeMap<String, String>), Stop> {
    let all = c.params.list("ip");
    if all.is_empty() {
        return Err("The “ip” parameter is required.".into());
    }
    match call(c, op(all))? {
        Reply::Hosts { done, failed } if done.is_empty() => {
            let why = failed.iter().map(|(ip, why)| format!("{}: {why}", ip.escape_debug())).collect::<Vec<_>>();
            Err(format!("Nothing was changed. {}", why.join(" ")).into())
        }
        Reply::Hosts { done, failed } => Ok((done, failed)),
        _ => Err(unexpected()),
    }
}

fn trust_hosts(c: &Ctx) -> Handled {
    let comment = c.params.get("comment").unwrap_or_default();
    let (done, failed) =
        hosts(c, |all| Op::TrustHosts { hosts: all.into_iter().map(|ip| (ip, comment.to_owned())).collect() })?;
    let rows = done.iter().map(host_row).collect::<Vec<_>>();
    data(json!({ "comment": comment, "ips_added": rows, "ips_failed": failed }))
}

fn distrust_hosts(c: &Ctx) -> Handled {
    let (done, failed) = hosts(c, |hosts| Op::DistrustHosts { hosts })?;
    data(json!({ "ips_removed": done.iter().map(|h| &h.host).collect::<Vec<_>>(), "ips_failed": failed }))
}

fn neighbours(c: &Ctx) -> Handled {
    let blocks = greylist(c)?.neighbours.into_iter().map(|(range, on)| (range, json!(on as u8)));
    data(json!({ "ip_blocks": object(blocks) }))
}

fn providers(g: &Greylist) -> Value {
    let rows = g.providers.iter().map(|p| {
        let row = json!({ "autoupdate": p.update as u8, "display_name": p.name, "is_trusted": p.trusted as u8 });
        (p.key.clone(), row)
    });
    json!({ "autotrust_new_common_mail_providers": g.trust_new as u8, "common_mail_providers": object(rows) })
}

fn save_providers(c: &Ctx) -> Handled {
    const NEW: &str = "autotrust_new_common_mail_providers";
    let mut update = BTreeMap::new();
    for (name, _) in c.params.pairs().filter(|(n, _)| *n != NEW && !n.starts_with("api.")) {
        update.extend(c.params.flag(name)?.map(|on| (name.to_owned(), on)));
    }
    let trust_new = c.params.flag(NEW)?;
    if trust_new.is_none() && update.is_empty() {
        return Err("Give at least one setting.".into());
    }
    match call(c, Op::SetProviders { trust: BTreeMap::new(), update, trust_new })? {
        Reply::Greylist(g) => data(providers(&g)),
        _ => Err(unexpected()),
    }
}

/// The providers that were asked for, and those that do not exist.
fn chosen(c: &Ctx, g: &Greylist) -> Result<(Vec<Provider>, BTreeMap<String, String>), Stop> {
    let all = c.params.list("provider");
    if all.is_empty() {
        return Err("The “provider” parameter is required.".into());
    }
    let (mut found, mut failed) = (vec![], BTreeMap::new());
    for key in all {
        match g.providers.iter().find(|p| p.key == key) {
            Some(p) => found.push(p.clone()),
            None => _ = failed.insert(key, "There is no such mail provider in the list.".to_owned()),
        }
    }
    Ok((found, failed))
}

fn provider_entries(c: &Ctx) -> Handled {
    let g = greylist(c)?;
    let (found, failed) = chosen(c, &g)?;
    let rows = found.iter().map(|p| {
        let number = g.providers.iter().position(|o| o.key == p.key).map_or(0, |n| n + 1);
        let ips = p.hosts.iter().map(|host| {
            json!({
                "host_ip": host, "is_trusted": p.trusted as u8, "provider_id": number, "create_time": time(p.updated),
            })
        });
        (p.key.clone(), json!({ "ips": ips.collect::<Vec<_>>() }))
    });
    data(json!({ "providers": object(rows), "providers_failed": failed }))
}

fn trust_providers(c: &Ctx, on: bool) -> Handled {
    let (found, failed) = chosen(c, &greylist(c)?)?;
    if found.is_empty() {
        return Err("There is no such mail provider in the list.".into());
    }
    let trust = found.iter().map(|p| (p.key.clone(), on)).collect();
    call(c, Op::SetProviders { trust, update: BTreeMap::new(), trust_new: None })?;
    let count = if on { "ips_trusted" } else { "ips_untrusted" };
    let rows = object(found.iter().map(|p| (p.key.clone(), json!({ count: p.hosts.len() }))));
    let done = if on { "providers_trusted" } else { "providers_untrusted" };
    let mut out = json!({ "providers_failed": failed });
    out[done] = rows;
    let waiting = on && found.iter().any(|p| p.hosts.is_empty());
    let reason = if waiting { "The networks of a provider are looked up within a quarter of an hour." } else { "OK" };
    Ok((reason.into(), Some(out), None))
}
