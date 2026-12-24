//! Server functions (API 1) that turn an addon domain into an account of its own.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::backup;
use panelkeel_proto::convert::*;
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("convert_addon_fetch_conversion_details", conversion),
    ("convert_addon_fetch_domain_details", domain),
    ("convert_addon_get_conversion_status", status),
    ("convert_addon_initiate_conversion", start),
    ("convert_addon_list_addon_domains", domains),
    ("convert_addon_list_conversions", conversions),
    ("panelkeel_convert_addon_choices", choices),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match crate::backup::call(c, backup::Op::Convert(op))? {
        backup::Reply::Convert(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn jobs(c: &Ctx, ids: Vec<u64>) -> Result<Vec<Conversion>, Stop> {
    let Reply::Conversions(all) = call(c, Op::Jobs { ids })? else { return Err(unexpected()) };
    Ok(all)
}

fn number(text: &str) -> Result<u64, Stop> {
    let id = text.parse().ok().filter(|id| *id > 0);
    id.ok_or_else(|| "The “job_id” parameter must be the number of a conversion.".into())
}

/// These answers know no waiting jobs, and none with something left out: the
/// details have both.
fn short(stage: Stage) -> &'static str {
    match stage {
        Stage::Queued | Stage::Running => "IN PROGRESS",
        Stage::Done | Stage::Skipped => "DONE",
        Stage::Failed => "FAILED",
    }
}

fn domains(c: &Ctx) -> Handled {
    let Reply::Domains(all) = call(c, Op::Domains)? else { return Err(unexpected()) };
    let shown = all.into_iter().map(|d| {
        let value = json!({
            "docroot": d.docroot,
            "domain_type": "addon",
            "ip": d.ip,
            "owner": d.account,
            "reseller": d.owner,
            "subdomain": d.subdomain,
        });
        (d.domain, value)
    });
    data(Value::Object(shown.collect()))
}

fn details(c: &Ctx) -> Result<Details, Stop> {
    let domain = c.params.required("domain")?.into();
    let Reply::Details(d) = call(c, Op::Details { domain })? else { return Err(unexpected()) };
    Ok(*d)
}

fn domain(c: &Ctx) -> Handled {
    let d = details(c)?;
    data(json!({
        "docroot": d.addon.docroot,
        "has_dedicated_ip": u8::from(!d.shared_ip),
        "has_ssl_cert_installed": u8::from(d.certificate),
        "ip": d.addon.ip,
        "is_sni_supported": 1,
        "number_of_autoresponders": d.responders,
        "number_of_domain_forwarders": d.domain_forwarders,
        "number_of_email_accounts": d.mailboxes,
        "number_of_email_forwarders": d.forwarders,
        "owner": d.addon.account,
    }))
}

fn choices(c: &Ctx) -> Handled {
    let d = details(c)?;
    data(json!({ "obstacle": d.obstacle, "databases": d.databases, "users": d.database_users }))
}

fn start(c: &Ctx) -> Handled {
    let copies = c.params.pairs().filter_map(|(k, v)| Some((k.strip_prefix("copymysqldb-")?, v)));
    let order = Start {
        domain: c.params.required("domain")?.into(),
        username: c.params.required("username")?.into(),
        package: c.params.text("pkgname").unwrap_or("default").into(),
        copy_databases: copies.map(|(old, new)| (old.into(), new.into())).collect(),
        move_databases: c.params.list("movemysqldb"),
        move_users: c.params.list("movemysqluser"),
    };
    let Reply::Started(id) = call(c, Op::Start(Box::new(order)))? else { return Err(unexpected()) };
    // The answer has no documented place for the number.
    Ok((format!("OK. The conversion has the number {id}."), Some(json!({})), None))
}

fn conversions(c: &Ctx) -> Handled {
    let shown = jobs(c, vec![])?.into_iter().map(|j| {
        json!({
            "domain": j.domain,
            "end_time": j.finished,
            "job_id": j.id,
            "source_acct": j.source,
            "start_time": j.started,
            "status": short(j.stage),
            "target_acct": j.target,
        })
    });
    data(json!({ "conversions": shown.collect::<Vec<_>>() }))
}

fn status(c: &Ctx) -> Handled {
    let ids = c.params.list("job_id").iter().map(|t| number(t)).collect::<Result<Vec<_>, _>>()?;
    if ids.is_empty() {
        return Err("The “job_id” parameter is required.".into());
    }
    let mut shown = Map::new();
    for j in jobs(c, ids)? {
        let id = j.id.to_string();
        let value = json!({
            "job_end_time": j.finished,
            "job_id": id,
            "job_status": short(j.stage),
            "source_acct": j.source,
        });
        shown.insert(id, value);
    }
    data(Value::Object(shown))
}

fn conversion(c: &Ctx) -> Handled {
    let id = number(c.params.required("job_id")?)?;
    let j = jobs(c, vec![id])?.pop().ok_or_else(unexpected)?;
    let steps = j.steps.into_iter().map(|s| {
        json!({
            "end_time": s.finished,
            "start_time": s.started,
            "status": short(s.stage),
            "step_name": s.name,
            "warnings": s.warnings,
        })
    });
    data(json!({
        "domain": j.domain,
        "job_end_time": j.finished,
        "job_id": j.id,
        "job_start_time": j.started,
        "job_status": match j.stage {
            Stage::Queued => "QUEUED",
            Stage::Running => "INPROGRESS",
            Stage::Done => "DONE",
            Stage::Skipped => "SKIPPED",
            Stage::Failed => "FAILED",
        },
        "source_acct": j.source,
        "steps": steps.collect::<Vec<_>>(),
        "target_acct": j.target,
    }))
}
