//! Rules of other providers for the web application firewall.

use super::call;
use crate::{Ctx, Handled, Stop, data, unexpected};
use panelkeel_proto::protection::*;
use serde_json::{Value, json};

pub fn all(c: &Ctx) -> Result<Vec<RuleSetState>, Stop> {
    match call(c, Op::RuleSets)? {
        Reply::RuleSets(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// What the documentation gives for a set in every function.
pub fn row(a: &RuleSetAbout, installed: bool) -> Value {
    json!({
        "vendor_id": a.id, "name": a.name, "description": a.description, "vendor_url": a.homepage,
        "report_url": a.report_url, "installed_from": a.url, "archive_url": a.archive, "dist_md5": a.md5,
        "dist_sha512": a.sha512, "supported_versions": a.supported, "path": format!("{RULE_SETS}/{}", a.id),
        "installed": installed as u8, "cpanel_provided": 0,
    })
}

pub fn preview(c: &Ctx) -> Handled {
    match call(c, Op::PreviewRuleSet { url: c.params.required("url")?.into() })? {
        Reply::RuleSet { about, installed, .. } => data(row(&about, installed)),
        _ => Err(unexpected()),
    }
}

pub fn add(c: &Ctx) -> Handled {
    let on = c.params.flag("enabled")?.unwrap_or(true);
    let Reply::RuleSet { about, on, .. } = call(c, Op::AddRuleSet { url: c.params.required("url")?.into(), on })?
    else {
        return Err(unexpected());
    };
    let mut out = row(&about, true);
    out["enabled"] = json!(on as u8);
    out["inst_dist"] = json!(about.version);
    data(out)
}

pub fn update(c: &Ctx) -> Handled {
    let url = c.params.required("url")?;
    let Reply::RuleSetUpdated { now, before, after } = call(c, Op::UpdateRuleSet { url: url.into() })? else {
        return Err(unexpected());
    };
    let id = &now.about.id;
    let missing = |from: &[String], other: &[String]| -> Vec<String> {
        from.iter().filter(|f| !other.contains(f)).cloned().collect()
    };
    let active = crate::security::active_files(c)?;
    let new = after.iter().map(|f| json!({ "active": active.contains(f) as u8, "config": f, "vendor_id": id }));
    let old = before.iter().map(|f| json!({ "config": f }));
    let mut vendor = row(&now.about, true);
    vendor["enabled"] = json!(now.on as u8);
    vendor["inst_dist"] = json!(now.about.version);
    // Documented for the other functions only.
    for name in ["dist_sha512", "supported_versions"] {
        vendor.as_object_mut().and_then(|v| v.remove(name));
    }
    data(json!({
        "vendor": vendor,
        "diagnostics": {
            "added_configs": missing(&after, &before), "deleted_configs": missing(&before, &after),
            "new_configs": new.collect::<Vec<_>>(), "prev_configs": old.collect::<Vec<_>>(),
        },
    }))
}

pub fn remove(c: &Ctx) -> Handled {
    call(c, Op::RemoveRuleSet { id: c.params.required("vendor_id")?.into() })?;
    Ok(("OK".into(), None, None))
}

pub fn follow(c: &Ctx, on: bool) -> Handled {
    call(c, Op::FollowRuleSet { id: c.params.required("vendor_id")?.into(), on })?;
    data(json!({}))
}

pub fn report(c: &Ctx) -> Handled {
    let rows = c.params.required("row_ids")?.split(',').map(|n| n.trim().parse::<u64>()).collect::<Result<_, _>>();
    let text = |name: &str| c.params.required(name).map(String::from);
    let op = Op::ReportRule {
        rows: rows.map_err(|_| "“row_ids” must hold numbers with commas between them.")?,
        email: text("email")?,
        kind: text("type")?,
        message: text("message")?,
        // Undocumented when it is missing. A report leaves the server, so only on demand.
        send: c.params.flag("send")?.unwrap_or(false),
    };
    match call(c, op)? {
        Reply::Report(report) => data(json!({ "report": [report] })),
        _ => Err(unexpected()),
    }
}
