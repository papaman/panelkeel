//! `WebApp/*`: web applications of all accounts, their versions and their health.
//!
//! Their names have the namespace in front, as in the address.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::webapps::{DeployedApp, HealthChange, HealthSettings, Op, RUNTIME, Reply, State, Versions};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const NAMESPACE: &str = "WebApp";
const RUNTIME_NAME: &str = "Node.js";

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("WebApp/flapping_apps", flapping_apps),
    ("WebApp/get_health_settings", |c| health(c, Op::Health)),
    ("WebApp/get_runtime_versions", |c| versions(c, Op::Versions)),
    ("WebApp/list", list),
    ("WebApp/set_health_settings", set_health_settings),
    ("WebApp/set_runtime_versions", set_runtime_versions),
];

/// Documented for functions with a namespace: it stands beside the bare name.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    let Some((NAMESPACE, bare)) = function.split_once('/') else { return };
    let metadata = &mut answer["metadata"];
    metadata["command"] = json!(bare);
    metadata["namespace"] = json!(NAMESPACE);
    if let Some(warning) = metadata["output"]["raw"].as_str().map(str::to_owned) {
        metadata["output"] = json!({ "warnings": [warning] });
    } else if let Some(m) = metadata.as_object_mut() {
        // Reading it above made it.
        m.remove("output");
    }
}

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::WebApps(op))? {
        panelkeel_proto::Reply::WebApps(Reply::Refused { message, .. }) => Err(message.into()),
        panelkeel_proto::Reply::WebApps(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn number<T: std::str::FromStr>(c: &Ctx, name: &str) -> Result<Option<T>, Stop> {
    let wrong = |_| Stop::Message(format!("The “{name}” parameter must be a whole number."));
    c.params.text(name).map(|n| n.parse().map_err(wrong)).transpose()
}

fn word(value: impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or_default()
}

fn time(at: i64) -> Value {
    let at = chrono::DateTime::from_timestamp(at, 0).unwrap_or_default();
    json!(at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

fn flapping_apps(c: &Ctx) -> Handled {
    let days = number(c, "days")?.unwrap_or(7);
    let limit = number(c, "limit")?.unwrap_or(20);
    let Reply::Flapping(all) = call(c, Op::Flapping { days, limit })? else { return Err(unexpected()) };
    let one = |f: panelkeel_proto::webapps::Flapping| {
        let causes: BTreeMap<String, usize> =
            f.causes.iter().filter_map(|(c, n)| Some((word(c).as_str()?.to_owned(), *n))).collect();
        json!({
            // Not in the documentation, though names are only unique within an account.
            "user": f.account, "app": f.app, "causes": causes, "domain": f.domain, "incidents": f.incidents,
            "last_cause": word(f.last_cause), "last_seen": time(f.last_seen),
            "restarts_recommended": f.restarts_recommended, "truncated": f.truncated as u8,
        })
    };
    data(json!({ "apps": all.into_iter().map(one).collect::<Vec<_>>(), "days": days }))
}

fn health(c: &Ctx, op: Op) -> Handled {
    let Reply::Health(s) = call(c, op)? else { return Err(unexpected()) };
    let HealthSettings { auto_recovery, cooldown, daily_cap, notify_admin, notify_target, sweep_interval } = s;
    let target = if notify_target.is_empty() { "root" } else { &notify_target };
    data(json!({
        "auto_recovery": auto_recovery as u8, "cooldown": cooldown, "daily_cap": daily_cap,
        "notify_admin": notify_admin as u8, "notify_target": target, "sweep_interval": sweep_interval,
    }))
}

fn set_health_settings(c: &Ctx) -> Handled {
    let change = HealthChange {
        auto_recovery: c.params.flag("auto_recovery")?,
        cooldown: number(c, "cooldown")?,
        daily_cap: number(c, "daily_cap")?,
        notify_admin: c.params.flag("notify_admin")?,
        // `root` is what an empty one means.
        notify_target: c.params.get("notify_target").map(|t| if t == "root" { "" } else { t }.into()),
        sweep_interval: number(c, "sweep_interval")?,
    };
    health(c, Op::SetHealth(change))
}

fn versions(c: &Ctx, op: Op) -> Handled {
    let Reply::Versions(v) = call(c, op)? else { return Err(unexpected()) };
    if v.tags.is_empty() {
        return Ok(("OK".into(), Some(json!({})), Some("This server has no Node.js.".into())));
    }
    // Versions are programs of the server here, so there is no image to name.
    let tag = |(t, allowed): &(String, bool)| (t.clone(), json!({ "allowed": *allowed as u8, "image": "" }));
    let all = json!({ RUNTIME: {
        "adapter_default_tag": v.own_default, "configured_default_tag": v.configured, "default_tag": v.default,
        "display_name": RUNTIME_NAME, "tags": panelkeel_api::object(v.tags.iter().map(tag)),
    }});
    let warning = "The settings would leave no version, so they are ignored and every version is allowed.";
    Ok(("OK".into(), Some(all), v.ignored.then(|| warning.into())))
}

fn set_runtime_versions(c: &Ctx) -> Handled {
    if c.params.required("runtime")? != RUNTIME {
        return Err(format!("“{RUNTIME}” is the only runtime of this server.").into());
    }
    // An empty one clears the list. `list` leaves empty ones out.
    let numbered = |k: &str| k.strip_prefix("disallowed-").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
    let sent = c.params.keys().any(|k| k == "disallowed" || numbered(k));
    let disallowed = sent.then(|| c.params.list("disallowed").into_iter().collect());
    versions(c, Op::SetVersions { default: c.params.get("default").map(Into::into), disallowed })
}

fn list(c: &Ctx) -> Handled {
    let account = c.params.text("user").map(Into::into);
    let Reply::All { accounts, versions } = call(c, Op::All { account })? else { return Err(unexpected()) };
    let Versions { default, tags, .. } = versions;
    let status = |a: &DeployedApp| {
        // Files without a program run no version.
        let Some(tag) = &a.running_tag else { return "unknown" };
        match tags.iter().find(|(t, _)| t == tag) {
            None => "unsupported",
            Some((_, false)) => "disallowed",
            Some((_, true)) => "allowed",
        }
    };
    let state = |a: &DeployedApp| {
        let checked = a.health.as_ref().filter(|_| !a.outdated).map(|h| h.state);
        // What the panel did itself is known without a check.
        if a.status == panelkeel_proto::webapps::Status::Stopped {
            return word(State::Stopped);
        }
        checked.map_or(json!("unchecked"), word)
    };
    let app = |a: &DeployedApp| {
        json!({
            "cpu": null, "deployed_at": a.deployed_at.map(time), "domain": a.domain,
            "health_state": a.health.as_ref().map(|h| word(h.state)), "memory_mb": null, "memory_peak_bytes": null,
            "name": a.name, "oom_kills": null, "running_tag": a.running_tag, "runtime": RUNTIME,
            "runtime_display_name": RUNTIME_NAME, "runtime_tag": a.runtime_tag, "soft_memory_mb": null,
            "state": state(a), "status": word(a.status), "tag_status": status(a),
        })
    };
    let flagged =
        |all: &[DeployedApp]| all.iter().filter(|a| ["unsupported", "disallowed"].contains(&status(a))).count();
    let by_runtime = |n: usize| if n == 0 { json!({}) } else { json!({ RUNTIME: n }) };
    let mut rows = Vec::new();
    let (mut total, mut marked) = (0, 0);
    for a in &accounts {
        let mut states: BTreeMap<String, usize> = BTreeMap::new();
        for s in a.apps.iter().map(state) {
            *states.entry(s.as_str().unwrap_or_default().into()).or_default() += 1;
        }
        total += a.apps.len();
        marked += flagged(&a.apps);
        rows.push(json!({
            "apps": a.apps.iter().map(app).collect::<Vec<_>>(), "apps_by_runtime": by_runtime(a.apps.len()),
            "apps_by_state": states, "apps_total": a.apps.len(), "flagged_apps": flagged(&a.apps),
            "limits": { "max_apps": a.limit }, "overage": null, "usage": null, "user": a.account,
        }));
    }
    let allowed: Vec<&String> = tags.iter().filter(|t| t.1).map(|t| &t.0).collect();
    let supported: Vec<&String> = tags.iter().map(|t| &t.0).collect();
    data(json!({
        "accounts": rows,
        "totals": { "accounts": accounts.len(), "apps": total, "by_runtime": by_runtime(total), "flagged_apps": marked },
        "versions": { RUNTIME: {
            "allowed": allowed, "default_tag": default, "display_name": RUNTIME_NAME, "supported": supported,
        }},
    }))
}
