//! Advice about security, and settings of the server that leave less to attack.
//! The functions for the settings are our own: none are published for them.

use super::call;
use crate::{Ctx, Handled, data, unexpected};
use panelkeel_proto::protection::*;
use serde_json::json;

pub fn advice(c: &Ctx) -> Handled {
    let Reply::Advice(all) = call(c, Op::Advice)? else { return Err(unexpected()) };
    let rows = all.iter().map(|a| {
        let level = match a.level {
            Level::Good => "ADVISE_GOOD",
            Level::Info => "ADVISE_INFO",
            Level::Warn => "ADVISE_WARN",
            Level::Bad => "ADVISE_BAD",
        };
        json!({
            "module": a.module, "type": "mod_advice",
            "advice": { "key": a.key, "type": level, "summary": a.summary, "suggestion": a.suggestion },
        })
    });
    data(json!({ "payload": rows.collect::<Vec<_>>() }))
}

/// The panel has no list of the networks of countries, and refuses rules for them.
pub fn countries(_: &Ctx) -> Handled {
    Ok(("This server has no list of the networks of countries.".into(), Some(json!({ "countries": [] })), None))
}

pub fn allow_root(c: &Ctx) -> Handled {
    call(c, Op::AllowRoot)?;
    Ok(("OK".into(), None, None))
}

pub fn restrict_root(c: &Ctx) -> Handled {
    match call(c, Op::RestrictRoot { from: c.params.list("cidr") })? {
        Reply::Networks(all) => data(json!({ "cidr": all })),
        _ => Err(unexpected()),
    }
}

fn answer(reply: Reply) -> Handled {
    match reply {
        Reply::Hardening(h) => data(json!({
            "root_from": h.root_from, "compilers": h.compilers as u8, "compiler_users": h.compiler_users,
            "traceroute": h.traceroute as u8, "shell_limits": h.shell_limits as u8, "ssh": h.ssh as u8,
            "ssh_passwords": h.ssh_passwords as u8, "root_key": h.root_key as u8,
            "administrator_group": h.administrator_group, "administrators": h.administrators,
        })),
        Reply::PortRules(rules) => data(json!({ "rules": rules })),
        _ => Err(unexpected()),
    }
}

pub fn show(c: &Ctx) -> Handled {
    answer(call(c, Op::Hardening)?)
}

pub fn set(c: &Ctx) -> Handled {
    let users = c.params.get("compiler_users");
    let names = |t: &str| t.split(',').map(str::trim).filter(|n| !n.is_empty()).map(String::from).collect();
    let change = HardeningChange {
        compilers: c.params.flag("compilers")?,
        compiler_users: users.map(names),
        traceroute: c.params.flag("traceroute")?,
        shell_limits: c.params.flag("shell_limits")?,
        ssh_passwords: c.params.flag("ssh_passwords")?,
    };
    answer(call(c, Op::Harden { change, force: c.params.flag("force")?.unwrap_or(false) })?)
}

pub fn set_administrator(c: &Ctx) -> Handled {
    let user = c.params.required("user")?.into();
    let on = c.params.flag("enabled")?.ok_or("The “enabled” parameter is required.")?;
    answer(call(c, Op::SetAdministrator { user, on, force: c.params.flag("force")?.unwrap_or(false) })?)
}

pub fn ports(c: &Ctx) -> Handled {
    answer(call(c, Op::PortRules)?)
}

pub fn set_ports(c: &Ctx) -> Handled {
    let rules = serde_json::from_str(c.params.required("rules")?).map_err(|e| {
        format!("“rules” must be a JSON list of objects with port, protocol, from, action and comment: {e}")
    })?;
    answer(call(c, Op::SetPortRules { rules, force: c.params.flag("force")?.unwrap_or(false) })?)
}
