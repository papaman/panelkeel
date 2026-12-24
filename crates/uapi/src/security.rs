//! UAPI `BlockIP`, `DenyIp`, `ModSecurity`, `PasswdStrength`, `SSH` and `TwoFactorAuth`.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::security::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const BLOCK_IP: &[(&str, Handler)] =
    &[("add_ip", |c| block(c, Change::Add)), ("remove_ip", |c| block(c, Change::Remove))];

pub const DENY_IP: &[(&str, Handler)] = &[("listdenyips", blocked)];

pub const MOD_SECURITY: &[(&str, Handler)] = &[
    ("disable_all_domains", |c| switch(c, None, false)),
    ("disable_domains", |c| switch(c, Some(domains(c)?), false)),
    ("enable_all_domains", |c| switch(c, None, true)),
    ("enable_domains", |c| switch(c, Some(domains(c)?), true)),
    ("has_modsecurity_installed", has_modsecurity),
    ("list_domains", list_domains),
];

pub const PASSWD_STRENGTH: &[(&str, Handler)] = &[("get_required_strength", required_strength)];

pub const TWO_FACTOR_AUTH: &[(&str, Handler)] = &[
    ("generate_user_configuration", generate),
    ("get_team_user_configuration", |c| {
        let name = c.params.required("team_user")?;
        let name = name.split('@').next().unwrap_or(name).to_ascii_lowercase();
        let member = crate::people::team(c)?.2.into_iter().find(|m| m.name == name);
        let member = member.ok_or("There is no such team user.")?;
        Ok(json!({ "is_enabled": member.has_second_factor as u8, "issuer": issuer(c)? }))
    }),
    ("get_user_configuration", configuration),
    ("remove_user_configuration", remove),
    ("set_user_configuration", set),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Security(op))? {
        AnyReply::Security(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn block(c: &Ctx, change: Change) -> Handled {
    let change = Some((change, c.params.required("ip")?.into()));
    match call(c, Op::Block { user: c.user.into(), change })? {
        Reply::Blocked { changed, .. } => Ok(json!(changed)),
        _ => Err(unexpected()),
    }
}

fn blocked(c: &Ctx) -> Handled {
    let Reply::Blocked { all, .. } = call(c, Op::Block { user: c.user.into(), change: None })? else {
        return Err(unexpected());
    };
    let rows = all.iter().filter_map(|text| text.parse::<ipnet::IpNet>().ok()).map(|net| {
        let one = net.prefix_len() == net.max_prefix_len();
        // Undocumented: what each of the four fields holds.
        let ip = if one { net.addr().to_string() } else { net.to_string() };
        json!({ "ip": ip, "range": net.to_string(), "start": net.network(), "end": net.broadcast() })
    });
    Ok(rows.collect())
}

fn domains(c: &Ctx) -> Result<Vec<String>, Stop> {
    let all = c.params.required("domains")?.split(',').map(|d| d.trim().to_ascii_lowercase());
    Ok(all.filter(|d| !d.is_empty()).collect())
}

fn rows(all: Vec<WafDomain>) -> Value {
    all.into_iter()
        .map(|d| {
            json!({
                "domain": d.domain, "type": if d.main { "main" } else { "sub" }, "enabled": d.on as u8,
                "searchhint": d.aliases.join(","), "dependencies": d.aliases,
            })
        })
        .collect()
}

fn switch(c: &Ctx, domains: Option<Vec<String>>, on: bool) -> Handled {
    match call(c, Op::Waf(WafOp::SetDomains { user: c.user.into(), domains, on }))? {
        Reply::Domains(all) => Ok(rows(all)),
        _ => Err(unexpected()),
    }
}

fn list_domains(c: &Ctx) -> Handled {
    let Reply::Domains(all) = call(c, Op::Waf(WafOp::Domains { user: c.user.into() }))? else {
        return Err(unexpected());
    };
    let on = all.iter().filter(|d| d.on).count();
    let totals = json!({ "total_enabled": on, "total_disabled": all.len() - on });
    c.metadata.borrow_mut().insert("modsec".into(), totals);
    Ok(rows(all))
}

fn has_modsecurity(c: &Ctx) -> Handled {
    match call(c, Op::Waf(WafOp::Installed))? {
        Reply::On(on) => Ok(json!({ "installed": on as u8 })),
        _ => Err(unexpected()),
    }
}

pub(crate) fn strengths(c: &Ctx) -> Result<BTreeMap<String, u8>, Stop> {
    match call(c, Op::Strength(StrengthOp::Read))? {
        Reply::Strengths { uses, .. } => Ok(uses),
        _ => Err(unexpected()),
    }
}

pub(crate) fn measure(c: &Ctx, password: &str) -> Result<u8, Stop> {
    match call(c, Op::Strength(StrengthOp::Measure(Secret(password.into()))))? {
        Reply::Strength(points) => Ok(points),
        _ => Err(unexpected()),
    }
}

fn required_strength(c: &Ctx) -> Handled {
    let app = c.params.required("app")?;
    let uses = strengths(c)?;
    let strength = uses.get(app).ok_or_else(|| format!("There is no use named “{}”.", app.escape_debug()))?;
    Ok(json!({ "strength": strength }))
}

pub(crate) fn get_shell(c: &Ctx) -> Handled {
    let shell = match call(c, Op::Shell { user: c.user.into(), set: None })? {
        Reply::Shell(Shell::None) => "/usr/sbin/nologin",
        Reply::Shell(Shell::Restricted) => RESTRICTED_SHELL,
        Reply::Shell(Shell::Full) => "/bin/bash",
        _ => return Err(unexpected()),
    };
    Ok(json!({ "has_terminal_access": !shell.ends_with("nologin"), "shell": shell }))
}

fn two_factor(c: &Ctx, op: TwoFactorOp) -> Result<Reply, Stop> {
    call(c, Op::TwoFactor(op))
}

fn generate(c: &Ctx) -> Handled {
    match two_factor(c, TwoFactorOp::Generate { user: Some(c.user.into()) })? {
        Reply::Generated { secret, address } => Ok(json!({ "secret": secret.0, "otpauth_str": address.0 })),
        _ => Err(unexpected()),
    }
}

fn configuration(c: &Ctx) -> Handled {
    let Reply::Users(on) = two_factor(c, TwoFactorOp::List { user: Some(c.user.into()) })? else {
        return Err(unexpected());
    };
    Ok(json!({ "is_enabled": !on.is_empty() as u8, "issuer": issuer(c)? }))
}

fn issuer(c: &Ctx) -> Result<String, Stop> {
    match two_factor(c, TwoFactorOp::Issuer)? {
        Reply::Issuer { issuer, .. } => Ok(issuer),
        _ => Err(unexpected()),
    }
}

fn set(c: &Ctx) -> Handled {
    let secret = Secret(c.params.required("secret")?.into());
    let code = c.params.required("tfa_token")?.into();
    two_factor(c, TwoFactorOp::Set { user: Some(c.user.into()), secret, code })?;
    Ok(json!({ "tfa_configured": 1 }))
}

fn remove(c: &Ctx) -> Handled {
    two_factor(c, TwoFactorOp::RemoveOwn { user: c.user.into() })?;
    Ok(json!({ "tfa_removed": 1 }))
}
