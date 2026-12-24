//! Server functions (API 1) for resellers.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::{Params, object};
use panelkeel_proto::resellers::*;
use panelkeel_proto::{AccountInfo, Op as AnyOp, Reply as AnyReply, Search, SearchBy};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("acctcounts", account_counts),
    ("getresellerips", addresses),
    ("listacls", list_acls),
    ("listresellers", list),
    // Ours: the published API can set all this but not show it. Our screens need it, and scripts may use it.
    ("panelkeel_reseller", show),
    ("resellerstats", stats),
    ("saveacllist", save_acl_list),
    ("setacls", set_acls),
    ("setresellerips", set_addresses),
    ("setresellerlimits", set_limits),
    ("setresellermainip", set_main_address),
    ("setresellernameservers", set_name_servers),
    ("setresellerpackagelimit", set_package_limit),
    ("setupreseller", setup),
    ("suspendreseller", suspend),
    ("terminatereseller", terminate),
    ("unsetupreseller", unsetup),
    ("unsuspendreseller", unsuspend),
];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Resellers(op))? {
        AnyReply::Resellers(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn user(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("user")?.into())
}

fn read(c: &Ctx, user: Option<String>) -> Result<Reseller, Stop> {
    match call(c, Op::Read { user })? {
        Reply::Reseller(r) => Ok(*r),
        _ => Err(unexpected()),
    }
}

/// Without a name, the caller's own numbers.
fn asked(c: &Ctx) -> Result<Reseller, Stop> {
    let mine = read(c, None)?;
    match c.params.text("user") {
        Some(u) if u != mine.user => read(c, Some(u.into())),
        _ => Ok(mine),
    }
}

pub(crate) fn names(c: &Ctx) -> Result<Vec<String>, Stop> {
    match call(c, Op::List)? {
        Reply::Names(n) => Ok(n),
        _ => Err(unexpected()),
    }
}

fn show(c: &Ctx) -> Handled {
    let r = asked(c)?;
    let packages =
        r.packages.into_iter().map(|(name, p)| (name, json!({ "allowed": p.allowed as u8, "number": p.most })));
    data(json!({ "reseller": {
        "user": r.user, "privileges": r.acls, "accounts": r.accounts, "suspended_accounts": r.suspended_accounts,
        "account_limit": r.limits.accounts, "package_limits": r.limits.by_package as u8,
        "package_limit_numbers": r.limits.package_numbers as u8, "packages": object(packages),
        "resources": r.limits.resources.map(|l| json!({
            "disk_mb": l.disk_mb, "bandwidth_mb": l.bandwidth_mb, "oversell_disk": l.oversell_disk as u8,
            "oversell_bandwidth": l.oversell_bandwidth as u8,
        })),
        "name_servers": r.name_servers, "main_address": r.main_address, "addresses": r.addresses,
    }}))
}

fn list(c: &Ctx) -> Handled {
    data(json!({ "reseller": names(c)? }))
}

fn account_counts(c: &Ctx) -> Handled {
    let r = asked(c)?;
    data(json!({ "reseller": {
        "active": r.accounts.len() as u64 - r.suspended_accounts, "suspended": r.suspended_accounts,
        "limit": r.limits.accounts, "user": r.user,
    }}))
}

fn setup(c: &Ctx) -> Handled {
    done(c, Op::Add { user: user(c)?, own_itself: c.params.flag("makeowner")?.unwrap_or(false) })
}

fn unsetup(c: &Ctx) -> Handled {
    done(c, Op::Remove { user: user(c)? })
}

// ---- privileges ----

/// The names in parameters like `acl-list-accts`. Undocumented: `0` where only `1` is documented is refused.
fn named_acls(p: &Params, zero_allowed: bool) -> Result<BTreeSet<String>, Stop> {
    let mut acls = BTreeSet::new();
    for (key, value) in p.pairs() {
        let Some(name) = key.strip_prefix("acl-").filter(|_| !value.is_empty()) else { continue };
        if name == "disallow-shell" {
            return Err("The name and the documented meaning of “acl-disallow-shell” contradict each other. Use \
                        “acl-allow-shell” instead."
                .into());
        }
        match value {
            "1" => acls.insert(if name == "nameserver-config" { "ns-config" } else { name }.to_owned()),
            "0" if zero_allowed => false,
            _ if zero_allowed => return Err(format!("“{key}” must be 1 or 0.").into()),
            _ => return Err(format!("“{key}” must be 1. Leave it out to take the privilege away.").into()),
        };
    }
    Ok(acls)
}

fn set_acls(c: &Ctx) -> Handled {
    let p = c.params;
    let user = p.text("reseller").or(p.text("user")).ok_or("The “reseller” parameter is required.")?.to_owned();
    let acls = named_acls(p, false)?;
    if let Some(name) = p.text("acllist") {
        if !acls.is_empty() {
            return Err("Give either “acllist” or single privileges, not both.".into());
        }
        call(c, Op::UseList { user: user.clone(), name: name.into() })?;
        return data(json!({ "acl": read(c, Some(user))?.acls }));
    }
    call(c, Op::SetPrivileges { user, acls: acls.clone() })?;
    data(json!({ "acl": acls }))
}

fn save_acl_list(c: &Ctx) -> Handled {
    done(c, Op::SaveList { name: c.params.required("acllist")?.into(), acls: named_acls(c.params, true)? })
}

fn list_acls(c: &Ctx) -> Handled {
    let Reply::Lists(all) = call(c, Op::SavedLists)? else { return Err(unexpected()) };
    let AnyReply::Privileges(known) = c.call(AnyOp::Privileges)? else { return Err(unexpected()) };
    let rows: Vec<Value> = all
        .into_iter()
        .map(|(name, acls)| {
            // The last one is documented, and means nothing any more.
            let names = known.keys().map(String::as_str).chain(["frontpage"]);
            let privileges = object(names.map(|k| (k.to_owned(), json!(acls.contains(k) as u8))));
            json!({ "name": name, "privileges": privileges })
        })
        .collect();
    data(json!({ "acl": rows }))
}

// ---- limits ----

fn set_limits(c: &Ctx) -> Handled {
    let p = c.params;
    let number = |key: &str| -> Result<u64, String> {
        p.required(key)?.parse().map_err(|_| format!("“{key}” must be a whole number."))
    };
    let on = |key: &str| p.flag(key).map(|f| f.unwrap_or(false));
    let resources = if on("enable_resource_limits")? {
        let oversell = on("enable_overselling")?;
        Some(Resources {
            disk_mb: number("diskspace_limit")?,
            bandwidth_mb: number("bandwidth_limit")?,
            oversell_disk: oversell && on("enable_overselling_diskspace")?,
            oversell_bandwidth: oversell && on("enable_overselling_bandwidth")?,
        })
    } else {
        None
    };
    let limits = Limits {
        accounts: if on("enable_account_limit")? { Some(number("account_limit")?) } else { None },
        by_package: on("enable_package_limits")?,
        package_numbers: on("enable_package_limit_numbers")?,
        resources,
    };
    done(c, Op::SetLimits { user: user(c)?, limits })
}

fn set_package_limit(c: &Ctx) -> Handled {
    let (p, user) = (c.params, user(c)?);
    let unlimited = p.flag("no_limit")?.unwrap_or(false);
    let Some(package) = p.text("package") else {
        if !unlimited || p.text("allowed").is_some() || p.text("number").is_some() {
            return Err("“allowed” and “number” need the “package” parameter.".into());
        }
        // Undocumented: without a package, this frees the reseller of limits by package.
        let mut limits = read(c, Some(user.clone()))?.limits;
        (limits.by_package, limits.package_numbers) = (false, false);
        return done(c, Op::SetLimits { user, limits });
    };
    let old = read(c, Some(user.clone()))?;
    let mut rule = old.packages.get(package).cloned().unwrap_or(PackageRule { allowed: true, most: None });
    if let Some(allowed) = p.flag("allowed")? {
        rule.allowed = allowed;
    }
    if let Some(n) = p.text("number") {
        rule.most = Some(n.parse().map_err(|_| "“number” must be a whole number.".to_owned())?);
    }
    if unlimited {
        rule.most = None;
    }
    let enforced = old.limits.by_package && (rule.most.is_none() || old.limits.package_numbers);
    call(c, Op::SetPackage { user, package: package.into(), rule })?;
    let note = "Saved. It has an effect once “setresellerlimits” switches limits by package on.";
    Ok((if enforced { "OK" } else { note }.into(), None, None))
}

// ---- addresses and name servers ----

fn split(text: Option<&str>) -> Vec<String> {
    text.into_iter().flat_map(|t| t.split(',')).map(str::trim).filter(|t| !t.is_empty()).map(Into::into).collect()
}

fn addresses(c: &Ctx) -> Handled {
    let r = asked(c)?;
    let everything = r.addresses.is_none();
    data(json!({ "all": everything as u8, "ip": r.addresses.unwrap_or_else(|| vec![r.main_address]) }))
}

fn set_addresses(c: &Ctx) -> Handled {
    let restricted = c.params.flag("delegate")?.unwrap_or(true);
    let ips = split(c.params.text("ips"));
    let user = user(c)?;
    call(c, Op::SetAddresses { user: user.clone(), addresses: restricted.then(|| ips.clone()) })?;
    if restricted {
        return data(json!({ "ip": ips }));
    }
    data(json!({ "all": 1, "ip": [read(c, Some(user))?.main_address] }))
}

fn set_main_address(c: &Ctx) -> Handled {
    done(c, Op::SetMainAddress { user: user(c)?, address: c.params.required("ip")?.into() })
}

fn set_name_servers(c: &Ctx) -> Handled {
    done(c, Op::SetNameServers { user: user(c)?, names: split(c.params.text("nameservers")) })
}

// ---- all accounts of a reseller ----

fn accounts(c: &Ctx, by: SearchBy, text: &str) -> Result<Vec<AccountInfo>, Stop> {
    match c.call(AnyOp::ListAccounts { search: Some(Search { by, text: text.into(), exact: true }) })? {
        AnyReply::Accounts(a) => Ok(a),
        _ => Err(unexpected()),
    }
}

/// The reseller's own account last, whoever owns it.
fn with_own(c: &Ctx, user: &str) -> Result<Vec<AccountInfo>, Stop> {
    // Only for resellers, and only for those who may change them.
    read(c, Some(user.into()))?;
    let mut all = accounts(c, SearchBy::Owner, user)?;
    all.retain(|a| a.user != user);
    all.extend(accounts(c, SearchBy::User, user)?);
    Ok(all)
}

fn stats(c: &Ctx) -> Handled {
    let user = user(c)?;
    let (year, month) = crate::stats::month(c)?;
    let without_suspended = c.params.flag("filter_suspended")?.unwrap_or(false);
    // Nothing is kept about removed accounts, so the answer is the same with and without them.
    c.params.flag("filter_deleted")?;
    let r = read(c, Some(user.clone()))?;
    let all = with_own(c, &user)?;
    let owned = || all.iter().filter(|a| a.owner == user);
    let traffic: BTreeMap<String, u64> =
        crate::stats::traffic(c, year, month)?.iter().map(|a| (a.user.clone(), crate::stats::used(a))).collect();
    let used = |a: &AccountInfo| traffic.get(&a.user).copied().unwrap_or(0);
    let megabytes = |bytes: u64| format!("{:.2}", bytes as f64 / 1_048_576.0);
    let mb = |l: Option<u64>| format!("{}.00", l.unwrap_or(0));
    let rows: Vec<Value> = all
        .iter()
        .filter(|a| !(without_suspended && a.suspension.is_some()))
        .map(|a| {
            json!({
                "bandwidthlimit": mb(a.limits.bandwidth_mb), "bandwidthused": megabytes(used(a)), "deleted": 0,
                "diskquota": mb(a.limits.quota_mb), "diskused": format!("{}.00", a.disk_used_mb),
                "domain": a.domain, "package": a.package, "suspended": a.suspension.is_some() as u8, "user": a.user,
            })
        })
        .collect();
    let limits = r.limits.resources;
    let out = json!({
        "acct": rows, "bandwidthlimit": limits.as_ref().map_or(0, |l| l.bandwidth_mb),
        "bwoverselling": limits.as_ref().is_some_and(|l| l.oversell_bandwidth) as u8,
        "diskoverselling": limits.as_ref().is_some_and(|l| l.oversell_disk) as u8,
        "diskquota": limits.as_ref().map_or(0, |l| l.disk_mb),
        "diskused": owned().map(|a| a.disk_used_mb).sum::<u64>(),
        "month": month, "year": year, "user": user, "totalbwused": megabytes(owned().map(used).sum()),
        "totalbwalloc": owned().filter_map(|a| a.limits.bandwidth_mb).sum::<u64>().to_string(),
        "totaldiskalloc": owned().filter_map(|a| a.limits.quota_mb).sum::<u64>().to_string(),
    });
    data(json!({ "reseller": out }))
}

/// Does something to each account and says what happened. Fails if one of them fails.
fn each(
    c: &Ctx,
    accounts: impl IntoIterator<Item = String>,
    what: &str,
    op: impl Fn(String) -> AnyOp,
) -> Result<String, Stop> {
    let (mut raw, mut failed) = (String::new(), Vec::new());
    for user in accounts {
        match c.call(op(user.clone())) {
            Ok(_) => raw += &format!("{user}: {what}\n"),
            Err(Stop::Message(m)) => failed.push(format!("{user}: {m}")),
            Err(Stop::Denied) => return Err(Stop::Denied),
        }
    }
    if failed.is_empty() {
        return Ok(raw);
    }
    let rest = if raw.is_empty() { String::new() } else { format!(" The others are {what}.") };
    Err(format!("Not every account could be changed. {}{rest}", failed.join(" ")).into())
}

fn suspend(c: &Ctx) -> Handled {
    let (user, p) = (user(c)?, c.params);
    let lock = p.flag("disallow")?.unwrap_or(false);
    let reason = p.text("reason").unwrap_or("Unknown").to_owned();
    let only = p.flag("reseller-only")?.unwrap_or(false);
    // Those that are suspended already keep their reason.
    let all = with_own(c, &user)?.into_iter().filter(|a| a.suspension.is_none() && (!only || a.user == user));
    let all: Vec<String> = all.map(|a| a.user).collect();
    if all.is_empty() {
        return Err("The reseller is suspended already.".into());
    }
    let raw = each(c, all, "suspended", |user| AnyOp::SuspendAccount {
        user,
        reason: reason.clone(),
        lock,
        leave_ftp: false,
    })?;
    Ok(("OK".into(), None, Some(raw)))
}

/// Documented: this also ends suspensions that existed before the reseller's.
fn unsuspend(c: &Ctx) -> Handled {
    let user = user(c)?;
    let only = c.params.flag("reseller-only")?.unwrap_or(false);
    let all = with_own(c, &user)?.into_iter().filter(|a| a.suspension.is_some() && (!only || a.user == user));
    let mut all: Vec<String> = all.map(|a| a.user).collect();
    if all.is_empty() {
        return Err("The reseller is not suspended.".into());
    }
    all.reverse();
    each(c, all, "active again", |user| AnyOp::UnsuspendAccount { user })?;
    Ok(("OK".into(), None, None))
}

fn terminate(c: &Ctx) -> Handled {
    let user = user(c)?;
    let own_too = c.params.flag("terminatereseller")?.ok_or("The “terminatereseller” parameter is required.")?;
    let all = with_own(c, &user)?.into_iter().map(|a| a.user).filter(|a| own_too || *a != user);
    let mut rows = Vec::new();
    for name in all {
        // The reseller's own account is the last, and stays if one of the others does.
        let (result, reason) = match c.call(AnyOp::RemoveAccount { user: name.clone(), keep_dns: false }) {
            Ok(_) => (1, format!("{name} account removed")),
            Err(Stop::Message(m)) => (0, m),
            Err(Stop::Denied) => return Err(Stop::Denied),
        };
        rows.push(json!({ "output": { "raw": "" }, "reason": reason, "result": result, "user": name }));
    }
    let failed = rows.iter().filter(|r| r["result"] == 0).count();
    let reason = if failed == 0 { "OK".into() } else { format!("{failed} accounts could not be removed.") };
    Ok((reason, Some(json!({ "acct": rows })), None))
}
