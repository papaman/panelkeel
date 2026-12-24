//! Server functions (API 1) that change packages, and short lists of accounts.

use crate::{Ctx, Handled, Handler, Stop, data, limit, package_limits, unexpected, without_effect, yn};
use panelkeel_proto::{AccountInfo, Limits, Op, Reply, session};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("editpkg", edit),
    ("get_current_users_count", count),
    ("get_maximum_users", maximum),
    ("getpkginfo", info),
    ("list_users", users),
    ("listsuspended", suspended),
];

fn packages(c: &Ctx) -> Result<BTreeMap<String, Limits>, Stop> {
    match c.call(Op::ListPackages)? {
        Reply::Packages(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// Who calls: root, or a reseller.
pub(crate) fn caller(c: &Ctx) -> Result<String, Stop> {
    match c.call(Op::Session(session::Op::WhoAmI))? {
        Reply::Session(session::Reply::User(caller)) => Ok(caller),
        _ => Err(unexpected()),
    }
}

/// Resellers may leave out the prefix of their own packages. Nobody else may: with a short
/// name, root would change a reseller's package instead of making one.
pub(crate) fn find(c: &Ctx, name: &str) -> Result<Option<(String, Limits)>, Stop> {
    let mut all = packages(c)?;
    let full = if all.contains_key(name) {
        Some(name.to_owned())
    } else {
        Some(format!("{}_{name}", caller(c)?)).filter(|n| all.contains_key(n))
    };
    Ok(full.and_then(|n| all.remove_entry(&n)))
}

/// The answer after a change of a package.
pub(crate) fn changed(c: &Ctx, name: String) -> Handled {
    let note = without_effect(c.params, &["frontpage"]);
    Ok((format!("OK{note}"), Some(json!({ "pkg": name })), None))
}

/// Changes a package that exists.
pub(crate) fn change(c: &Ctx, name: &str, with: impl FnOnce(&mut Limits) -> Result<(), Stop>) -> Handled {
    let Some((name, mut limits)) = find(c, name)? else {
        return Err(format!("There is no package named “{name}”.").into());
    };
    with(&mut limits)?;
    match c.call(Op::EditPackage { name, limits })? {
        Reply::Package(name) => changed(c, name),
        _ => Err(unexpected()),
    }
}

/// Undocumented: what is left out stays as it is.
fn edit(c: &Ctx) -> Handled {
    let name = c.params.required("name")?;
    let op = match find(c, name)? {
        Some((name, old)) => Op::EditPackage { limits: package_limits(c, old)?, name },
        // Documented: a package that does not exist is made.
        None => Op::AddPackage { name: name.into(), limits: package_limits(c, crate::new_package(c)?)? },
    };
    match c.call(op)? {
        Reply::Package(name) => changed(c, name),
        _ => Err(unexpected()),
    }
}

/// The extensions of a package, and beside the panel's own settings those of the extensions.
fn with_extensions(mut row: Value, l: &Limits) -> Value {
    row["_PACKAGE_EXTENSIONS"] = json!(l.extensions.keys().map(String::as_str).collect::<Vec<_>>().join(" "));
    for (key, value) in l.extensions.values().flatten() {
        row[key] = json!(value);
    }
    row
}

fn row(name: &str, l: &Limits) -> Value {
    let row = json!({
        "name": name, "CPMOD": l.theme, "FEATURELIST": l.feature_list, "LANG": l.language, "CGI": yn(l.cgi),
        "HASSHELL": yn(l.shell), "IP": yn(l.dedicated_ip), "DIGESTAUTH": yn(l.digest_auth),
        "QUOTA": limit(l.quota_mb), "BWLIMIT": limit(l.bandwidth_mb), "MAXADDON": limit(l.addon_domains),
        "MAXFTP": limit(l.ftp_accounts), "MAXLST": limit(l.mailing_lists), "MAXPARK": limit(l.parked_domains),
        "MAXPOP": limit(l.email_accounts), "MAXSQL": limit(l.databases), "MAXSUB": limit(l.subdomains),
        "MAX_EMAILACCT_QUOTA": limit(l.mailbox_quota_mb), "MAX_EMAIL_PER_HOUR": limit(l.email_per_hour),
        "MAX_DEFER_FAIL_PERCENTAGE": limit(l.defer_fail_percentage), "MAX_TEAM_USERS": l.team_users,
    });
    with_extensions(row, l)
}

/// The caller only ever sees packages that it may use.
pub(crate) fn list(c: &Ctx) -> Handled {
    let mut all = packages(c)?;
    match c.params.text("want") {
        None | Some("all" | "viewable" | "creatable") => {}
        Some("editable") => {
            let (me, rights) = (caller(c)?, crate::rights(c)?);
            let has = |acl: &str| rights.get("all") == Some(&true) || rights.get(acl) == Some(&true);
            let own = format!("{me}_");
            all.retain(|name, _| has("edit-pkg") && (has("all") || name.starts_with(&own)));
        }
        Some(_) => return Err("“want” must be “all”, “creatable”, “editable” or “viewable”.".into()),
    }
    data(json!({ "pkg": all.iter().map(|(name, l)| row(name, l)).collect::<Vec<_>>() }))
}

/// Documented with one package, although several can match, and without parameters all do.
/// We read that as a list, and say which package each one is.
pub(crate) fn matching(c: &Ctx) -> Handled {
    let mut found = Vec::new();
    for (name, l) in packages(c)? {
        let mut row = row(&name, &l);
        row["CGI"] = json!(l.cgi as u8);
        row["FRONTPAGE"] = json!(0);
        let given = c.params.pairs().filter(|(k, v)| !k.starts_with("api.") && !v.is_empty());
        let mut fits = true;
        for (key, wanted) in given {
            let wanted: BTreeSet<&str> = wanted.trim_matches('\'').split_whitespace().collect();
            fits &= match (key, row.get(key)) {
                // Every extension that was asked for.
                ("_PACKAGE_EXTENSIONS", _) => wanted.iter().all(|e| l.extensions.contains_key(*e)),
                (_, None) => return Err(format!("Packages have no setting “{key}”.").into()),
                (_, Some(now)) => {
                    let now = now.as_str().map_or_else(|| now.to_string(), Into::into);
                    let flag = |v: &str| matches!(v, "y" | "n" | "1" | "0").then(|| matches!(v, "y" | "1"));
                    let wanted = wanted.into_iter().collect::<Vec<_>>().join(" ");
                    let is_flag = ["CGI", "HASSHELL", "IP", "DIGESTAUTH"].contains(&key);
                    if is_flag { flag(&now) == flag(&wanted) } else { now == wanted }
                }
            };
        }
        if fits {
            found.push(row);
        }
    }
    data(json!({ "pkg": found }))
}

fn info(c: &Ctx) -> Handled {
    let name = c.params.required("pkg")?;
    let Some((_, l)) = find(c, name)? else {
        return Err(format!("There is no package named “{name}”.").into());
    };
    let row = json!({
        "FRONTPAGE": 0, "CPMOD": l.theme, "FEATURELIST": l.feature_list,
        "LANG": l.language, "CGI": l.cgi as u8, "HASSHELL": l.shell as u8, "IP": l.dedicated_ip as u8,
        "DIGESTAUTH": yn(l.digest_auth), "QUOTA": limit(l.quota_mb), "BWLIMIT": limit(l.bandwidth_mb),
        "MAXADDON": limit(l.addon_domains), "MAXFTP": limit(l.ftp_accounts), "MAXLST": limit(l.mailing_lists),
        "MAXPARK": limit(l.parked_domains), "MAXPOP": limit(l.email_accounts), "MAXSQL": limit(l.databases),
        "MAXSUB": limit(l.subdomains), "MAX_EMAILACCT_QUOTA": limit(l.mailbox_quota_mb),
        "MAX_EMAIL_PER_HOUR": limit(l.email_per_hour),
        "MAX_DEFER_FAIL_PERCENTAGE": limit(l.defer_fail_percentage), "MAX_TEAM_USERS": l.team_users,
    });
    data(json!({ "pkg": with_extensions(row, &l) }))
}

pub(crate) fn accounts(c: &Ctx) -> Result<Vec<AccountInfo>, Stop> {
    match c.call(Op::ListAccounts { search: None })? {
        Reply::Accounts(a) => Ok(a),
        _ => Err(unexpected()),
    }
}

fn users(c: &Ctx) -> Handled {
    let mut all: Vec<String> = accounts(c)?.into_iter().map(|a| a.user).collect();
    all.push("root".into());
    data(json!({ "users": all }))
}

fn count(c: &Ctx) -> Handled {
    data(json!({ "users": accounts(c)?.len() }))
}

/// There is no licence that could limit them.
fn maximum(c: &Ctx) -> Handled {
    c.call(Op::Privileges)?;
    data(json!({ "users": 0 }))
}

fn suspended(c: &Ctx) -> Handled {
    let rows: Vec<Value> = accounts(c)?
        .into_iter()
        .filter_map(|a| {
            let s = a.suspension?;
            let at = chrono::DateTime::from_timestamp(s.at, 0).unwrap_or_default().with_timezone(&chrono::Local);
            Some(json!({
                "user": a.user, "owner": a.owner, "reason": s.reason, "is_locked": s.locked as u8,
                "time": at.format("%a %b %e %H:%M:%S %Y").to_string(), "unixtime": s.at,
            }))
        })
        .collect();
    data(json!({ "account": rows }))
}
