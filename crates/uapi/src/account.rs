//! Facts about the account: UAPI `Variables`, `ResourceUsage` and
//! `ActiveSessions`. What this server cannot know truthfully is left out.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::{AccountInfo, Limit, Op, Reply, Secret, accounts, session, webdisk};
use serde_json::{Value, json};

pub const VARIABLES: &[(&str, Handler)] = &[
    ("get_server_information", crate::facts::SERVER_INFORMATION),
    ("get_session_information", crate::facts::SESSION_INFORMATION),
    ("get_user_information", user_information),
];
pub const ENHANCEMENTS: &[(&str, Handler)] = &[
    ("has_enhancement", |c| {
        let id = c.params.required("id")?;
        Ok(json!(enhancements(c)?.iter().any(|e| e.id == id) as u8))
    }),
    ("list", |c| Ok(json!(enhancements(c)?))),
];
pub const RESOURCE_USAGE: &[(&str, Handler)] = &[("get_usages", usages)];
pub const USERS: &[(&str, Handler)] = &[("change_password", change_password)];
pub const ACTIVE_SESSIONS: &[(&str, Handler)] = &[("list_active_sessions", active_sessions)];

pub(crate) fn account(c: &Ctx) -> Result<(AccountInfo, u32), Stop> {
    match c.call(Op::Session(session::Op::Account { user: c.user.into() }))? {
        Reply::Session(session::Reply::Account { info, gid }) => Ok((*info, gid)),
        _ => Err(unexpected()),
    }
}

fn enhancements(c: &Ctx) -> Result<Vec<accounts::Enhancement>, Stop> {
    match c.call(Op::Accounts(accounts::Op::EnhancementsOf { account: c.user.into() }))? {
        Reply::AccountPart(accounts::Reply::Enhancements(all)) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn limit(l: Limit) -> Value {
    l.map_or(json!("unlimited"), |n| json!(n))
}

/// Without `cpanel_root_directory`, `created_in_version` and `last_modified`:
/// nothing on this server answers to them.
fn user_information(c: &Ctx) -> Handled {
    let (a, gid) = account(c)?;
    let l = &a.limits;
    let wanted = c.params.list("name");
    let domains: Vec<String> = crate::domains::account(c)?.domains().iter().map(|(_, d, _)| d.to_string()).collect();
    let mut all = json!({
        "user": a.user, "uid": a.uid, "gid": gid, "home": a.home, "shell": a.shell, "owner": a.owner,
        "domain": a.domain, "domains": domains, "dead_domains": [], "ip": a.ip, "created": a.created_at,
        "contact_email": a.contact_email, "contact_email_2": "", "database_owner": a.user,
        "plan": a.package, "package_extensions": l.extensions.keys().collect::<Vec<_>>(), "theme": l.theme, "lang": l.language, "locale": l.language,
        "feature_list": l.feature_list, "home_directory_links": [],
        // Bytes and kilobytes, and 0 for unlimited.
        "bandwidth_limit": l.bandwidth_mb.unwrap_or(0).saturating_mul(1 << 20),
        "disk_block_limit": l.quota_mb.unwrap_or(0).saturating_mul(1 << 10),
        "maximum_addon_domains": limit(l.addon_domains), "maximum_databases": limit(l.databases),
        "maximum_defer_fail_percentage": limit(l.defer_fail_percentage),
        "maximum_email_account_disk_quota": limit(l.mailbox_quota_mb),
        "maximum_emails_per_hour": limit(l.email_per_hour), "maximum_ftp_accounts": limit(l.ftp_accounts),
        "maximum_mail_accounts": limit(l.email_accounts), "maximum_mailing_lists": limit(l.mailing_lists),
        "maximum_parked_domains": limit(l.parked_domains), "maximum_subdomains": limit(l.subdomains),
        // None of these exist here yet, so they are truthfully off.
        "backup_enabled": a.backup as u8, "legacy_backup_enabled": 0, "cgi_enabled": 0, "demo_mode": 0,
        "maximum_passenger_apps": 0, "feature": {}, "pushbullet_access_token": "",
        "mailbox_format": "maildir", "utf8_mailbox": 0,
        "notify_account_authn_link": 0, "notify_account_authn_link_notification_disabled": 0,
        "notify_account_login": 0, "notify_account_login_for_known_netblock": 0,
        "notify_account_login_notification_disabled": 0, "notify_autossl_expiry": 0,
        "notify_autossl_expiry_coverage": 0, "notify_autossl_renewal_coverage": 0,
        "notify_autossl_renewal_coverage_reduced": 0, "notify_autossl_renewal_uncovered_domains": 0,
        "notify_bandwidth_limit": 0, "notify_contact_address_change": 0,
        "notify_contact_address_change_notification_disabled": 0, "notify_disk_limit": 0,
        "notify_password_change": 0, "notify_password_change_notification_disabled": 0, "notify_ssl_expiry": 0,
        "notify_twofactorauth_change": 0, "notify_twofactorauth_change_notification_disabled": 0,
    });
    all["ssl_default_key_type"] = crate::ssl::key_type(c)?["type"].take();
    // A team user or a package without email must still get the rest.
    const OF_MAIL: [&str; 3] = ["dkim_enabled", "spf_enabled", "mxcheck"];
    let asked = wanted.iter().any(|w| OF_MAIL.contains(&w.as_str()));
    if asked || wanted.is_empty() {
        match crate::mail::overview(c) {
            Ok(mail) => {
                all["dkim_enabled"] = json!(mail.domains.iter().any(|d| d.dkim) as u8);
                all["spf_enabled"] = json!(mail.domains.iter().any(|d| d.spf) as u8);
                all["mxcheck"] = mail.domains.iter().map(|d| (d.name.clone(), json!(d.detected))).collect();
            }
            Err(Stop::Message(why)) if !asked => c.warn(format!("{} are left out: {why}", OF_MAIL.join(", "))),
            Err(stop) => return Err(stop),
        }
    }
    for n in crate::personal::notices(c)?.0 {
        // One kind, about renewed certificates, is not in the documented answer.
        if let Some(value) = all.get_mut(&n.name) {
            *value = json!(n.on as u8);
        }
    }
    all["contact_email_2"] = json!(crate::personal::contacts(c)?.get(1).cloned().unwrap_or_default());
    if let Some(map) = all.as_object_mut().filter(|_| !wanted.is_empty()) {
        if let Some(missing) = wanted.iter().find(|n| !map.contains_key(*n)) {
            return Err(format!("There is no value named “{missing}” on this server.").into());
        }
        map.retain(|k, _| wanted.contains(k));
    }
    Ok(all)
}

/// Only what this server really measures.
fn usages(c: &Ctx) -> Handled {
    let (a, _) = account(c)?;
    let bytes = |mb: u64| mb.saturating_mul(1 << 20);
    let mut all = vec![json!({
        "id": "disk_usage", "description": "Disk usage", "usage": bytes(a.disk_used_mb),
        "maximum": a.limits.quota_mb.map(bytes), "formatter": "format_bytes", "error": null, "url": null,
    })];
    // Not every package and not every team user has the statistics.
    match crate::stats::this_month(c) {
        Ok((traffic, _)) => all.push(json!({
            "id": "bandwidth", "description": "Traffic this month", "usage": traffic,
            "maximum": a.limits.bandwidth_mb.map(bytes), "formatter": "format_bytes", "error": null, "url": null,
        })),
        Err(Stop::Message(why)) => c.warn(format!("bandwidth is left out: {why}")),
        Err(stop) => return Err(stop),
    }
    Ok(all.into())
}

fn active_sessions(c: &Ctx) -> Handled {
    let op = session::Op::ListSessions { user: c.user.into() };
    let Reply::Session(session::Reply::Sessions(all)) = c.call(Op::Session(op))? else { return Err(unexpected()) };
    let row = |s: session::SessionInfo| {
        json!({
            "ip_address": s.ip, "last_active": s.last_active, "is_current": s.current as u8,
            "is_possessed": s.by_operator as u8, "login_theme": "cpanel", "tfa_verified": 0,
        })
    };
    Ok(all.into_iter().map(row).collect())
}

/// Ends every session of the account, also the one that asks.
pub(crate) fn change_password(c: &Ctx) -> Handled {
    let digest = c.params.flag("enabledigest")? == Some(true);
    if c.params.flag("enablemysql")? == Some(true) {
        return Err("The account itself is not a database user here. Database users have their own passwords.".into());
    }
    let secret = |name: &str| c.params.required(name).map(|v| Secret(v.into()));
    let (old, new) = (secret("oldpass")?, secret("newpass")?);
    let password = new.clone();
    c.call(Op::Session(session::Op::ChangePassword { user: c.user.into(), old, new }))?;
    // A new password ends it, so without this it is off.
    if digest {
        let (account, login) = (c.user.into(), c.user.into());
        let op = webdisk::Op::Digest { account, login, password: Some(password), on: true };
        match c.call(Op::WebDisk(op)) {
            Ok(_) => {}
            // The session of the caller ended with the old password.
            Err(Stop::Denied) => c.warn("Digest sign-in is off now. Sign in again to switch it on."),
            Err(Stop::Message(why)) => c.warn(format!("Digest sign-in is off now: {why}")),
            Err(other) => return Err(other),
        }
    }
    Ok(Value::Null)
}
