//! API 1 functions: from request parameters to a broker operation, and from
//! the broker's reply to the documented response.
//!
//! Error texts are our own. The documentation lists none.

#![recursion_limit = "256"]

pub mod accounts;
pub mod backup;
pub mod convert;
pub mod db;
pub mod delivery;
pub mod dns;
pub mod dns_partners;
pub mod dnssec;
pub mod domains;
pub mod external;
pub mod features;
pub mod hooks;
pub mod integration;
pub mod ipv6;
pub mod lookup;
pub mod mail;
pub mod mailserver;
pub mod nodes;
pub mod packages;
pub mod php;
pub mod plugins;
pub mod profile;
pub mod protection;
pub mod quota;
pub mod resellers;
pub mod security;
pub mod server;
pub mod session;
pub mod settings;
pub mod setup;
pub mod software;
pub mod ssl;
pub mod stats;
pub mod transfer;
pub mod webapp;
mod webdisk;
pub mod webserver;

use panelkeel_api::{Params, apply_output_controls, fail, object, ok};
use panelkeel_proto::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The documentation version these functions follow. Clients
/// branch on this value, so it names the compatibility level, not our release.
pub const COMPATIBLE_WITH: &str = "11.140.0.0";

pub enum Response {
    Answer(Value),
    /// Bad credentials. The transport decides how to report it.
    AccessDenied,
}

/// What a handler hands back: reason, data, raw output.
pub type Handled = Result<(String, Option<Value>, Option<String>), Stop>;

pub enum Stop {
    Denied,
    Message(String),
}

impl From<String> for Stop {
    fn from(m: String) -> Self {
        Self::Message(m)
    }
}

impl From<&str> for Stop {
    fn from(m: &str) -> Self {
        Self::Message(m.into())
    }
}

pub type Handler = fn(&Ctx) -> Handled;

pub struct Ctx<'a> {
    auth: &'a dyn Fn() -> Auth,
    params: &'a Params,
    broker: &'a dyn Broker,
}

impl Ctx<'_> {
    fn call(&self, op: Op) -> Result<Reply, Stop> {
        match self.broker.call(Request { auth: (self.auth)(), op }) {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(Failure::AccessDenied)) => Err(Stop::Denied),
            Ok(Err(Failure::MissingPrivilege(acl))) => {
                Err(Stop::Message(format!("You do not have the “{acl}” privilege that this function needs.")))
            }
            Ok(Err(Failure::Rejected(m))) => Err(Stop::Message(m)),
            Err(e) => {
                panelkeel_log::error!("broker unavailable: {e}");
                Err(Stop::Message("The server's account service is not available.".into()))
            }
        }
    }

    fn done(&self, op: Op, reason: &str) -> Handled {
        self.call(op)?;
        Ok((reason.into(), None, None))
    }
}

/// Accounts, packages, tokens and server information.
pub const CORE: &[(&str, Handler)] = &[
    ("accountsummary", account_summary),
    ("addpkg", add_package),
    ("api_token_create", token_create),
    ("api_token_list", token_list),
    ("api_token_revoke", token_revoke),
    ("applist", app_list),
    ("changepackage", change_package),
    ("createacct", create_account),
    ("gethostname", hostname),
    ("killpkg", kill_package),
    ("listaccts", list_accounts),
    ("listpkgs", packages::list),
    ("myprivs", privileges),
    ("passwd", password),
    ("removeacct", remove_account),
    ("suspendacct", suspend),
    ("systemloadavg", load),
    ("unsuspendacct", unsuspend),
    ("verify_new_username", verify_username),
    ("version", version),
];

const TABLES: &[&[(&str, Handler)]] = &[
    CORE,
    accounts::FUNCTIONS,
    accounts::OWN,
    backup::FUNCTIONS,
    convert::FUNCTIONS,
    dns::FUNCTIONS,
    lookup::FUNCTIONS,
    dns_partners::FUNCTIONS,
    dnssec::FUNCTIONS,
    domains::FUNCTIONS,
    quota::FUNCTIONS,
    ssl::FUNCTIONS,
    ssl::OWN,
    db::FUNCTIONS,
    session::FUNCTIONS,
    mail::FUNCTIONS,
    delivery::FUNCTIONS,
    mailserver::FUNCTIONS,
    protection::FUNCTIONS,
    security::FUNCTIONS,
    packages::FUNCTIONS,
    resellers::FUNCTIONS,
    features::FUNCTIONS,
    php::FUNCTIONS,
    setup::FUNCTIONS,
    stats::FUNCTIONS,
    settings::FUNCTIONS,
    settings::SAVED,
    hooks::FUNCTIONS,
    external::FUNCTIONS,
    integration::FUNCTIONS,
    ipv6::FUNCTIONS,
    plugins::FUNCTIONS,
    server::FUNCTIONS,
    webdisk::FUNCTIONS,
    server::OWN,
    software::FUNCTIONS,
    software::OWN,
    webserver::OWN,
    transfer::FUNCTIONS,
    webapp::FUNCTIONS,
    profile::FUNCTIONS,
    nodes::FUNCTIONS,
];

fn table() -> impl Iterator<Item = &'static (&'static str, Handler)> {
    TABLES.iter().copied().flatten()
}

/// The names of the functions this server has.
pub fn functions() -> impl Iterator<Item = &'static str> {
    table().map(|(n, _)| *n)
}

pub fn dispatch(function: &str, params: &Params, auth: &dyn Fn() -> Auth, broker: &dyn Broker) -> Response {
    let ctx = Ctx { auth, params, broker };
    let Some((name, handler)) = table().find(|(n, _)| *n == function) else {
        // Credentials first, so that strangers cannot probe for functions.
        return match ctx.call(Op::Privileges) {
            Err(Stop::Denied) => Response::AccessDenied,
            _ => Response::Answer(fail(function, "This function is unknown or not available yet.")),
        };
    };
    let args = || params.pairs().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
    // Its own handler does it, because another function changes many accounts in the same way.
    let event = if name == &"modifyacct" { "" } else { name };
    let done =
        hooks::around(&ctx, event, args, || handler(&ctx), |(_, data, _)| Some(data.clone().unwrap_or_default()));
    let response = match done {
        Err(Stop::Denied) => Response::AccessDenied,
        Err(Stop::Message(m)) => Response::Answer(fail(name, &m)),
        Ok((reason, data, raw)) => {
            let mut answer = ok(name, &reason, data, raw);
            quota::finish(name, &mut answer);
            server::finish(name, &mut answer);
            ipv6::finish(name, &mut answer);
            accounts::finish(name, &mut answer);
            ssl::more::finish(name, &mut answer);
            nodes::finish(name, &mut answer);
            match apply_output_controls(params, &mut answer) {
                Ok(()) => Response::Answer(answer),
                Err(m) => Response::Answer(fail(name, &m)),
            }
        }
    };
    match response {
        Response::Answer(mut answer) => {
            webapp::finish(name, &mut answer);
            Response::Answer(answer)
        }
        denied => denied,
    }
}

fn unexpected() -> Stop {
    Stop::Message("The server's account service sent an unexpected answer.".into())
}

fn data(value: Value) -> Handled {
    Ok(("OK".into(), Some(value), None))
}

fn version(c: &Ctx) -> Handled {
    c.call(Op::Privileges)?;
    data(json!({ "version": COMPATIBLE_WITH }))
}

fn app_list(c: &Ctx) -> Handled {
    c.call(Op::Privileges)?;
    data(json!({ "app": functions().collect::<Vec<_>>() }))
}

fn hostname(c: &Ctx) -> Handled {
    let Reply::ServerInfo { hostname, .. } = c.call(Op::ServerInfo)? else { return Err(unexpected()) };
    data(json!({ "hostname": hostname }))
}

fn load(c: &Ctx) -> Handled {
    let Reply::ServerInfo { load: [one, five, fifteen], .. } = c.call(Op::ServerInfo)? else {
        return Err(unexpected());
    };
    data(json!({ "one": one, "five": five, "fifteen": fifteen }))
}

/// The caller's privileges.
pub(crate) fn rights(c: &Ctx) -> Result<BTreeMap<String, bool>, Stop> {
    match c.call(Op::Privileges)? {
        Reply::Privileges(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn privileges(c: &Ctx) -> Handled {
    let p = rights(c)?;
    data(json!({ "privileges": [object(p.into_iter().map(|(k, v)| (k, json!(v as u8))))] }))
}

fn limit(l: Limit) -> Value {
    l.map_or(json!("unlimited"), |n| json!(n))
}

fn yn(b: bool) -> &'static str {
    if b { "y" } else { "n" }
}

fn account(a: AccountInfo) -> Value {
    let l = &a.limits;
    let (reason, time, locked) = match &a.suspension {
        Some(s) => (s.reason.as_str(), json!(s.at), s.locked),
        None => ("not suspended", Value::Null, false),
    };
    let nodes: Vec<_> = a.mail_node.iter().map(|alias| json!({ "alias": alias, "workload": "Mail" })).collect();
    json!({
        "backup": a.backup as u8, "has_backup": a.has_backup as u8, "legacy_backup": 0, "child_nodes": nodes,
        "ipv6": a.ipv6.map(ipv6::full).into_iter().collect::<Vec<_>>(),
        "outgoing_mail_hold": (a.outgoing_mail == panelkeel_proto::mail::Outgoing::Held) as u8,
        "outgoing_mail_suspended": (a.outgoing_mail == panelkeel_proto::mail::Outgoing::Refused) as u8, "temporary": 0, "is_temporary_domain": 0,
        "standalone_feature": "", "standalone_feature_name": "", "mailbox_format": "maildir",
        "disklimit": limit(l.quota_mb), "diskused": format!("{}M", a.disk_used_mb),
        "inodeslimit": "unlimited", "inodesused": a.inodes_used,
        "domain": a.domain, "email": a.contact_email, "ip": a.ip, "owner": a.owner, "user": a.user,
        "partition": a.home.trim_start_matches('/').split('/').next().unwrap_or_default(), "plan": a.package, "shell": a.shell, "theme": l.theme, "uid": a.uid,
        "maxaddons": limit(l.addon_domains), "maxftp": limit(l.ftp_accounts), "maxlst": limit(l.mailing_lists),
        "maxparked": limit(l.parked_domains), "maxpop": limit(l.email_accounts), "maxsql": limit(l.databases),
        "maxsub": limit(l.subdomains), "max_emailacct_quota": limit(l.mailbox_quota_mb),
        "max_email_per_hour": limit(l.email_per_hour), "max_defer_fail_percentage": limit(l.defer_fail_percentage),
        "min_defer_fail_to_trigger_protection": a.defer_fail_least,
        "startdate": a.created_text, "unix_startdate": a.created_at,
        "suspended": a.suspension.is_some() as u8, "suspendreason": reason, "suspendtime": time,
        "is_locked": locked as u8,
    })
}

fn search_by(name: &str) -> Result<SearchBy, String> {
    Ok(match name {
        "user" => SearchBy::User,
        "domain" => SearchBy::Domain,
        "owner" => SearchBy::Owner,
        "ip" => SearchBy::Ip,
        "package" => SearchBy::Package,
        _ => return Err(format!("Unknown search type “{name}”.")),
    })
}

fn search(p: &Params) -> Result<Option<Search>, String> {
    let (Some(text), Some(by)) = (p.text("search"), p.text("searchtype")) else { return Ok(None) };
    let exact = match p.text("searchmethod") {
        None | Some("regex") => false,
        Some("exact") => true,
        Some(other) => return Err(format!("Unknown search method “{other}”.")),
    };
    Ok(Some(Search { by: search_by(by)?, text: text.into(), exact }))
}

fn list_accounts(c: &Ctx) -> Handled {
    let Reply::Accounts(found) = c.call(Op::ListAccounts { search: search(c.params)? })? else {
        return Err(unexpected());
    };
    let mut rows: Vec<Value> = found.into_iter().map(account).collect();
    if let Some(want) = c.params.text("want") {
        let want: BTreeSet<&str> = want.split(',').map(str::trim).collect();
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            row.retain(|k, _| want.contains(k.as_str()));
        }
    }
    data(json!({ "acct": rows }))
}

fn account_summary(c: &Ctx) -> Handled {
    let exact = |by, text: &str| Search { by, text: text.into(), exact: true };
    let search = match (c.params.text("user"), c.params.text("domain")) {
        (Some(u), _) => exact(SearchBy::User, u),
        (None, Some(d)) => exact(SearchBy::Domain, &d.to_ascii_lowercase()),
        (None, None) => search(c.params)?.ok_or("Give a user or a domain.")?,
    };
    let Reply::Accounts(found) = c.call(Op::AccountSummary { search })? else { return Err(unexpected()) };
    let mut rows: Vec<Value> = found.into_iter().map(account).collect();
    for row in rows.iter_mut().filter_map(Value::as_object_mut) {
        // Documented for listaccts only.
        row.retain(|k, _| !k.starts_with("standalone_feature") && k != "has_backup");
        // A number in listaccts, but documented as text here.
        if let Some(at) = row.get("suspendtime").and_then(Value::as_i64) {
            row.insert("suspendtime".into(), json!(at.to_string()));
        }
    }
    data(json!({ "acct": rows }))
}

/// Limits of the new account that differ from the package's. Zero means unlimited where the documentation says so.
fn own_limits(p: &Params) -> Result<BTreeMap<String, Value>, String> {
    let mut own = BTreeMap::new();
    for (name, field, zero_is_unlimited) in [
        ("quota", "quota_mb", true),
        ("bwlimit", "bandwidth_mb", true),
        ("maxaddon", "addon_domains", false),
        ("maxftp", "ftp_accounts", true),
        ("maxlst", "mailing_lists", true),
        ("maxpark", "parked_domains", false),
        ("maxpop", "email_accounts", true),
        ("maxsql", "databases", true),
        ("maxsub", "subdomains", false),
        ("max_emailacct_quota", "mailbox_quota_mb", true),
        ("max_email_per_hour", "email_per_hour", true),
        ("max_defer_fail_percentage", "defer_fail_percentage", true),
    ] {
        let value = match p.text(name) {
            None => continue,
            Some("unlimited" | "null") => Value::Null,
            Some("0") if zero_is_unlimited => Value::Null,
            Some(v) => json!(v.parse::<u64>().map_err(|_| format!("“{name}” must be a whole number or “unlimited”."))?),
        };
        own.insert(field.into(), value);
    }
    if let Some(v) = p.text("max_team_users") {
        let most = v.parse::<u64>().map_err(|_| "“max_team_users” must be a whole number.")?;
        own.insert("team_users".into(), json!(most));
    }
    for (name, field) in [("cgi", "cgi"), ("hasshell", "shell"), ("ip", "dedicated_ip")] {
        if let Some(on) = p.flag(name)? {
            own.insert(field.into(), json!(on));
        }
    }
    for (name, field) in [("cpmod", "theme"), ("language", "language")] {
        if let Some(v) = p.text(name) {
            own.insert(field.into(), json!(v));
        }
    }
    Ok(own)
}

/// The number of the account's user. Its group has the same.
fn own_number(p: &Params) -> Result<Option<u32>, String> {
    let number = |name: &str| match p.text(name) {
        None => Ok(None),
        Some(v) => v.parse::<u32>().map(Some).map_err(|_| format!("“{name}” must be a whole number.")),
    };
    match (number("uid")?, number("gid")?) {
        (Some(user), Some(group)) if user != group => {
            Err("The user and the group of an account have the same number here, so “uid” and “gid” must be equal."
                .into())
        }
        (user, group) => Ok(user.or(group)),
    }
}

fn create_account(c: &Ctx) -> Handled {
    let p = c.params;
    if p.flag("reseller_without_domain")? == Some(true) {
        return Err("Resellers without a domain are not available yet.".into());
    }
    match p.text("mailbox_format") {
        None | Some("maildir") => {}
        Some(_) => return Err("This server keeps mail in the “maildir” format only.".into()),
    }
    let mail_node = p.text("mail_node_alias").filter(|a| *a != ".local");
    if let Some(alias) = mail_node {
        nodes::check_mail_node(c, alias)?;
    }
    let user = p.required("username")?.to_ascii_lowercase();
    let password = p.text("password").or_else(|| p.text("pass")).map(|v| Secret(v.into()));
    let owner = match (p.text("owner"), p.flag("ownerself")?) {
        (Some(owner), _) => Some(owner.to_owned()),
        (None, Some(true)) => Some(user.clone()),
        _ => None,
    };
    let limits = own_limits(p)?;
    let enhancements = p.list("account_enhancements");
    let more = panelkeel_proto::resellers::More {
        limits,
        uid: own_number(p)?,
        home: p.text("homedir").map(Into::into),
        ip: p.text("customip").map(Into::into),
        save_package: p.flag("savepkg")?.unwrap_or(false),
        package_name: p.text("pkgname").map(Into::into),
        replace_zone: p.flag("forcedns")?.unwrap_or(false),
        enhancements: if enhancements.is_empty() {
            Vec::new()
        } else {
            accounts::enhancement_names(c, enhancements)?.into_iter().collect()
        },
    };
    let op = Op::Resellers(panelkeel_proto::resellers::Op::CreateAccount {
        user,
        domain: p.text("domain").ok_or("Temporary domains are not available yet, so a domain is required.")?.into(),
        password: password.clone(),
        contact_email: p.text("contactemail").unwrap_or_default().into(),
        package: p.text("plan").unwrap_or("default").into(),
        owner,
        reseller: p.flag("reseller")?.unwrap_or(false),
        feature_list: p.text("featurelist").map(Into::into),
        more: Box::new(more),
    });
    let Reply::Created { account: a, generated_password, site_published, dns, quota_problem } = c.call(op)? else {
        return Err(unexpected());
    };
    let here = p.text("mail_node_alias") == Some(".local");
    let moved = if here { Ok(nodes::Moved::Done) } else { nodes::send_mail(c, &a.user, mail_node.map(Into::into)) };
    let mail_note = match (moved, mail_node) {
        (Ok(nodes::Moved::Done), _) => None,
        (Ok(nodes::Moved::Working), _) => Some("is still being set up on the linked server".to_owned()),
        // The caller wants the account with its mail there, or none.
        (Err(e), Some(_)) => {
            c.call(Op::RemoveAccount { user: a.user, keep_dns: false })?;
            return Err(e);
        }
        (Err(Stop::Message(why)), None) => Some(format!("stays on this server, unlike the reseller's: {why}")),
        (Err(denied), None) => return Err(denied),
    };

    let root = a.home.rsplit_once('/').map_or("", |(root, _)| root);
    let mut raw = format!(
        "New account\nDomain: {}\nIp: {} ({})\nUserName: {}\nHomeRoot: {root}\nPackage: {}\n",
        a.domain,
        a.ip,
        yn(a.limits.dedicated_ip),
        a.user,
        a.package
    );
    if p.flag("showpass")? != Some(false)
        && let Some(s) = password.or(generated_password)
    {
        raw += &format!("PassWord: {}\n", s.0);
    }
    if !site_published {
        raw += "Website: not published, because this server has no supported web server\n";
    }
    if let Some(note) = mail_note {
        raw += &format!("Mail: {note}\n");
    }
    if a.limits.dedicated_ip && a.shares_ip {
        raw += "Address: the package gives an address of its own, but the server has no free one\n";
    }
    if let Some(note) = quota::note(quota_problem.as_deref()).filter(|_| a.limits.quota_mb.is_some()) {
        raw += &format!("Disk limit: {note}\n");
    }
    raw += &dns::report(&dns);
    raw += &mail::created(c, &a.user, &a.domain)?;
    // Never drop a setting silently: say which ones had no effect.
    // “cgi” is kept, but websites run no such programs yet.
    const WITHOUT_EFFECT: &[&str] = &["cgi", "digestauth", "enabledigest", "frontpage", "hasuseregns", "useregns"];
    let ignored: Vec<&str> = WITHOUT_EFFECT
        .iter()
        .copied()
        .chain(p.keys().filter(|k| !PARAMETERS.contains(k) && !WITHOUT_EFFECT.contains(k) && !k.starts_with("api.")))
        .filter(|k| p.text(k).is_some_and(|v| v != "0" && v != "n"))
        .collect();
    if !ignored.is_empty() {
        raw += &format!("Not applied by this version: {}\n", ignored.join(", "));
    }
    let mut out = object(dns::nameserver_fields(&dns));
    out["ip"] = json!(a.ip);
    out["package"] = json!(a.package);
    Ok(("Account Creation Ok".into(), Some(out), Some(raw)))
}

/// What `create_account` reads.
const PARAMETERS: &[&str] = &[
    "account_enhancements",
    "bwlimit",
    "cgi",
    "contactemail",
    "cpmod",
    "customip",
    "dkim",
    "dmarc",
    "domain",
    "featurelist",
    "forcedns",
    "gid",
    "hasshell",
    "homedir",
    "ip",
    "language",
    "mail_node_alias",
    "mailbox_format",
    "max_defer_fail_percentage",
    "max_email_per_hour",
    "max_emailacct_quota",
    "max_team_users",
    "maxaddon",
    "maxftp",
    "maxlst",
    "maxpark",
    "maxpop",
    "maxsql",
    "maxsub",
    "mxcheck",
    "owner",
    "ownerself",
    "pass",
    "password",
    "pkgname",
    "plan",
    "quota",
    "reseller",
    "reseller_without_domain",
    "savepkg",
    "showpass",
    "spamassassin",
    "spambox",
    "spf",
    "uid",
    "username",
];

/// Documented parameters that were given and change nothing here, as a sentence for the answer.
pub(crate) fn without_effect(p: &Params, names: &[&str]) -> String {
    let given: Vec<&str> = names.iter().copied().filter(|n| p.text(n).is_some_and(|v| v != "0" && v != "n")).collect();
    if given.is_empty() { String::new() } else { format!(" (without effect here: {})", given.join(", ")) }
}

fn suspend(c: &Ctx) -> Handled {
    let user = c.params.required("user")?.to_owned();
    let raw = format!("{user}'s account has been suspended\n");
    c.call(Op::SuspendAccount {
        user,
        reason: c.params.text("reason").unwrap_or("Unknown").into(),
        lock: c.params.flag("disallowun")?.unwrap_or(false),
        leave_ftp: c.params.flag("leave-ftp-accts-enabled")?.unwrap_or(false),
    })?;
    Ok(("OK".into(), None, Some(raw)))
}

fn unsuspend(c: &Ctx) -> Handled {
    // Nothing of a suspended account goes through another server, so there is nothing to keep.
    let note = without_effect(c.params, &["retain-service-proxies"]);
    c.done(Op::UnsuspendAccount { user: c.params.required("user")?.into() }, &format!("OK{note}"))
}

fn remove_account(c: &Ctx) -> Handled {
    let keep_dns = c.params.flag("keepdns")?.unwrap_or(false);
    // The documentation marks "username" as required but also lists "user".
    let user = c.params.text("username").or_else(|| c.params.text("user")).ok_or("A username is required.")?;
    c.call(Op::RemoveAccount { user: user.into(), keep_dns })?;
    let reason = format!("{user} account removed");
    Ok((reason.clone(), None, Some(reason + "\n")))
}

fn password(c: &Ctx) -> Handled {
    let user = c.params.required("user")?;
    c.call(Op::SetPassword { user: user.into(), password: Secret(c.params.required("password")?.into()) })?;
    // Database users have passwords of their own here.
    let note = without_effect(c.params, &["db_pass_update", "digestauth", "enabledigest"]);
    let reason = match user {
        "root" => {
            "The administrator's password for this panel is changed. The system's root password is not: it still \
                   opens SSH and the console, but no longer the panel."
                .to_owned()
        }
        _ => format!("Password changed for user “{user}”."),
    };
    Ok((reason + &note, Some(json!({ "app": ["system"] })), None))
}

fn change_package(c: &Ctx) -> Handled {
    let (user, package) = (c.params.required("user")?.to_owned(), c.params.required("pkg")?.to_owned());
    let mut raw = format!("Changing plan to {package}\n");
    c.call(Op::ChangePackage { user, package })?;
    if let Some(note) = quota::status(c)? {
        raw += &format!("{note}\n");
    }
    Ok(("OK".into(), None, Some(raw)))
}

fn verify_username(c: &Ctx) -> Handled {
    c.done(Op::CheckUsername { user: c.params.required("user")?.into() }, "OK")
}

/// The limits of a new package that names none. Documented: whoever may not make a package without
/// a limit gets the server's value.
pub(crate) fn new_package(c: &Ctx) -> Result<Limits, Stop> {
    let mut limits = Limits::default();
    let rights = rights(c)?;
    let may = |acl: &str| ["all", acl].iter().any(|a| rights.get(*a) == Some(&true));
    let (disk, traffic, rest) =
        (may("allow-unlimited-disk-pkgs"), may("allow-unlimited-bw-pkgs"), may("allow-unlimited-pkgs"));
    if (disk && traffic && rest) || !may("add-pkg") {
        return Ok(limits);
    }
    let op = Op::Settings(panelkeel_proto::settings::Op::ForPackages);
    let Reply::Settings(panelkeel_proto::settings::Reply::ForPackages { quota, bandwidth, mailbox }) = c.call(op)?
    else {
        return Err(unexpected());
    };
    limits.quota_mb = if disk { limits.quota_mb } else { Some(quota) };
    limits.bandwidth_mb = if traffic { limits.bandwidth_mb } else { Some(bandwidth) };
    limits.mailbox_quota_mb = if rest { limits.mailbox_quota_mb } else { Some(mailbox) };
    Ok(limits)
}

fn add_package(c: &Ctx) -> Handled {
    let limits = package_limits(c, new_package(c)?)?;
    let Reply::Package(name) = c.call(Op::AddPackage { name: c.params.required("name")?.into(), limits })? else {
        return Err(unexpected());
    };
    packages::changed(c, name)
}

/// `d` has the values for what is left out.
fn package_limits(c: &Ctx, d: Limits) -> Result<Limits, Stop> {
    let p = c.params;
    // Zero means unlimited only where the documentation says so.
    let limit = |key: &str, default: Limit, zero_is_unlimited: bool| match p.text(key).or(p.text(&key.to_lowercase())) {
        None => Ok(default),
        Some("unlimited" | "null") => Ok(None),
        Some("0") if zero_is_unlimited => Ok(None),
        Some(v) => v.parse().map(Some).map_err(|_| format!("“{key}” must be a whole number or “unlimited”.")),
    };
    let text = |key: &str, default: String| p.text(key).map_or(default, Into::into);
    let extensions = p.get("_PACKAGE_EXTENSIONS");
    // Without the list, parameters with the names of settings still change those of the extensions it has.
    let names = extensions.map_or_else(|| d.extensions.keys().cloned().collect::<Vec<_>>().join(" "), Into::into);
    let mut new = Limits {
        quota_mb: limit("quota", d.quota_mb, true)?,
        bandwidth_mb: limit("bwlimit", d.bandwidth_mb, true)?,
        addon_domains: limit("maxaddon", d.addon_domains, false)?,
        ftp_accounts: limit("maxftp", d.ftp_accounts, false)?,
        mailing_lists: limit("maxlst", d.mailing_lists, false)?,
        parked_domains: limit("maxpark", d.parked_domains, false)?,
        email_accounts: limit("maxpop", d.email_accounts, false)?,
        databases: limit("maxsql", d.databases, false)?,
        subdomains: limit("maxsub", d.subdomains, false)?,
        mailbox_quota_mb: limit("max_emailacct_quota", d.mailbox_quota_mb, true)?,
        email_per_hour: limit("MAX_EMAIL_PER_HOUR", d.email_per_hour, true)?,
        defer_fail_percentage: limit("MAX_DEFER_FAIL_PERCENTAGE", d.defer_fail_percentage, true)?,
        team_users: limit("max_team_users", Some(d.team_users), false)?.unwrap_or(d.team_users),
        shell: p.flag("hasshell")?.unwrap_or(d.shell),
        cgi: p.flag("cgi")?.unwrap_or(d.cgi),
        dedicated_ip: p.flag("ip")?.unwrap_or(d.dedicated_ip),
        digest_auth: p.flag("digestauth")?.unwrap_or(d.digest_auth),
        feature_list: text("featurelist", d.feature_list),
        theme: text("cpmod", d.theme),
        language: text("language", d.language),
        extensions: d.extensions,
    };
    accounts::set_extensions(c, &mut new, &names)?;
    Ok(new)
}

fn kill_package(c: &Ctx) -> Handled {
    c.done(Op::RemovePackage { name: c.params.required("pkgname")?.into() }, "OK")
}

/// Documented: zero, or nothing, is never.
fn expires_at(c: &Ctx) -> Result<Option<i64>, Stop> {
    match c.params.text("expires_at") {
        None | Some("0") => Ok(None),
        Some(v) => Ok(Some(v.parse().map_err(|_| "“expires_at” must be a Unix time.")?)),
    }
}

fn token_create(c: &Ctx) -> Handled {
    let expires_at = expires_at(c)?;
    let op = Op::CreateToken {
        name: c.params.required("token_name")?.into(),
        acls: c.params.list("acl").into_iter().collect(),
        expires_at,
        allowed_ips: c.params.list("whitelist_ip"),
    };
    let Reply::Token { info, token } = c.call(op)? else { return Err(unexpected()) };
    data(json!({
        "name": info.name, "token": token.0, "acls": info.acls, "create_time": info.created_at,
        "expires_at": info.expires_at, "whitelist_ips": info.allowed_ips,
    }))
}

fn token_list(c: &Ctx) -> Handled {
    let Reply::Tokens(all) = c.call(Op::ListTokens)? else { return Err(unexpected()) };
    let tokens = object(all.into_iter().map(|t| {
        let acls = object(t.acls.into_iter().map(|a| (a, json!(1))));
        let v = json!({
            "name": t.name, "acls": acls, "create_time": t.created_at, "expires_at": t.expires_at,
            "whitelist_ips": t.allowed_ips,
        });
        (t.name, v)
    }));
    data(json!({ "tokens": tokens }))
}

fn token_revoke(c: &Ctx) -> Handled {
    c.done(Op::RevokeTokens { names: c.params.list("token_name") }, "OK")
}
