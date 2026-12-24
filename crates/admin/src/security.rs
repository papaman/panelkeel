//! The administrator's functions for the protection of sign-ins, two-factor
//! sign-in, the strength of passwords and the web application firewall.

use crate::protection::rule_sets;
use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::object;
use panelkeel_proto::protection::{RULE_SETS, shown_hit};
use panelkeel_proto::security::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret, session};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("batch_create_cphulk_records", batch_create_records),
    ("cphulk_status", guard_status),
    ("create_cphulk_record", create_record),
    ("delete_cphulk_record", delete_record),
    ("disable_cphulk", |c| switch_guard(c, false)),
    ("enable_cphulk", |c| switch_guard(c, true)),
    ("flush_cphulk_login_history", flush_history),
    ("flush_cphulk_login_history_for_ips", flush_history_for),
    ("get_cphulk_brutes", |c| addresses(c, "brutes", |h| &h.addresses)),
    ("get_cphulk_excessive_brutes", |c| addresses(c, "excessive_brutes", |h| &h.days)),
    ("get_cphulk_failed_logins", |c| attempts(c, "failed_logins", |h| &h.failures)),
    ("get_cphulk_user_brutes", |c| attempts(c, "user_brutes", |h| &h.users)),
    ("load_cphulk_config", load_config),
    ("read_cphulk_records", read_records),
    ("save_cphulk_config", save_config),
    ("set_cphulk_config_key", set_config_key),
    ("twofactorauth_disable_policy", |c| two_factor_done(c, TwoFactorOp::SetPolicy(false))),
    ("twofactorauth_enable_policy", |c| two_factor_done(c, TwoFactorOp::SetPolicy(true))),
    ("twofactorauth_generate_tfa_config", generate_config),
    ("twofactorauth_get_issuer", get_issuer),
    ("twofactorauth_get_user_configs", get_user_configs),
    ("twofactorauth_policy_status", policy_status),
    ("twofactorauth_remove_user_config", remove_user_config),
    ("twofactorauth_set_issuer", |c| two_factor_done(c, TwoFactorOp::SetIssuer(c.params.required("issuer")?.into()))),
    ("twofactorauth_set_tfa_config", set_config),
    ("get_password_strength", password_strength),
    ("getminimumpasswordstrengths", minimum_strengths),
    ("setminimumpasswordstrengths", set_minimum_strengths),
    ("modsec_add_rule", add_rule),
    ("modsec_assemble_config_text", assemble_text),
    ("modsec_batch_settings", batch_settings),
    ("modsec_check_rule", check_rule),
    ("modsec_clone_rule", clone_rule),
    ("modsec_deploy_all_rule_changes", |c| all_changes(c, WafOp::Deploy)),
    ("modsec_deploy_rule_changes", |c| waf_empty(c, WafOp::Deploy(config(c)?))),
    ("modsec_deploy_settings_changes", deploy_settings),
    ("modsec_disable_rule", |c| switch_rule(c, false)),
    ("modsec_disable_vendor", |c| switch_vendor(c, false)),
    ("modsec_disable_vendor_configs", |c| switch_vendor_files(c, false)),
    ("modsec_discard_all_rule_changes", |c| all_changes(c, WafOp::Discard)),
    ("modsec_discard_rule_changes", |c| waf_empty(c, WafOp::Discard(config(c)?))),
    ("modsec_edit_rule", edit_rule),
    ("modsec_enable_vendor", |c| switch_vendor(c, true)),
    ("modsec_enable_vendor_configs", |c| switch_vendor_files(c, true)),
    ("modsec_get_config_text", config_text),
    ("modsec_get_configs", get_configs),
    ("modsec_get_configs_with_changes_pending", waiting_configs),
    ("modsec_get_log", get_log),
    ("modsec_get_rules", get_rules),
    ("modsec_get_settings", get_settings),
    ("modsec_get_vendors", get_vendors),
    ("modsec_is_installed", is_installed),
    ("modsec_make_config_active", |c| waf_empty(c, WafOp::Activate { files: vec![config(c)?], on: true })),
    ("modsec_make_config_inactive", |c| waf_empty(c, WafOp::Activate { files: vec![config(c)?], on: false })),
    ("modsec_remove_rule", |c| waf_empty(c, WafOp::EditRule { file: config(c)?, id: rule_id(c)?, rule: None })),
    ("modsec_remove_setting", |c| {
        waf_empty(c, WafOp::Set(vec![(setting_id(c.params.required("setting_id")?)?, String::new())]))
    }),
    ("modsec_set_config_text", set_text),
    ("modsec_set_setting", set_setting),
    ("modsec_undisable_rule", |c| switch_rule(c, true)),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Security(op))? {
        AnyReply::Security(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done() -> Handled {
    Ok(("OK".into(), None, None))
}

// ---- protection of sign-ins ----

struct Guard {
    settings: GuardSettings,
    firewall_works: bool,
    allow: BTreeMap<String, String>,
    deny: BTreeMap<String, String>,
    from_allowed: bool,
}

fn guard(c: &Ctx) -> Result<Guard, Stop> {
    match call(c, Op::Guard(GuardOp::Read { from: (c.auth)().ip() }))? {
        Reply::Guard { settings, firewall_works, allow, deny, from_allowed } => {
            Ok(Guard { settings, firewall_works, allow, deny, from_allowed })
        }
        _ => Err(unexpected()),
    }
}

/// Documented for the functions that have `skip_enabled_check`.
fn need_enabled(c: &Ctx) -> Result<(), Stop> {
    if c.params.flag("skip_enabled_check")? != Some(true) && !guard(c)?.settings.enabled {
        return Err("The protection of sign-ins is disabled on the server.".into());
    }
    Ok(())
}

fn save(c: &Ctx, settings: GuardSettings) -> Result<(), Stop> {
    call(c, Op::Guard(GuardOp::Save { settings, from: (c.auth)().ip() })).map(|_| ())
}

fn guard_status(c: &Ctx) -> Handled {
    data(json!({ "is_enabled": guard(c)?.settings.enabled as u8, "service": "cPHulk" }))
}

fn switch_guard(c: &Ctx, enabled: bool) -> Handled {
    save(c, GuardSettings { enabled, ..guard(c)?.settings })?;
    done()
}

/// The settings with their documented names. Those that this server does not
/// have carry the value that says so.
fn config_values(g: &Guard) -> Value {
    let s = &g.settings;
    json!({
        "is_enabled": s.enabled as u8,
        "username_based_protection": s.by_user as u8,
        "username_based_protection_for_root": s.root as u8,
        "username_based_protection_local_origin": s.local_only as u8,
        "brute_force_period_mins": s.user_minutes, "brute_force_period_sec": s.user_minutes * 60,
        "max_failures": s.user_failures,
        "ip_based_protection": s.by_address as u8,
        "ip_brute_force_period_mins": s.address_minutes, "ip_brute_force_period_sec": s.address_minutes * 60,
        "max_failures_byip": s.address_failures,
        "mark_as_brute": s.day_failures,
        "lookback_period_min": s.history_minutes, "lookback_time": s.history_minutes * 60,
        "block_brute_force_with_firewall": s.firewall as u8,
        "block_excessive_brute_force_with_firewall": s.firewall_day as u8,
        "can_temp_ban_firewall": g.firewall_works as u8,
        "command_to_run_on_brute_force": "", "command_to_run_on_excessive_brute_force": "",
        "notify_on_brute": 0, "notify_on_root_login": 0, "notify_on_root_login_for_known_netblock": 0,
    })
}

fn load_config(c: &Ctx) -> Handled {
    data(json!({ "cphulk_config": config_values(&guard(c)?) }))
}

/// Applies one documented setting. `None` if there is no setting with this name.
fn apply(s: &mut GuardSettings, name: &str, value: &str) -> Result<Option<()>, String> {
    let flag = || match value {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(format!("“{name}” must be 1 or 0.")),
    };
    let number = || value.parse::<u32>().map_err(|_| format!("“{name}” must be a whole number."));
    let minutes = || match number()? {
        n if n % 60 == 0 => Ok(n / 60),
        _ => Err(format!("“{name}” must be a number of whole minutes, in seconds.")),
    };
    match name {
        "is_enabled" => s.enabled = flag()?,
        "username_based_protection" => s.by_user = flag()?,
        "username_based_protection_for_root" => s.root = flag()?,
        "username_based_protection_local_origin" => s.local_only = flag()?,
        "brute_force_period_mins" => s.user_minutes = number()?,
        "brute_force_period_sec" => s.user_minutes = minutes()?,
        "max_failures" => s.user_failures = number()?,
        "ip_based_protection" => s.by_address = flag()?,
        "ip_brute_force_period_mins" => s.address_minutes = number()?,
        "ip_brute_force_period_sec" => s.address_minutes = minutes()?,
        "max_failures_byip" => s.address_failures = number()?,
        "mark_as_brute" => s.day_failures = number()?,
        "lookback_period_min" => s.history_minutes = number()?,
        "lookback_time" => s.history_minutes = minutes()?,
        "block_brute_force_with_firewall" => s.firewall = flag()?,
        "block_excessive_brute_force_with_firewall" => s.firewall_day = flag()?,
        "command_to_run_on_brute_force" | "command_to_run_on_excessive_brute_force" => {
            if !value.is_empty() {
                return Err(format!("Running commands is not supported, so “{name}” must be empty."));
            }
        }
        "notify_on_brute" | "notify_on_root_login" | "notify_on_root_login_for_known_netblock" => {
            if flag()? {
                return Err(format!("Notifications are not available yet, so “{name}” must be 0."));
            }
        }
        "country_blacklist" | "country_whitelist" => {
            if !value.is_empty() {
                return Err(format!("Rules for countries are not supported, so “{name}” must be empty."));
            }
        }
        _ => return Ok(None),
    }
    Ok(Some(()))
}

fn save_config(c: &Ctx) -> Handled {
    need_enabled(c)?;
    let mut settings = guard(c)?.settings;
    // Undocumented: what is not sent stays as it is.
    for (name, value) in c.params.pairs().filter(|(n, _)| *n != "skip_enabled_check" && !n.starts_with("api.")) {
        if name == "is_enabled" || apply(&mut settings, name, value)?.is_none() {
            return Err(format!("“{name}” is not a setting of this function. Nothing was changed.").into());
        }
    }
    save(c, settings)?;
    // The setup turns `UseDNS` off, so a restart is never needed. The fields are for clients that read them.
    data(json!({ "cphulk_config": config_values(&guard(c)?), "restart_ssh": 0, "warning": "" }))
}

fn set_config_key(c: &Ctx) -> Handled {
    let (key, value) = (c.params.required("key")?, c.params.get("value").ok_or("The “value” parameter is required.")?);
    let mut settings = guard(c)?.settings;
    if apply(&mut settings, key, value)?.is_none() {
        return Err(format!("There is no setting named “{}” that can be changed.", key.escape_debug()).into());
    }
    save(c, settings)?;
    let mut config = config_values(&guard(c)?);
    config["country_blacklist"] = json!("");
    config["country_whitelist"] = json!("");
    data(json!({ "cphulk_config": config }))
}

fn list(c: &Ctx) -> Result<(List, &'static str), Stop> {
    match c.params.required("list_name")? {
        "white" => Ok((List::Allow, "white")),
        "black" => Ok((List::Deny, "black")),
        _ => Err("“list_name” must be “white” or “black”.".into()),
    }
}

struct Records {
    done: Vec<String>,
    failed: BTreeMap<String, String>,
    lifted: u64,
}

fn records(c: &Ctx, op: GuardOp) -> Result<Records, Stop> {
    match call(c, Op::Guard(op))? {
        Reply::Records { done, failed, lifted } => Ok(Records { done, failed, lifted }),
        _ => Err(unexpected()),
    }
}

/// Where the caller is. For the server itself, its own address.
fn requester(c: &Ctx) -> String {
    (c.auth)().ip().map_or_else(|| "127.0.0.1".into(), |ip| ip.to_canonical().to_string())
}

fn add_records(c: &Ctx, sent: Vec<(String, String)>, comment: &str) -> Result<Value, Stop> {
    let (list, name) = list(c)?;
    let r = records(c, GuardOp::AddRecords { list, records: sent, from: (c.auth)().ip() })?;
    if r.done.is_empty() {
        let why = r.failed.iter().map(|(ip, why)| format!("{ip}: {why}")).collect::<Vec<_>>().join(" ");
        return Err(format!("No record was added. {why}").into());
    }
    Ok(json!({
        "comment": comment, "ips_added": r.done, "ips_failed": r.failed, "list_name": name,
        "ip_blocks_removed": r.lifted, "iptable_bans_removed": 0,
        "requester_ip": requester(c), "requester_ip_is_whitelisted": guard(c)?.from_allowed as u8,
    }))
}

fn create_record(c: &Ctx) -> Handled {
    need_enabled(c)?;
    let comment = c.params.get("comment").unwrap_or_default();
    let all = c.params.list("ip");
    if all.is_empty() {
        return Err("The “ip” parameter is required.".into());
    }
    data(add_records(c, all.into_iter().map(|ip| (ip, comment.to_owned())).collect(), comment)?)
}

fn batch_create_records(c: &Ctx) -> Handled {
    need_enabled(c)?;
    let wrong = "“records” must be a list of objects with “ip” and “comment”.";
    let sent: Vec<Value> = serde_json::from_str(c.params.required("records")?).map_err(|_| wrong)?;
    let mut all = Vec::new();
    for record in &sent {
        let comment = match &record["comment"] {
            Value::Null => "",
            other => other.as_str().ok_or(wrong)?,
        };
        all.push((record["ip"].as_str().ok_or(wrong)?.to_owned(), comment.to_owned()));
    }
    if all.is_empty() {
        return Err(wrong.into());
    }
    let sent: Vec<String> = all.iter().map(|(ip, _)| ip.clone()).collect();
    // Each record has its own comment, so there is no common one.
    let mut out = add_records(c, all, "")?;
    let original: Vec<String> = sent.into_iter().filter(|ip| out["ips_failed"].get(ip).is_none()).collect();
    out["original_ips_added"] = json!(original);
    data(out)
}

fn delete_record(c: &Ctx) -> Handled {
    need_enabled(c)?;
    let (list, name) = list(c)?;
    let all = c.params.list("ip");
    if all.is_empty() {
        return Err("The “ip” parameter is required.".into());
    }
    let r = records(c, GuardOp::RemoveRecords { list, records: all })?;
    if r.done.is_empty() {
        let why = r.failed.iter().map(|(ip, why)| format!("{ip}: {why}")).collect::<Vec<_>>().join(" ");
        return Err(format!("No record was removed. {why}").into());
    }
    data(json!({
        "ips_removed": r.done, "ips_failed": r.failed, "list_name": name,
        "requester_ip": requester(c), "requester_ip_is_whitelisted": guard(c)?.from_allowed as u8,
    }))
}

fn read_records(c: &Ctx) -> Handled {
    need_enabled(c)?;
    let (list, name) = list(c)?;
    let g = guard(c)?;
    let warning = if g.from_allowed || (c.auth)().ip().is_none() {
        ""
    } else {
        "Your address is not on the list of addresses that are never blocked."
    };
    data(json!({
        "ips_in_list": if list == List::Allow { g.allow } else { g.deny }, "list_name": name,
        "requester_ip": requester(c), "requester_ip_is_whitelisted": g.from_allowed as u8,
        "restart_ssh": 0, "warning_ip": warning, "warning_ssh": "",
    }))
}

fn forget(c: &Ctx, addresses: Option<Vec<String>>) -> Result<(u64, u64), Stop> {
    match call(c, Op::Guard(GuardOp::Forget { addresses }))? {
        Reply::Forgotten { failures, firewall } => Ok((failures, firewall)),
        _ => Err(unexpected()),
    }
}

fn flush_history(c: &Ctx) -> Handled {
    data(json!({ "records_removed": forget(c, None)?.0 }))
}

fn flush_history_for(c: &Ctx) -> Handled {
    let all = c.params.list("ip");
    if all.is_empty() {
        return Err("The “ip” parameter is required.".into());
    }
    let (records, firewall) = forget(c, Some(all))?;
    data(json!({ "records_removed": records, "iptable_bans_removed": firewall }))
}

fn history(c: &Ctx) -> Result<History, Stop> {
    match call(c, Op::Guard(GuardOp::History))? {
        Reply::History(h) => Ok(h),
        _ => Err(unexpected()),
    }
}

fn times(a: &Attempt) -> Value {
    let text = |t: i64| {
        chrono::DateTime::from_timestamp(t, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    };
    let left = (a.until - chrono::Utc::now().timestamp()).max(0);
    json!({ "logintime": text(a.at), "exptime": text(a.until), "timeleft": (left + 59) / 60, "ip": a.ip })
}

fn addresses(c: &Ctx, key: &str, which: fn(&History) -> &Vec<Attempt>) -> Handled {
    let rows = which(&history(c)?)
        .iter()
        .map(|a| {
            let mut row = times(a);
            row["notes"] = json!("Too many sign-ins failed from this address.");
            row
        })
        .collect::<Vec<_>>();
    data(object([(key.to_owned(), json!(rows))]))
}

fn attempts(c: &Ctx, key: &str, which: fn(&History) -> &Vec<Attempt>) -> Handled {
    let rows = which(&history(c)?)
        .iter()
        .map(|a| {
            // The documented examples are the names of the services' programs.
            let (service, program) = match a.service {
                Service::Panel => ("panel", "panelkeel"),
                Service::Mail => ("mail", "dovecot"),
                Service::Ftp => ("ftp", "ftp"),
                Service::Ssh => ("ssh", "sshd"),
                Service::WebDisk => ("webdisk", "panelkeel"),
            };
            let mut row = times(a);
            row["user"] = json!(a.user);
            row["service"] = json!(service);
            row["authservice"] = json!(program);
            row
        })
        .collect::<Vec<_>>();
    data(object([(key.to_owned(), json!(rows))]))
}

// ---- two-factor sign-in ----

fn two_factor(c: &Ctx, op: TwoFactorOp) -> Result<Reply, Stop> {
    call(c, Op::TwoFactor(op))
}

fn two_factor_done(c: &Ctx, op: TwoFactorOp) -> Handled {
    two_factor(c, op)?;
    done()
}

fn policy_status(c: &Ctx) -> Handled {
    let Reply::On(on) = two_factor(c, TwoFactorOp::Policy)? else { return Err(unexpected()) };
    data(json!({ "is_enabled": on as u8 }))
}

fn generate_config(c: &Ctx) -> Handled {
    match two_factor(c, TwoFactorOp::Generate { user: None })? {
        Reply::Generated { secret, address } => data(json!({ "secret": secret.0, "otpauth_str": address.0 })),
        _ => Err(unexpected()),
    }
}

fn set_config(c: &Ctx) -> Handled {
    let secret = Secret(c.params.required("secret")?.into());
    two_factor(c, TwoFactorOp::Set { user: None, secret, code: c.params.required("tfa_token")?.into() })?;
    data(json!({ "success": 1 }))
}

fn get_issuer(c: &Ctx) -> Handled {
    match two_factor(c, TwoFactorOp::Issuer)? {
        Reply::Issuer { issuer, everywhere } => data(json!({ "issuer": issuer, "system_wide_issuer": everywhere })),
        _ => Err(unexpected()),
    }
}

fn get_user_configs(c: &Ctx) -> Handled {
    let user = c.params.text("user").map(String::from);
    let Reply::Users(on) = two_factor(c, TwoFactorOp::List { user: user.clone() })? else { return Err(unexpected()) };
    let row =
        |user: &String, domain: &str| json!({ "is_enabled": on.contains_key(user) as u8, "primary_domain": domain });
    let mut all = Map::new();
    match user.as_deref() {
        // Undocumented: root has no domain, but whoever turns it off for others must see it.
        Some("root") => _ = all.insert("root".into(), row(&"root".into(), "")),
        // Also for a reseller's own account, which is not among its customers.
        Some(user) => {
            let op = AnyOp::Session(session::Op::Account { user: user.into() });
            let AnyReply::Session(session::Reply::Account { info, .. }) = c.call(op)? else { return Err(unexpected()) };
            all.insert(info.user.clone(), row(&info.user, &info.domain));
        }
        None => {
            let AnyReply::Accounts(accounts) = c.call(AnyOp::ListAccounts { search: None })? else {
                return Err(unexpected());
            };
            all.extend(accounts.iter().map(|a| (a.user.clone(), row(&a.user, &a.domain))));
            if two_factor(c, TwoFactorOp::List { user: Some("root".into()) }).is_ok() {
                all.insert("root".into(), row(&"root".into(), ""));
            }
        }
    }
    data(Value::Object(all))
}

fn remove_user_config(c: &Ctx) -> Handled {
    let users = c.params.list("user");
    if users.is_empty() {
        return Err("The “user” parameter is required.".into());
    }
    match two_factor(c, TwoFactorOp::Remove { users })? {
        Reply::Removed { done, failed } => data(json!({ "users_modified": done, "failed": failed })),
        _ => Err(unexpected()),
    }
}

// ---- strength of passwords ----

const STRENGTHS: &[&str] = &["createacct", "ftp", "list", "mysql", "passwd", "postgres", "sshkey", "virtual"];

fn password_strength(c: &Ctx) -> Handled {
    match call(c, Op::Strength(StrengthOp::Measure(Secret(c.params.required("password")?.into()))))? {
        Reply::Strength(n) => data(json!({ "strength": n })),
        _ => Err(unexpected()),
    }
}

fn minimum_strengths(c: &Ctx) -> Handled {
    let Reply::Strengths { everything, uses } = call(c, Op::Strength(StrengthOp::Read))? else {
        return Err(unexpected());
    };
    let of = |name: &str| if name == "default" { everything } else { uses.get(name).copied().unwrap_or(everything) };
    let names: Vec<&str> = match c.params.text("name") {
        Some(name) => match STRENGTHS.iter().chain(&["default"]).find(|n| **n == name) {
            Some(name) => vec![name],
            None => return Err(format!("There is no setting named “{}”.", name.escape_debug()).into()),
        },
        None => STRENGTHS.iter().copied().chain(["default"]).collect(),
    };
    data(object(names.into_iter().map(|n| (n.to_owned(), json!(of(n))))))
}

fn set_minimum_strengths(c: &Ctx) -> Handled {
    let mut values = Vec::new();
    for (name, value) in c.params.pairs().filter(|(n, v)| !n.starts_with("api.") && !v.is_empty()) {
        if name != "default" && !STRENGTHS.contains(&name) {
            return Err(format!("There is no setting named “{}”. Nothing was changed.", name.escape_debug()).into());
        }
        let value = value.parse().map_err(|_| format!("“{name}” must be a number from 0 to 100."))?;
        values.push((Use::from_name(name), Some(value)));
    }
    if values.is_empty() {
        return Err("Give at least one strength.".into());
    }
    call(c, Op::Strength(StrengthOp::Set(values)))?;
    done()
}

// ---- web application firewall ----

fn waf(c: &Ctx, op: WafOp) -> Result<Reply, Stop> {
    call(c, Op::Waf(op))
}

/// For functions that are documented with empty data.
fn waf_empty(c: &Ctx, op: WafOp) -> Handled {
    waf(c, op)?;
    data(json!({}))
}

fn config(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("config")?.into())
}

fn rule_id(c: &Ctx) -> Result<u64, Stop> {
    Ok(c.params.required("id")?.parse().map_err(|_| "“id” must be the number of a rule.")?)
}

fn is_installed(c: &Ctx) -> Handled {
    let Reply::On(on) = waf(c, WafOp::Installed)? else { return Err(unexpected()) };
    data(json!({ "data": { "installed": on as u8 } }))
}

struct Setting {
    id: u8,
    directive: &'static str,
    name: &'static str,
    about: &'static str,
    /// What the server does without this setting.
    default: &'static str,
    options: &'static [(&'static str, &'static str)],
    kind: &'static str,
    check: &'static str,
}

const SETTINGS: &[Setting] = &[
    Setting {
        id: 0,
        directive: "SecAuditEngine",
        name: "Log",
        about: "Which requests are written to the log.",
        default: "RelevantOnly",
        options: &[("On", "Every request"), ("Off", "No request"), ("RelevantOnly", "Requests that a rule noticed")],
        kind: "radio",
        check: "",
    },
    Setting {
        id: 1,
        directive: "SecConnEngine",
        name: "Connections",
        about: "What happens to rules about connections.",
        default: "Off",
        options: ENGINE,
        kind: "radio",
        check: "",
    },
    Setting {
        id: 2,
        directive: "SecRuleEngine",
        name: "Rules",
        about: "What happens to requests that break a rule.",
        default: "On",
        options: ENGINE,
        kind: "radio",
        check: "",
    },
    Setting {
        id: 3,
        directive: "SecDisableBackendCompression",
        name: "Compression behind a proxy",
        about: "Whether servers behind this one must answer without compression.",
        default: "Off",
        options: &[("On", "Turn compression off there"), ("Off", "Leave it")],
        kind: "radio",
        check: "",
    },
    Setting {
        id: 4,
        directive: "SecGeoLookupDb",
        name: "Database of countries",
        about: "The file that tells rules which country an address belongs to.",
        default: "",
        options: &[],
        kind: "text",
        check: "path",
    },
    Setting {
        id: 5,
        directive: "SecGsbLookupDb",
        name: "Database of dangerous links",
        about: "The file with addresses of dangerous pages, for rules that look them up.",
        default: "",
        options: &[],
        kind: "text",
        check: "path",
    },
    Setting {
        id: 7,
        directive: "SecHttpBlKey",
        name: "Key for the list of known attackers",
        about: "Your key for the public list that rules with @rbl can ask.",
        default: "",
        options: &[],
        kind: "text",
        check: "honeypotAccessKey",
    },
    Setting {
        id: 8,
        directive: "SecPcreMatchLimit",
        name: "Work limit of a pattern",
        about: "How much work one pattern may take before it gives up.",
        default: "100000",
        options: &[],
        kind: "number",
        check: "positiveInteger",
    },
    Setting {
        id: 9,
        directive: "SecPcreMatchLimitRecursion",
        name: "Depth limit of a pattern",
        about: "How deep one pattern may search before it gives up.",
        default: "100000",
        options: &[],
        kind: "number",
        check: "positiveInteger",
    },
];

const ENGINE: &[(&str, &str)] = &[
    ("On", "Apply the rules"),
    ("Off", "Ignore the rules"),
    ("DetectionOnly", "Write to the log, but refuse nothing"),
];

fn setting_id(text: &str) -> Result<u8, String> {
    text.parse().map_err(|_| "“setting_id” must be the number of a setting.".into())
}

/// `state` is documented as a text in some functions and as a number in others.
fn setting(s: &Setting, state: Option<&String>) -> Value {
    let mut out = json!({
        "setting_id": s.id, "directive": s.directive, "name": s.name, "description": s.about, "default": s.default,
        "state": state.map_or("", String::as_str), "type": s.kind,
        "url": format!(
            "https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)#{}",
            s.directive.to_ascii_lowercase()
        ),
    });
    if s.kind == "radio" {
        let options = s.options.iter().map(|(option, name)| json!({ "option": option, "name": name }));
        out["radio_options"] = options.collect();
    }
    if !s.check.is_empty() {
        out["validation"] = json!([s.check]);
    }
    if s.directive.ends_with("Engine") {
        out["engine"] = json!(1);
    }
    if state.is_none() {
        out["missing"] = json!(1);
    }
    out
}

fn current_settings(c: &Ctx) -> Result<BTreeMap<u8, String>, Stop> {
    match waf(c, WafOp::Settings)? {
        Reply::Settings(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn get_settings(c: &Ctx) -> Handled {
    let now = current_settings(c)?;
    data(json!({ "settings": SETTINGS.iter().map(|s| setting(s, now.get(&s.id))).collect::<Vec<_>>() }))
}

/// In use at once. Documented as a change that waits, so `modsec_deploy_settings_changes` finds nothing to do.
fn set_setting(c: &Ctx) -> Handled {
    let id = setting_id(c.params.required("setting_id")?)?;
    waf(c, WafOp::Set(vec![(id, c.params.required("state")?.into())]))?;
    let now = current_settings(c)?;
    let Some(s) = SETTINGS.iter().find(|s| s.id == id) else { return Err(unexpected()) };
    let mut out = setting(s, now.get(&id));
    if let Some(n) = out["state"].as_str().and_then(|t| t.parse::<u64>().ok()) {
        out["state"] = json!(n);
    }
    // Not documented for this function.
    out.as_object_mut().into_iter().for_each(|o| _ = o.remove("engine"));
    Ok(("The setting is in use now.".into(), Some(out), None))
}

fn deploy_settings(c: &Ctx) -> Handled {
    current_settings(c)?;
    Ok(("Settings are in use as soon as they are set, so no change was waiting.".into(), Some(json!({})), None))
}

fn batch_settings(c: &Ctx) -> Handled {
    let mut values = Vec::new();
    // Documented with numbers right after the name, elsewhere with a hyphen between.
    for (name, id) in c.params.pairs().filter(|(n, v)| n.starts_with("setting_id") && !v.is_empty()) {
        let number = &name["setting_id".len()..];
        let id = setting_id(id)?;
        let remove = c.params.flag(&format!("remove{number}"))? == Some(true);
        values
            .push((id, if remove { String::new() } else { c.params.required(&format!("state{number}"))?.to_owned() }));
    }
    if values.is_empty() {
        return Err("The “setting_id” parameter is required.".into());
    }
    let ids: Vec<u8> = values.iter().map(|(id, _)| *id).collect();
    waf(c, WafOp::Set(values))?;
    let now = current_settings(c)?;
    let changed = SETTINGS.iter().filter(|s| ids.contains(&s.id)).map(|s| {
        let mut out = setting(s, now.get(&s.id));
        // Documented for `modsec_get_settings` only.
        for name in ["missing", "validation"] {
            out.as_object_mut().into_iter().for_each(|o| _ = o.remove(name));
        }
        out["engine"] = json!(s.directive.ends_with("Engine") as u8);
        out
    });
    data(json!({ "updated_settings": changed.collect::<Vec<_>>() }))
}

fn files(c: &Ctx) -> Result<Vec<WafFile>, Stop> {
    match waf(c, WafOp::Files)? {
        Reply::Files(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn file(f: &WafFile) -> Value {
    json!({ "active": f.active as u8, "config": f.file, "vendor_id": f.vendor })
}

fn get_configs(c: &Ctx) -> Handled {
    data(json!({ "configs": files(c)?.iter().map(file).collect::<Vec<_>>() }))
}

fn waiting_configs(c: &Ctx) -> Handled {
    let all = files(c)?;
    data(json!({ "configs": all.iter().filter(|f| f.waiting).map(|f| &f.file).collect::<Vec<_>>() }))
}

fn get_vendors(c: &Ctx) -> Handled {
    let all = files(c)?;
    let of = |id: &str| -> Vec<&WafFile> { all.iter().filter(|f| f.vendor == id).collect() };
    let mut vendors = vec![];
    if let Some(first) = of("OWASP").first() {
        vendors.push(system_vendor(first));
    }
    for set in rule_sets::all(c)? {
        let mut row = rule_sets::row(&set.about, true);
        row["enabled"] = json!(set.on as u8);
        row["update"] = json!(set.follow as u8);
        row["inst_dist"] = json!(set.about.version);
        vendors.push(row);
    }
    for vendor in &mut vendors {
        let files = of(vendor["vendor_id"].as_str().unwrap_or_default());
        vendor["in_use"] = json!(files.iter().filter(|f| f.active).count());
        vendor["configs"] = files.iter().map(|f| file(f)).collect();
    }
    data(json!({ "vendors": vendors }))
}

fn system_vendor(first: &WafFile) -> Value {
    json!({
        "vendor_id": first.vendor, "name": "OWASP CRS", "enabled": first.vendor_active as u8, "installed": 1,
        "description": "Rules against common attacks. They come from the operating system, which also updates them.",
        "vendor_url": "https://coreruleset.org/", "path": panelkeel_places::here().waf_rules,
        "cpanel_provided": 0, "update": 0,
        // It was not downloaded from an address.
        "archive_url": "", "dist_md5": "", "dist_sha512": "", "inst_dist": "", "installed_from": "", "report_url": "",
        "supported_versions": [],
    })
}

/// The names of the files that are in use.
pub(crate) fn active_files(c: &Ctx) -> Result<Vec<String>, Stop> {
    Ok(files(c)?.into_iter().filter(|f| f.active).map(|f| f.file).collect())
}

fn switch_vendor(c: &Ctx, on: bool) -> Handled {
    waf_empty(c, WafOp::ActivateVendor { vendor: c.params.required("vendor_id")?.into(), on })
}

fn switch_vendor_files(c: &Ctx, on: bool) -> Handled {
    let vendor = c.params.required("vendor_id")?;
    let names: Vec<String> = files(c)?.into_iter().filter(|f| f.vendor == vendor).map(|f| f.file).collect();
    if names.is_empty() {
        return Err("There is no set of rules with this name.".into());
    }
    waf(c, WafOp::Activate { files: names.clone(), on })?;
    let rows = names.iter().map(|f| json!({ "config": f, "active": on as u8, "ok": 1 }));
    data(json!({ "outcomes": rows.collect::<Vec<_>>() }))
}

fn chunk(rule: &WafRule, files: &[WafFile]) -> Value {
    let of = files.iter().find(|f| f.file == rule.file);
    let mut out = json!({
        "config": rule.file, "config_active": of.is_some_and(|f| f.active) as u8, "disabled": rule.disabled as u8,
        "meta_msg": rule.message, "rule": rule.text, "staged": rule.waiting as u8,
        "vendor_active": of.is_some_and(|f| !f.vendor.is_empty() && f.vendor_active) as u8,
        "vendor_id": of.map(|f| f.vendor.as_str()).unwrap_or_default(),
    });
    if let Some(id) = rule.id {
        out["id"] = json!(id);
    }
    out
}

fn get_rules(c: &Ctx) -> Handled {
    let all = files(c)?;
    let names = |key| c.params.text(key).unwrap_or_default().split(',').map(str::trim).filter(|n| !n.is_empty());
    let mut wanted: Vec<String> = names("config").map(String::from).collect();
    for vendor in names("vendor_id") {
        let before = wanted.len();
        wanted.extend(all.iter().filter(|f| f.vendor == vendor).map(|f| f.file.clone()));
        if wanted.len() == before {
            return Err(format!("There is no set of rules named “{}”.", vendor.escape_debug()).into());
        }
    }
    if wanted.is_empty() {
        return Err("Give “config” or “vendor_id”.".into());
    }
    let staged = all.iter().any(|f| f.waiting && wanted.contains(&f.file));
    let Reply::Rules(rules) = waf(c, WafOp::Rules { files: wanted })? else { return Err(unexpected()) };
    let no_comments = c.params.flag("exclude_bare_comments")?.unwrap_or(false);
    let no_others = c.params.flag("exclude_other_directives")?.unwrap_or(false);
    let comment = |r: &WafRule| r.other && r.text.lines().all(|l| l.trim_start().starts_with('#'));
    let shown = rules.iter().filter(|r| !r.other || if comment(r) { !no_comments } else { !no_others });
    data(json!({ "chunks": shown.map(|r| chunk(r, &all)).collect::<Vec<_>>(), "staged_changes": staged as u8 }))
}

/// The one rule that a change produced.
fn changed(c: &Ctx, op: WafOp) -> Result<Value, Stop> {
    match waf(c, op)? {
        Reply::Rules(rules) if !rules.is_empty() => Ok(chunk(&rules[0], &files(c)?)),
        _ => Err(unexpected()),
    }
}

fn add_rule(c: &Ctx) -> Handled {
    let mut rule = changed(c, WafOp::AddRule { file: config(c)?, rule: c.params.required("rule")?.into() })?;
    // A second rule with the same number is refused.
    rule["duplicate"] = json!(0);
    data(json!({ "rule": rule }))
}

fn clone_rule(c: &Ctx) -> Handled {
    data(json!({ "rule": changed(c, WafOp::CloneRule { file: config(c)?, id: rule_id(c)? })? }))
}

fn edit_rule(c: &Ctx) -> Handled {
    let rule = Some(c.params.required("rule")?.to_owned());
    let mut rule = changed(c, WafOp::EditRule { file: config(c)?, id: rule_id(c)?, rule })?;
    // Documented with these only.
    rule.as_object_mut()
        .into_iter()
        .for_each(|r| r.retain(|k, _| ["disabled", "id", "meta_msg", "rule"].contains(&k.as_str())));
    data(json!({ "rule": rule }))
}

fn switch_rule(c: &Ctx, on: bool) -> Handled {
    waf(c, WafOp::SwitchRule { file: config(c)?, id: rule_id(c)?, on })?;
    done()
}

fn check_rule(c: &Ctx) -> Handled {
    match waf(c, WafOp::Check(c.params.required("rule")?.into()))? {
        Reply::Problem(None) => data(json!({ "valid": 1 })),
        Reply::Problem(Some(why)) => data(json!({ "valid": 0, "problem": why })),
        _ => Err(unexpected()),
    }
}

fn config_text(c: &Ctx) -> Handled {
    match waf(c, WafOp::Text(config(c)?))? {
        Reply::Text(text) => data(json!({ "text": text })),
        _ => Err(unexpected()),
    }
}

fn set_text(c: &Ctx) -> Handled {
    let text = c.params.get("text").ok_or("The “text” parameter is required.")?.into();
    waf_empty(c, WafOp::SetText { file: config(c)?, text, first: true, last: true })
}

fn assemble_text(c: &Ctx) -> Handled {
    let flag = |key| Ok::<_, String>(c.params.flag(key)?.unwrap_or(false));
    let (first, last, deploy) = (flag("init")?, flag("final")?, flag("deploy")?);
    if deploy && !last {
        return Err("Only the final part can be deployed.".into());
    }
    let text = c.params.get("text").unwrap_or_default().into();
    waf(c, WafOp::SetText { file: config(c)?, text, first, last })?;
    if deploy {
        waf(c, WafOp::Deploy(config(c)?))?;
    }
    done()
}

fn all_changes(c: &Ctx, op: fn(String) -> WafOp) -> Handled {
    let (mut failed, mut rows) = (Vec::new(), Vec::new());
    for f in files(c)?.into_iter().filter(|f| f.waiting) {
        match waf(c, op(f.file.clone())) {
            Ok(_) => rows.push(json!({ "config": f.file, "ok": 1 })),
            Err(Stop::Denied) => return Err(Stop::Denied),
            Err(Stop::Message(why)) => {
                rows.push(json!({ "config": f.file, "ok": 0, "exception": why }));
                failed.push(f.file);
            }
        }
    }
    let mut out = json!({ "outcomes": rows });
    if failed.is_empty() {
        return data(out);
    }
    let reason = format!("Some changes failed: {}", failed.join(", "));
    out["failed"] = json!(failed);
    Ok((reason, Some(out), None))
}

fn get_log(c: &Ctx) -> Handled {
    let Reply::Log(hits) = waf(c, WafOp::Log)? else { return Err(unexpected()) };
    let count = hits.len();
    let sets = rule_sets::all(c)?;
    let takes = |h: &WafHit| {
        let mut with = sets.iter().filter(|s| !s.about.report_url.is_empty());
        with.any(|s| h.file.starts_with(&format!("{RULE_SETS}/{}/", s.about.id)))
    };
    // The newest comes first. The log has no numbers of its own.
    let rows = hits.iter().enumerate().map(|(n, h)| shown_hit((count - n) as u64, h, takes(h)));
    data(json!(rows.collect::<Vec<_>>()))
}
