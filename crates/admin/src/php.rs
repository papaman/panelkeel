//! Server functions (API 1) for the versions and settings of PHP.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::web::{Choice, Op, Pool, PoolSetting, Reply, SETTINGS, Scope, Website};
pub use panelkeel_uapi::php::package;
use panelkeel_uapi::php::{changes, impacted_by, setting_row, site_row, version};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("convert_all_domains_to_fpm", convert_to_fpm),
    ("eol_php_sites", outdated_sites),
    ("get_fpm_count_and_utilization", utilization),
    ("is_conversion_in_progress", conversion),
    ("php_fpm_config_get", pool_get),
    ("php_fpm_config_set", pool_set),
    ("php_get_default_accounts_to_fpm", fpm_default),
    ("php_get_handlers", handlers),
    ("php_get_impacted_domains", impacted),
    ("php_get_installed_versions", installed),
    ("php_get_old_fpm_flag", old_fpm_flag),
    ("php_get_system_default_version", default_version),
    ("php_get_vhost_versions", site_versions),
    ("php_get_vhosts_by_version", sites_by_version),
    ("php_ini_get_content", settings_text),
    ("php_ini_get_directives", settings),
    ("php_ini_set_content", set_settings_text),
    ("php_ini_set_directives", set_settings),
    ("php_set_default_accounts_to_fpm", set_fpm_default),
    ("php_set_handler", set_handler),
    ("php_set_old_fpm_flag", hide_old_fpm),
    ("php_set_session_save_path", set_session_path),
    ("php_set_system_default_version", set_default_version),
    ("php_set_vhost_versions", set_site_versions),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Web(op))? {
        panelkeel_proto::Reply::Web(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// PHP versions get security fixes until the end of these days, as php.net
/// announces them. A newer version than these is taken as supported.
const SUPPORTED_UNTIL: &[(&str, &str)] = &[
    ("8.1", "2025-12-31"),
    ("8.2", "2026-12-31"),
    ("8.3", "2027-12-31"),
    ("8.4", "2028-12-31"),
    ("8.5", "2029-12-31"),
    ("8.6", "2030-12-31"),
];

pub fn outdated(version: &str, today: &str) -> bool {
    let number = |v: &str| v.split_once('.').and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)));
    match SUPPORTED_UNTIL.iter().find(|(v, _)| *v == version) {
        Some((_, last)) => today > *last,
        None => number(version) < number(SUPPORTED_UNTIL[0].0),
    }
}

// ---- versions ----

fn versions(c: &Ctx) -> Result<(Vec<String>, Option<String>), Stop> {
    match call(c, Op::Versions)? {
        Reply::Versions { installed, default } => Ok((installed, default)),
        _ => Err(unexpected()),
    }
}

/// A version that is named in a parameter and cannot be `inherit`.
fn exact_version(c: &Ctx) -> Result<String, Stop> {
    let found = version(c.params.required("version")?, &versions(c)?.0)?;
    Ok(found.ok_or("Name a version here, not “inherit”.")?)
}

fn sites(c: &Ctx) -> Result<Vec<Website>, Stop> {
    match call(c, Op::Websites { account: None })? {
        Reply::Websites(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn installed(c: &Ctx) -> Handled {
    data(json!({ "versions": versions(c)?.0.iter().map(|v| package(v)).collect::<Vec<_>>() }))
}

fn default_version(c: &Ctx) -> Handled {
    match versions(c)?.1 {
        Some(v) => data(json!({ "version": package(&v) })),
        None => Err("PHP is not installed on this server.".into()),
    }
}

fn set_default_version(c: &Ctx) -> Handled {
    let version = version(c.params.required("version")?, &versions(c)?.0)?;
    call(c, Op::SetDefault { version })?;
    Ok(("OK".into(), None, None))
}

fn site_versions(c: &Ctx) -> Handled {
    let row = |w: &Website| {
        let mut row = site_row(w);
        row["is_suspended"] = json!(w.suspended as u8);
        row
    };
    data(json!({ "versions": sites(c)?.iter().map(row).collect::<Vec<_>>() }))
}

fn sites_by_version(c: &Ctx) -> Handled {
    let version = version(c.params.required("version")?, &versions(c)?.0)?;
    let fits = |w: &&Website| match &version {
        Some(v) => w.version == *v,
        None => w.follows_default,
    };
    data(json!({ "vhosts": sites(c)?.iter().filter(fits).map(|w| &w.domain).collect::<Vec<_>>() }))
}

fn set_site_versions(c: &Ctx) -> Handled {
    let version = version(c.params.required("version")?, &versions(c)?.0)?;
    // Undocumented what happens without it: PHP-FPM stays on.
    if c.params.flag("php_fpm")? == Some(false) {
        return Err("PHP runs only through PHP-FPM here, so “php_fpm” cannot be 0.".into());
    }
    let pool = c.params.text("php_fpm_pool_parms").map(pool_numbers).transpose()?;
    let op = Op::Choose { account: None, sites: c.params.list("vhost"), version: Some(Choice::from(version)), pool };
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn impacted(c: &Ctx) -> Handled {
    let domains = c.params.iter().filter(|(n, v)| (*n == "domain" || n.starts_with("domain-")) && !v.is_empty());
    let domains: Vec<String> = domains.map(|(_, v)| v.to_owned()).collect();
    data(impacted_by(&sites(c)?, &domains, c.params.flag("system_default")?)?)
}

fn outdated_sites(c: &Ctx) -> Handled {
    let today = chrono::Utc::now().date_naive().to_string();
    let count = sites(c)?.iter().filter(|w| outdated(&w.version, &today)).count();
    data(json!({ "eol_php_sites": count }))
}

// ---- PHP-FPM ----

fn utilization(c: &Ctx) -> Handled {
    let Reply::Memory(free) = call(c, Op::Memory)? else { return Err(unexpected()) };
    let count = sites(c)?.len();
    // From the documentation: 2 GB in all, or 30 MB for each domain.
    data(json!({
        "domains_to_be_enabled": 0, "domains_using_fpm": count, "total_domains": count, "memory_needed": 0,
        "number_of_new_fpm_accounts_we_can_handle": free / 30, "show_warning": 0,
    }))
}

fn fpm_default(c: &Ctx) -> Handled {
    versions(c)?;
    data(json!({ "default_accounts_to_fpm": 1 }))
}

fn set_fpm_default(c: &Ctx) -> Handled {
    c.params.required("default_accounts_to_fpm")?;
    versions(c)?;
    match c.params.flag("default_accounts_to_fpm")? {
        Some(true) => Ok(("Every website uses PHP-FPM here.".into(), Some(json!({})), None)),
        _ => Err("PHP runs only through PHP-FPM here, so this cannot be turned off.".into()),
    }
}

/// Nothing is left to convert, so there is no process and no log: the number is 0.
fn convert_to_fpm(c: &Ctx) -> Handled {
    c.call(panelkeel_proto::Op::Settings(panelkeel_proto::settings::Op::List))?;
    Ok(("Every website uses PHP-FPM already, so nothing was changed.".into(), Some(json!({ "build_id": 0 })), None))
}

fn conversion(c: &Ctx) -> Handled {
    versions(c)?;
    data(json!({ "inProgress": 0 }))
}

// ---- handlers ----

/// Programs of the web server that run PHP themselves. Without them, which is documented as “none”,
/// only PHP-FPM runs it.
const HANDLER: &str = "none";

fn handlers(c: &Ctx) -> Handled {
    let all = versions(c)?.0;
    let wanted = c.params.text("version").map(|v| version(v, &all)).transpose()?.flatten();
    let row =
        |v: &String| json!({ "version": package(v), "current_handler": HANDLER, "available_handlers": [HANDLER] });
    let rows: Vec<Value> = all.iter().filter(|v| wanted.as_ref().is_none_or(|w| w == *v)).map(row).collect();
    data(json!({ "version_handlers": rows }))
}

fn set_handler(c: &Ctx) -> Handled {
    version(c.params.required("version")?, &versions(c)?.0)?;
    match c.params.required("handler")? {
        HANDLER => Ok(("PHP-FPM runs every website here, and this is so already.".into(), None, None)),
        other => {
            Err(format!("“{}” is not installed here. PHP runs only through PHP-FPM.", other.escape_debug()).into())
        }
    }
}

/// One folder for all accounts would show each of them the names of the others' sessions.
fn set_session_path(c: &Ctx) -> Handled {
    c.call(panelkeel_proto::Op::Settings(panelkeel_proto::settings::Op::List))?;
    Err("Each account keeps its sessions in its own home directory here, so there is no path for all of them.".into())
}

fn old_fpm_flag(c: &Ctx) -> Handled {
    versions(c)?;
    data(json!({ "old_fpm_flag": 0 }))
}

/// Documented: hides a message about an old set-up of PHP-FPM.
fn hide_old_fpm(c: &Ctx) -> Handled {
    c.call(panelkeel_proto::Op::Settings(panelkeel_proto::settings::Op::List))?;
    Ok((
        "This panel never shows that message, so nothing had to be changed.".into(),
        Some(json!({ "success": 1 })),
        None,
    ))
}

fn number(name: &str, value: &str) -> Result<Option<u32>, String> {
    value.parse().map(Some).map_err(|_| format!("“{name}” must be a whole number."))
}

/// Sets one of the three numbers. The answer says whether the name is one of them.
fn pool_number(pool: &mut Pool, name: &str, value: &str) -> Result<bool, String> {
    let place = match name {
        "pm_max_children" => &mut pool.max_children,
        "pm_max_requests" => &mut pool.max_requests,
        "pm_process_idle_timeout" => &mut pool.idle_timeout,
        _ => return Ok(false),
    };
    *place = number(name, value)?;
    Ok(true)
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

fn pool_numbers(json: &str) -> Result<Pool, String> {
    let wrong = "“php_fpm_pool_parms” must be a JSON object, such as {\"pm_max_children\": 5}.";
    let values: BTreeMap<String, Value> = serde_json::from_str(json).map_err(|_| wrong)?;
    let mut pool = Pool::default();
    for (name, value) in values {
        if !pool_number(&mut pool, &name, &text(&value))? {
            return Err(format!("There is no pool option “{name}” here, so nothing was changed."));
        }
    }
    Ok(pool)
}

fn site(c: &Ctx) -> Option<String> {
    c.params.text("domain").map(str::to_owned)
}

fn pool_get(c: &Ctx) -> Handled {
    let Reply::Pool(pool) = call(c, Op::ReadPool { site: site(c) })? else { return Err(unexpected()) };
    let numbers = [
        ("pm_max_children", pool.max_children),
        ("pm_max_requests", pool.max_requests),
        ("pm_process_idle_timeout", pool.idle_timeout),
    ];
    let numbers = numbers.into_iter().map(|(name, n)| (name.to_owned(), 0, n.unwrap_or(0).to_string()));
    let settings = pool.settings.into_iter().map(|(name, s)| (name, if s.fixed { 1 } else { 2 }, s.value));
    let row = |(name, kind, value)| json!({ "base_flag_name": name, "trinary_admin_value": kind, "value": value });
    data(json!({ "config": numbers.chain(settings).map(row).collect::<Vec<_>>() }))
}

fn pool_set(c: &Ctx) -> Handled {
    let wrong = "“config” must be a list of objects with “base_flag_name”, “trinary_admin_value” and “value”.";
    let rows: Vec<Value> = serde_json::from_str(c.params.required("config")?).map_err(|_| wrong)?;
    let mut changes = Pool::default();
    for row in rows {
        let name = row["base_flag_name"].as_str().ok_or(wrong)?.to_owned();
        let (value, kind) = (row.get("value").map(text).ok_or(wrong)?, text(&row["trinary_admin_value"]));
        if pool_number(&mut changes, &name, &value)? {
            continue;
        }
        if ["doc_root", "error_log"].contains(&name.as_str()) {
            return Err(
                format!("“{name}” belongs to the website here and cannot be changed, so nothing was changed.").into()
            );
        }
        let known = SETTINGS.iter().any(|s| s.name == name);
        let fixed = match kind.as_str() {
            _ if !known => return Err(format!("The panel does not change “{name}”, so nothing was changed.").into()),
            "1" => true,
            "2" => false,
            _ => return Err(format!("“trinary_admin_value” of “{name}” must be 1 or 2.").into()),
        };
        changes.settings.insert(name, PoolSetting { value, fixed });
    }
    let only_check = match c.params.text("validate_only") {
        Some("true") => true,
        Some("false") => false,
        _ => c.params.flag("validate_only")?.unwrap_or(false),
    };
    call(c, Op::WritePool { site: site(c), changes, only_check })?;
    Ok((if only_check { "The configuration is valid. Nothing was changed." } else { "OK" }.into(), None, None))
}

// ---- settings of a version ----

fn read_settings(c: &Ctx) -> Result<(String, BTreeMap<String, String>), Stop> {
    match call(c, Op::ReadSettings { scope: Scope::Version(exact_version(c)?) })? {
        Reply::Settings { text, values } => Ok((text, values)),
        _ => Err(unexpected()),
    }
}

fn settings_text(c: &Ctx) -> Handled {
    data(json!({ "content": read_settings(c)?.0 }))
}

fn settings(c: &Ctx) -> Handled {
    let values = read_settings(c)?.1;
    data(json!({ "directives": SETTINGS.iter().map(|s| setting_row(s, &values)).collect::<Vec<_>>() }))
}

fn set_settings_text(c: &Ctx) -> Handled {
    let (scope, text) = (Scope::Version(exact_version(c)?), c.params.required("content")?.to_owned());
    call(c, Op::WriteSettings { scope, text: Secret(text) })?;
    data(json!({}))
}

fn set_settings(c: &Ctx) -> Handled {
    let (scope, values) = (Scope::Version(exact_version(c)?), changes(c.params.list("directive"))?);
    call(c, Op::ChangeSettings { scope, values })?;
    data(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_outdated_after_their_last_day() {
        let old = |v, day| outdated(v, day);
        assert!(!old("8.3", "2027-12-31") && old("8.3", "2028-01-01"));
        assert!(old("7.4", "2026-01-01") && !old("8.10", "2026-01-01") && !old("9.0", "2026-01-01"));
    }
}
