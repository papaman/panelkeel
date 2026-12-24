//! UAPI `LangPHP`: the versions of PHP and its settings.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::web::{Choice, Kind, Mode, Op, Reply, SETTINGS, Scope, Setting, Website};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("php_get_domain_handler", crate::facts::DOMAIN_HANDLER),
    ("php_get_impacted_domains", impacted),
    ("php_get_installed_versions", installed),
    ("php_get_system_default_version", default_version),
    ("php_get_vhost_versions", site_versions),
    ("php_ini_get_user_basic_directives", settings),
    ("php_ini_get_user_content", settings_text),
    ("php_ini_get_user_paths", paths),
    ("php_ini_set_user_basic_directives", set_settings),
    ("php_ini_set_user_content", set_settings_text),
    ("php_set_vhost_versions", set_site_versions),
];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Web(op))? {
        panelkeel_proto::Reply::Web(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

// ---- names and forms that both APIs use ----

/// The documented name of a version, which tools take apart to get the number.
pub fn package(version: &str) -> String {
    format!("ea-php{}", version.replace('.', ""))
}

/// The version with this name, or nothing for `inherit`.
pub fn version(name: &str, installed: &[String]) -> Result<Option<String>, String> {
    if name == "inherit" {
        return Ok(None);
    }
    match installed.iter().find(|v| package(v) == name) {
        Some(v) => Ok(Some(v.clone())),
        None => Err(format!("There is no PHP version “{name}” on this server.")),
    }
}

/// The documented row of a website.
pub fn site_row(w: &Website) -> Value {
    json!({
        "account": w.account, "account_owner": w.owner, "documentroot": w.docroot, "homedir": w.home,
        "main_domain": w.main as u8, "vhost": w.domain, "version": package(&w.version),
        // PHP runs in no other way here.
        "php_fpm": 1,
        "php_fpm_pool_parms": {
            "pm_max_children": w.pool.max_children, "pm_max_requests": w.pool.max_requests,
            "pm_process_idle_timeout": w.pool.idle_timeout,
        },
        "phpversion_source": [if w.follows_default { json!({ "system_default": 1 }) } else { json!({ "domain": w.domain }) }],
    })
}

/// Websites that change when the named ones, or the server's default, change.
/// Each website has its own version here, so a domain affects only itself.
pub fn impacted_by(sites: &[Website], domains: &[String], default: Option<bool>) -> Result<Value, String> {
    if domains.is_empty() && default != Some(true) {
        return Err("Give “domain”, or “system_default” with 1.".into());
    }
    let named = |w: &Website| domains.iter().any(|d| d.eq_ignore_ascii_case(&w.domain));
    if let Some(d) = domains.iter().find(|d| !sites.iter().any(|w| d.eq_ignore_ascii_case(&w.domain))) {
        return Err(format!("There is no website “{d}”."));
    }
    let all = sites.iter().filter(|w| named(w) || default == Some(true) && w.follows_default);
    Ok(json!({ "domains": all.map(|w| &w.domain).collect::<Vec<_>>() }))
}

pub fn setting_row(s: &Setting, values: &BTreeMap<String, String>) -> Value {
    let raw = values.get(s.name).map_or(s.default, String::as_str);
    let value = match s.kind {
        Kind::Switch if ["1", "on", "yes", "true"].contains(&raw.to_ascii_lowercase().as_str()) => "On",
        Kind::Switch => "Off",
        _ => raw,
    };
    let kind = match s.kind {
        Kind::Switch => "boolean",
        Kind::Number => "integer",
        _ => "string",
    };
    let mode = match s.mode {
        Mode::System => "PHP_INI_SYSTEM",
        Mode::Folder => "PHP_INI_PERDIR",
        Mode::Anywhere => "PHP_INI_ALL",
    };
    json!({ "default_value": s.default, "info": s.about, "key": s.name, "php_ini_mode": mode, "type": kind, "value": value })
}

/// `name:value`. The documentation also shows one example with “=”.
pub fn changes(all: Vec<String>) -> Result<Vec<(String, String)>, String> {
    if all.is_empty() {
        return Err("Give at least one “directive”.".into());
    }
    let pair = |d: String| match d.split_once([':', '=']) {
        Some((name, value)) => Ok((name.trim().to_owned(), value.trim().to_owned())),
        None => Err(format!("“{d}” must have the form “name:value”.")),
    };
    all.into_iter().map(pair).collect()
}

// ---- functions ----

pub(crate) fn versions(c: &Ctx) -> Result<(Vec<String>, Option<String>), Stop> {
    match call(c, Op::Versions)? {
        Reply::Versions { installed, default } => Ok((installed, default)),
        _ => Err(unexpected()),
    }
}

pub(crate) fn sites(c: &Ctx) -> Result<Vec<Website>, Stop> {
    match call(c, Op::Websites { account: Some(c.user.into()) })? {
        Reply::Websites(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn installed(c: &Ctx) -> Handled {
    Ok(json!({ "versions": versions(c)?.0.iter().map(|v| package(v)).collect::<Vec<_>>() }))
}

fn default_version(c: &Ctx) -> Handled {
    match versions(c)?.1 {
        Some(v) => Ok(json!({ "version": package(&v) })),
        None => Err("PHP is not installed on this server.".into()),
    }
}

fn site_versions(c: &Ctx) -> Handled {
    let all = sites(c)?;
    match c.params.text("vhost") {
        None => Ok(all.iter().map(site_row).collect()),
        // Documented as a single object then.
        Some(name) => match all.iter().find(|w| w.domain.eq_ignore_ascii_case(name)) {
            Some(w) => Ok(site_row(w)),
            None => Err(format!("The account has no website “{name}”.").into()),
        },
    }
}

fn set_site_versions(c: &Ctx) -> Handled {
    // Customers can go back to the server's version with `inherit`, as administrators can. Undocumented.
    let version = version(c.params.required("version")?, &versions(c)?.0)?;
    let sites = c.params.list("vhost");
    let op = Op::Choose {
        account: Some(c.user.into()),
        sites: sites.clone(),
        version: Some(Choice::from(version)),
        pool: None,
    };
    call(c, op)?;
    Ok(json!({ "vhosts": sites }))
}

fn impacted(c: &Ctx) -> Handled {
    let domains = c.params.iter().filter(|(n, v)| (*n == "domain" || n.starts_with("domain-")) && !v.is_empty());
    let domains: Vec<String> = domains.map(|(_, v)| v.to_owned()).collect();
    Ok(impacted_by(&sites(c)?, &domains, c.params.flag("system_default")?)?)
}

fn scope(c: &Ctx) -> Result<Scope, Stop> {
    match c.params.required("type")? {
        "home" => Ok(Scope::Account(c.user.into())),
        "vhost" => Ok(Scope::Website { account: c.user.into(), site: c.params.required("vhost")?.into() }),
        _ => Err("“type” must be “home” or “vhost”.".into()),
    }
}

fn read(c: &Ctx) -> Result<(String, BTreeMap<String, String>), Stop> {
    match call(c, Op::ReadSettings { scope: scope(c)? })? {
        Reply::Settings { text, values } => Ok((text, values)),
        _ => Err(unexpected()),
    }
}

/// Also those that only an administrator can change, with their mode, because customers want to know them.
fn settings(c: &Ctx) -> Handled {
    let values = read(c)?.1;
    Ok(json!({ "directives": SETTINGS.iter().map(|s| setting_row(s, &values)).collect::<Vec<_>>() }))
}

fn settings_text(c: &Ctx) -> Handled {
    Ok(json!({ "content": read(c)?.0 }))
}

/// The settings of the whole account are not in a file of the customer, so their path is empty.
fn paths(c: &Ctx) -> Handled {
    let all = sites(c)?;
    let row = |w: &Website, kind: &str, path: &str| {
        json!({
            "account": w.account, "documentroot": w.docroot, "homedir": w.home, "main_domain": w.main as u8,
            "path": path, "type": kind, "version": package(&w.version), "vhost": w.domain,
        })
    };
    let home = all.first().map(|w| row(w, "home", ""));
    Ok(json!({ "paths": home.into_iter().chain(all.iter().map(|w| row(w, "vhost", ".user.ini"))).collect::<Vec<_>>() }))
}

fn set_settings(c: &Ctx) -> Handled {
    call(c, Op::ChangeSettings { scope: scope(c)?, values: changes(c.params.list("directive"))? })?;
    Ok(Value::Null)
}

fn set_settings_text(c: &Ctx) -> Handled {
    // An empty text removes every setting.
    let text = c.params.get("content").ok_or("Missing required parameter “content”.")?.to_owned();
    call(c, Op::WriteSettings { scope: scope(c)?, text: Secret(text) })?;
    Ok(Value::Null)
}
