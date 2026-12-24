//! The older API 2, which many tools still call. Each function does the same
//! as one of UAPI and differs in its names and its answer.

mod about;
mod account;
mod databases;
mod files;
mod mail;
mod ssl;
mod zones;

use crate::{Ctx, Response, Stop, domains, hooks, stats};
use panelkeel_api::{Params, api2::apply_output_controls};
use panelkeel_proto::{Auth, Broker, Op, domains::Kind};
use serde_json::{Value, json};
use std::cell::RefCell;

pub(crate) type Rows = Result<Vec<Value>, Stop>;
pub type Handler = fn(&Ctx) -> Rows;
type Module = (&'static str, &'static [(&'static str, Handler)]);

const MODULES: &[Module] = &[
    (
        "AddonDomain",
        &[
            ("addaddondomain", |c| done(c, domains::add_addon_domain)),
            ("deladdondomain", |c| done(c, domains::delete_addon_domain)),
            ("listaddondomains", |c| list(c, Kind::Addon)),
        ],
    ),
    ("Backups", about::BACKUPS),
    ("BoxTrapper", crate::waiting::API2),
    ("Contactus", about::CONTACT_US),
    ("Cron", crate::cron::API2),
    ("CustInfo", account::CUST_INFO),
    ("DBmap", databases::DB_MAP),
    ("DenyIp", about::DENY_IP),
    ("DiskUsage", files::DISK_USAGE),
    ("DnsLookup", about::DNS_LOOKUP),
    (
        "DomainLookup",
        &[
            // The documentation uses both names.
            ("countbasedomains", |c| all(domains::count_base_domains(c))),
            ("countbaseddomains", |c| all(domains::count_base_domains(c))),
            // One row with all of them.
            ("getbasedomains", |c| Ok(vec![json!({ "domain": domains::base(&domains::account(c)?).join(", ") })])),
            ("getdocroot", |c| all(domains::docroot(c))),
            ("getdocroots", |c| all(domains::docroots(c))),
            ("getmaindomain", |c| {
                Ok(vec![json!({ "main_domain": domains::account(c)?.websites.first().map(|w| &w.domain) })])
            }),
        ],
    ),
    ("Email", mail::EMAIL),
    ("EmailTrack", mail::EMAIL_TRACK),
    ("Encoding", files::ENCODING),
    ("FSTest", files::FS_TEST),
    ("Fileman", crate::fileman::API2),
    ("Ftp", crate::ftp::API2),
    ("Gpg", about::GPG),
    ("Htaccess", crate::folders::API2),
    ("HttpUtils", files::HTTP_UTILS),
    ("Locale", about::LOCALE),
    ("Mime", files::MIME),
    ("MysqlFE", databases::MYSQL),
    ("NVData", files::NV_DATA),
    ("Net", zones::NET),
    ("News", about::NEWS),
    ("PHPINI", about::PHP_INI),
    (
        "Park",
        &[
            ("listaddondomains", |c| list(c, Kind::Addon)),
            ("listparkeddomains", |c| list(c, Kind::Alias)),
            ("park", |c| done(c, domains::park)),
            ("unpark", |c| done(c, domains::unpark)),
        ],
    ),
    ("Passwd", account::PASSWD),
    ("PasswdStrength", about::PASSWD_STRENGTH),
    ("Postgres", databases::POSTGRES),
    ("Rand", about::RAND),
    ("Resellers", account::RESELLERS),
    ("SPFUI", mail::SPF),
    ("SSH", crate::ssh::API2),
    ("SSL", ssl::SSL),
    ("SSLInfo", ssl::SSL_INFO),
    ("SetLang", about::SET_LANG),
    ("Stats", stats::API2),
    ("StatsBar", about::STATS_BAR),
    (
        "SubDomain",
        &[
            ("addsubdomain", |c| done(c, domains::add_subdomain)),
            ("changedocroot", change_docroot),
            ("delsubdomain", |c| done(c, domains::delete_subdomain)),
            ("getreservedsubdomains", |c| all(domains::reserved(c))),
            ("listsubdomains", |c| list(c, Kind::Sub)),
            ("validregex", |c| Ok(vec![json!({ "regex": all(domains::valid_regex(c))?.remove(0) })])),
        ],
    ),
    ("Themes", about::THEMES),
    ("UserHttpUtils", files::HTTP_UTILS),
    ("WebDisk", crate::webdisk::API2),
    ("WebmailApps", about::WEBMAIL_APPS),
    ("ZoneEdit", zones::ZONE_EDIT),
];

/// The functions this server has, as `Module/function`.
pub fn functions() -> impl Iterator<Item = String> {
    MODULES.iter().flat_map(|(m, f)| f.iter().map(move |(n, _)| format!("{m}/{n}")))
}

pub(crate) fn all(answer: crate::Handled) -> Rows {
    Ok(match answer? {
        Value::Array(rows) => rows,
        other => vec![other],
    })
}

fn done(c: &Ctx, change: crate::Handler) -> Rows {
    change(c)?;
    let reason = c.notes.borrow().join(" ");
    let mut row = json!({ "reason": if reason.is_empty() { "OK".into() } else { reason }, "result": 1 });
    // Documented for the functions about addon domains only.
    if let Some(domain) = c.params.text("newdomain") {
        row["domain"] = json!(domain);
    }
    Ok(vec![row])
}

/// Numbers are texts here, and the status is never empty.
fn list(c: &Ctx, kind: Kind) -> Rows {
    let mut rows = domains::rows(c, kind)?;
    for row in rows.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(can) = row.get("can_https_redirect").cloned() {
            row.insert("all_aliases_valid".into(), can);
        }
        let www = row["web_subdomain_aliases"].as_array().is_some_and(|w| !w.is_empty());
        row.insert("web_subdomain_aliases".into(), json!(www as u8));
        if row["status"] == "" {
            row.insert("status".into(), json!("not redirected"));
        }
        for value in row.values_mut().filter(|v| v.is_number()) {
            *value = json!(value.to_string());
        }
    }
    Ok(rows)
}

/// Takes the subdomain in two parts, and the folder as `dir`.
fn change_docroot(c: &Ctx) -> Rows {
    let name = format!("{}.{}", c.params.required("subdomain")?, c.params.required("rootdomain")?);
    let new = [("domain", name.as_str()), ("docroot", c.params.required("dir")?)];
    let answer = uapi(c, "SubDomain", "changedocroot", &new)?;
    let dir = answer["documentroot"].as_str().unwrap_or_default();
    let home = domains::account(c)?.home;
    let relative = dir.strip_prefix(&home).unwrap_or(dir).trim_start_matches('/');
    Ok(vec![json!({ "dir": dir, "reldir": format!("home:{relative}"), "reason": "", "result": 1 })])
}

/// Runs a function of UAPI with the caller's parameters and `more`, which win.
/// What it wants to tell the caller is kept.
fn uapi(c: &Ctx, module: &str, function: &str, more: &[(&str, &str)]) -> crate::Handled {
    let mut all = crate::MODULES.iter().filter(|(m, _)| *m == module).flat_map(|(_, f)| *f);
    let found = all.find(|(n, _)| *n == function);
    let (_, handler) = found.ok_or("This function is not available here.")?;
    // A function that reads a list would find both.
    let own = c.params.iter().filter(|(k, _)| !more.iter().any(|(m, _)| m == k));
    let params = Params::new(own.chain(more.iter().copied()).map(|(k, v)| (k.to_owned(), v.to_owned())));
    let inner = Ctx {
        params: &params,
        notes: RefCell::default(),
        warnings: RefCell::default(),
        metadata: RefCell::default(),
        ..*c
    };
    let answer = handler(&inner);
    c.notes.borrow_mut().append(&mut inner.notes.borrow_mut());
    c.warnings.borrow_mut().append(&mut inner.warnings.borrow_mut());
    answer
}

/// For the functions that answer with 1 alone.
fn one(answer: crate::Handled) -> Rows {
    answer.map(|_| vec![json!(1)])
}

/// Runs one function and wraps its answer as documented.
pub fn dispatch(
    module: &str,
    function: &str,
    user: &str,
    params: &Params,
    auth: &dyn Fn() -> Auth,
    broker: &dyn Broker,
) -> Response {
    let ctx = Ctx {
        user,
        params,
        auth,
        broker,
        notes: RefCell::default(),
        warnings: RefCell::default(),
        metadata: RefCell::default(),
    };
    let found = MODULES.iter().find(|(m, _)| *m == module).and_then(|(_, f)| f.iter().find(|(n, _)| *n == function));
    let answer = match found {
        Some((_, handler)) => hooks::before(&ctx, true, module, function).and_then(|hooks| {
            let answer = handler(&ctx);
            // Documented: also after a failure, with the reason in the output.
            match &answer {
                Ok(rows) => hooks.after(&ctx, &json!(rows)),
                Err(Stop::Message(m)) => hooks.after(&ctx, &json!([{ "reason": m, "result": 0 }])),
                // Only functions that API 2 does not have give an answer like the last one.
                Err(Stop::Denied | Stop::Answer(..)) => {}
            }
            answer
        }),
        // Credentials first, so that strangers cannot probe for functions.
        None => match ctx.call(Op::Privileges) {
            Err(Stop::Denied) => Err(Stop::Denied),
            _ => Err("This function is unknown or not available in API 2 here. Try UAPI.".into()),
        },
    };
    let result = match answer {
        Err(Stop::Denied) => return Response::AccessDenied,
        // Only functions that API 2 does not have answer like this.
        Err(Stop::Answer(_, None)) => json!({ "data": [], "event": { "result": 0 } }),
        Ok(mut data) => {
            // What a function answers beside “data”.
            let mut result = ctx.metadata.take();
            if let Err(m) = apply_output_controls(params, &mut data, &mut result) {
                failure(&m)
            } else {
                let mut event = json!({ "result": 1 });
                let mut warnings = ctx.warnings.take();
                warnings
                    .extend(panelkeel_api::api2::unknown(params).into_iter().map(|k| format!("“{k}” had no effect.")));
                // Documented for failures. There is no other place that every answer has.
                if !warnings.is_empty() {
                    event["reason"] = json!(warnings.join(" "));
                }
                result.extend([("data".into(), json!(data)), ("event".into(), event)]);
                Value::Object(result)
            }
        }
        Err(Stop::Message(m) | Stop::Answer(_, Some(m))) => failure(&m),
    };
    let mut result = result;
    result["apiversion"] = json!(2);
    result["func"] = json!(function);
    result["module"] = json!(module);
    Response::Answer(json!({ "cpanelresult": result }))
}

/// The documentation shows no failure. This follows its rows of reason and result.
fn failure(why: &str) -> Value {
    json!({ "data": [{ "reason": why, "result": 0 }], "error": why, "event": { "result": 0, "reason": why } })
}

const ADDRESS: &str = "cpanel_jsonapi_";

/// Runs what a request to `json-api/cpanel` names. Nothing means that access is denied.
pub fn from_address(user: &str, params: &Params, auth: &dyn Fn() -> Auth, broker: &dyn Broker) -> Option<Value> {
    let named = |name: &str| params.text(&format!("{ADDRESS}{name}"));
    let (module, function) = (named("module").unwrap_or_default(), named("func").unwrap_or_default());
    let own = params.pairs().filter(|(k, _)| !k.starts_with(ADDRESS));
    let inner = Params::new(own.map(|(k, v)| (k.to_owned(), v.to_owned())));
    let newer = named("apiversion") == Some("3");
    // The caller has only this account, so another name is a mistake to report.
    let other = named("user").is_some_and(|u| u != user);
    let known = matches!(named("apiversion"), None | Some("2" | "3"));
    let answer = match newer {
        _ if other || !known => crate::dispatch("", "", user, &inner, auth, broker),
        true => crate::dispatch(module, function, user, &inner, auth, broker),
        false => dispatch(module, function, user, &inner, auth, broker),
    };
    match answer {
        Response::AccessDenied => None,
        Response::Answer(_) if other => Some(crate::fail("These credentials are for another account.")),
        Response::Answer(_) if !known => Some(crate::fail("“cpanel_jsonapi_apiversion” must be 2 or 3.")),
        Response::Answer(a) if newer => Some(crate::wrap(module, function, a)),
        Response::Answer(a) => Some(a),
    }
}
