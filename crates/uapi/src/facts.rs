//! Facts about the account and the server that other tools ask for: UAPI
//! `StatsBar`, `Variables`, `WebVhosts`, `Domain`, `Branding`, `Chkservd`,
//! `EA4`, `StatsManager`, and lists of statistics. And `Batch`, which runs
//! several functions in one call.

use crate::personal::THEME;
use crate::{Ctx, Handled, Handler, Response, Stop, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::domains::Kind;
use panelkeel_proto::{Limit, Op, Reply};
use serde_json::{Map, Value, json};

pub const BATCH: &[(&str, Handler)] = &[("strict", strict)];
pub const BRANDING: &[(&str, Handler)] = &[
    ("get_application_information", application),
    ("get_applications", applications),
    ("get_available_applications", groups),
    ("get_information_for_applications", |c| {
        c.params.required("docroot")?;
        Err("The screens have no folder with a file about their applications. Branding/get_applications lists them."
            .into())
    }),
    ("include", |c| {
        let file = c.params.required("file")?;
        // A provider's look is a name, a logo and colours, not files with HTML.
        Err(format!("There is no branding file “{}”. The screens have no template files.", file.escape_debug()).into())
    }),
];
pub const CHROME: &[(&str, Handler)] = &[("get_dom", frame)];
pub const CSV_IMPORT: &[(&str, Handler)] = &[("doimport", |c| {
    let (id, kind) = (c.params.required("id")?, c.params.required("type")?);
    own_domain(c, c.params.required("domain")?)?;
    if !["email", "fwd"].contains(&kind) {
        return Err("“type” must be email or fwd.".into());
    }
    // The only documented way to upload one is a function that is out of use and gives nothing back.
    Err(format!(
        "No table was uploaded as “{}”. The screen “Import addresses” reads tables, and Email/add_pop and \
         Email/add_forwarder make single addresses.",
        id.escape_debug()
    )
    .into())
})];
pub const PARSER: &[(&str, Handler)] = &[("firstfile_relative_uri", |_| {
    Err("The screens do not come from files in a folder, so there is no first file.".into())
})];
/// Where Exim listens, as `deploy/mail` sets it up.
pub const CHKSERVD: &[(&str, Handler)] =
    &[("get_exim_ports", |c| ports(c, &[25, 465, 587])), ("get_exim_ports_ssl", |c| ports(c, &[465]))];
pub const DOMAIN: &[(&str, Handler)] = &[
    // Accounts always begin with a domain of their own here.
    ("is_temporary_domain", |c| {
        own_domain(c, c.params.required("domain")?)?;
        Ok(json!(0))
    }),
    ("temporary_domain_is_disabled", |_| Ok(json!({ "is_disabled": 1 }))),
    ("convert_temporary_to_registered", |c| {
        c.params.required("registered")?;
        let domain = c.params.required("domain")?;
        own_domain(c, domain)?;
        Err(format!("“{domain}” is not a temporary domain. This server has none: use Domain/rename_domain.").into())
    }),
    ("rename_domain", crate::domains::rename_domain),
];
pub const EA4: &[(&str, Handler)] = &[
    // Undocumented what makes a version recommended. It is the one that the administrator gives new websites.
    ("get_php_recommendations", |c| {
        let (_, default) = crate::php::versions(c)?;
        Ok(default.iter().map(|v| format!("php{}", v.replace('.', ""))).collect())
    }),
    ("get_recommendations", |_| Ok(json!({}))),
];
/// These join `stats::STATS`, `php::FUNCTIONS` and `account::VARIABLES`.
pub const LIST_SITES: Handler = no_reports;
pub const LIST_STATS_BY_DOMAIN: Handler = |c| {
    own_domain(c, c.params.required("domain")?)?;
    no_reports(c)
};
pub const DOMAIN_HANDLER: Handler = php_handler;
pub const SERVER_INFORMATION: Handler = server_information;
pub const SESSION_INFORMATION: Handler = |c| match c.params.text("name").unwrap_or("host") {
    "host" => Ok(json!({ "host": hostname(c)? })),
    _ => Err("“name” can only be host.".into()),
};
pub const STATS_BAR: &[(&str, Handler)] = &[("get_stats", stats)];
pub const STATS_MANAGER: &[(&str, Handler)] = &[
    ("get_configuration", |c| {
        // None of the documented programs count here. The panel counts itself.
        let row = |(_, d, _): (Kind, &str, &_)| json!({ "domain": d, "analyzers": [] });
        Ok(crate::domains::account(c)?.domains().into_iter().map(row).collect())
    }),
    ("save_configuration", save_programs),
];
pub const WEB_VHOSTS: &[(&str, Handler)] = &[("list_domains", vhosts), ("list_ssl_capable_domains", ssl_capable)];

/// The documented programs that count visitors. None of them is there.
const COUNTING_PROGRAMS: &[&str] = &["analog", "awstats", "goaccess", "webalizer"];

/// One line of `changes`. Undocumented how it looks: this is the shape of the answer.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    domain: String,
    analyzers: Vec<Analyzer>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Analyzer {
    name: String,
    enabled: Value,
}

/// Can only leave the programs off, because none of them is there.
fn save_programs(c: &Ctx) -> Handled {
    let changes: Vec<Change> = match c.params.text("changes") {
        Some(text) => serde_json::from_str(text).map_err(|_| {
            "“changes” must be a JSON list of objects, each with a “domain” and “analyzers”, a list of objects with “name” and “enabled”."
        })?,
        None => vec![],
    };
    let account = crate::domains::account(c)?;
    let own = account.domains();
    let mut out = vec![];
    for change in changes {
        if !own.iter().any(|(_, d, _)| *d == change.domain) {
            return Err(format!("The account has no domain “{}”.", change.domain).into());
        }
        let mut analyzers = vec![];
        for a in change.analyzers {
            if !COUNTING_PROGRAMS.contains(&a.name.as_str()) {
                return Err(format!("“{}” is not the name of a program for statistics.", a.name).into());
            }
            match &a.enabled {
                Value::Number(n) if n.as_u64() == Some(0) => {}
                Value::Bool(false) => {}
                Value::String(s) if s == "0" => {}
                Value::Number(_) | Value::Bool(true) | Value::String(_) => {
                    return Err(format!(
                        "“{}” is not on this server, so it cannot count visitors. The panel counts them itself.",
                        a.name
                    )
                    .into());
                }
                _ => return Err("“enabled” must be 1 or 0.".into()),
            }
            // The documentation says both that 1 means "locked" and the opposite. We follow the name of the field.
            analyzers.push(json!({ "name": a.name, "enabled": 0, "available": 0, "locked": 1 }));
        }
        out.push(json!({ "domain": change.domain, "analyzers": analyzers }));
    }
    Ok(out.into())
}

// ---- several functions in one call ----

const MOST_COMMANDS: usize = 100;

fn strict(c: &Ctx) -> Handled {
    let commands = c.params.list("command");
    if commands.is_empty() {
        return Err("The “command” parameter is required.".into());
    }
    if commands.len() > MOST_COMMANDS {
        return Err(format!("At most {MOST_COMMANDS} functions can run in one call.").into());
    }
    // All of them are read first, so that a mistake in the last one does not leave half of the work done.
    let read = |(n, text): (usize, &String)| {
        command(text).ok_or_else(|| {
            format!("Command {} must be a JSON list of a module, a function and an object with parameters.", n + 1)
        })
    };
    let commands = commands.iter().enumerate().map(read).collect::<Result<Vec<_>, _>>()?;
    if commands.iter().any(|(module, ..)| module == "Batch") {
        return Err("A batch cannot hold another batch.".into());
    }
    let mut out = vec![];
    for (n, (module, function, params)) in commands.iter().enumerate() {
        let Response::Answer(answer) = crate::dispatch(module, function, c.user, params, c.auth, c.broker) else {
            return Err(Stop::Denied);
        };
        if answer["status"] != 1 {
            let why = answer["errors"][0].as_str().or(answer["messages"][0].as_str()).unwrap_or("It failed.");
            // Undocumented how the answer names the functions that did run before.
            let done = if n == 0 { "Nothing ran before it.".into() } else { format!("The {n} before it were done.") };
            return Err(format!("Command {} ({module}/{function}) failed: {why} {done}", n + 1).into());
        }
        out.push(answer);
    }
    Ok(out.into())
}

fn command(text: &str) -> Option<(String, String, Params)> {
    let Value::Array(parts) = serde_json::from_str(text).ok()? else { return None };
    let (module, function, given) = match parts.as_slice() {
        [module, function] => (module, function, Map::new()),
        [module, function, Value::Object(given)] => (module, function, given.clone()),
        [module, function, Value::Null] => (module, function, Map::new()),
        _ => return None,
    };
    let plain = |v: Value| match v {
        Value::String(s) => s,
        Value::Bool(b) => u8::from(b).to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let mut pairs = vec![];
    for (key, value) in given {
        match value {
            Value::Array(all) => pairs.extend(all.into_iter().map(|v| (key.clone(), plain(v)))),
            other => pairs.push((key, plain(other))),
        }
    }
    Some((module.as_str()?.into(), function.as_str()?.into(), Params::new(pairs)))
}

// ---- the server ----

fn hostname(c: &Ctx) -> Result<String, Stop> {
    match c.call(Op::ServerInfo)? {
        Reply::ServerInfo { hostname, .. } => Ok(hostname),
        _ => Err(unexpected()),
    }
}

fn mail_works(c: &Ctx) -> Result<bool, Stop> {
    Ok(!crate::mail::overview(c)?.host.is_empty())
}

fn ports(c: &Ctx, ports: &[u16]) -> Handled {
    Ok(json!({ "ports": if mail_works(c)? { ports } else { &[] } }))
}

fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().into()
}

/// The value, or nothing with a warning that says why.
fn or_warn<T>(c: &Ctx, answer: Result<T, Stop>) -> Result<Option<T>, Stop> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(Stop::Message(why)) => {
            c.warn(why);
            Ok(None)
        }
        Err(other) => Err(other),
    }
}

/// Without the settings that nothing on this server answers to. Where the
/// documentation contradicts the name, as in “disable_…: 1 is enabled”, the name counts.
/// Undocumented: “api_shell” is about this account, because a customer cannot read the server's settings.
fn server_information(c: &Ctx) -> Handled {
    let mail = mail_works(c)?;
    let ftp = or_warn(c, crate::ftp::server(c))?.is_some_and(|(running, _)| running);
    let mut all = json!({
        "default_theme": THEME, "version": kernel(), "api_shell": crate::features::settings(c)?.get("api_shell").copied().unwrap_or(false) as u8, "allow_reset_password": 0,
        "allow_reset_password_for_subaccounts": 0, "invite_sub": 0, "file_usage": 0, "database_prefix_required": 1,
        "apache_port": "0.0.0.0:80", "apache_ssl_port": "0.0.0.0:443", "is_mod_userdir_enabled": 0,
        "awstats_browser_update": 0, "awstats_reverse_dns": 0, "display_cpanel_doclinks": 0,
        "disable_analog": 1, "disable_awstats": 1, "disable_goaccess": 1, "disable_webalizer": 1,
        "disable_boxtrapper": !mail as u8, "disable_spamassassin": !mail as u8, "disable_spambox": !mail as u8,
        "empty_trash_days": "disabled", "ftp_server": if ftp { "pure-ftpd" } else { "disabled" },
        "mail_server": if mail { "dovecot" } else { "disabled" }, "mailbox_storage_format": "maildir",
        "mysql_host": "localhost",
    });
    if let Some(version) = or_warn(c, crate::mysql::server_version(c))? {
        all["mysql_version"] = json!(version);
    }
    if let Some((_, Some(default))) = or_warn(c, crate::php::versions(c))? {
        all["php_system_default_version"] = json!(crate::php::package(&default));
    }
    let wanted = c.params.list("name");
    if let Some(map) = all.as_object_mut().filter(|_| !wanted.is_empty()) {
        if let Some(missing) = wanted.iter().find(|n| !map.contains_key(*n)) {
            return Err(format!("There is no value named “{}” on this server.", missing.escape_debug()).into());
        }
        map.retain(|k, _| wanted.contains(k));
    }
    Ok(all)
}

fn php_handler(c: &Ctx) -> Handled {
    let sites = crate::php::sites(c)?;
    let site = match c.params.required("type")? {
        "home" => sites.iter().find(|s| s.main),
        "vhost" => {
            let wanted = c.params.required("vhost")?.to_ascii_lowercase();
            let site = sites.iter().find(|s| s.domain == wanted);
            Some(site.ok_or_else(|| format!("The account has no website “{}”.", wanted.escape_debug()))?)
        }
        _ => return Err("“type” must be home or vhost.".into()),
    };
    let version = &site.ok_or_else(unexpected)?.version;
    Ok(json!({ "php_handler": format!("application/x-httpd-{}", crate::php::package(version)) }))
}

fn no_reports(c: &Ctx) -> Handled {
    let engine = c.params.required("engine")?;
    if !["analog", "awstats", "goaccess", "webalizer"].contains(&engine) {
        return Err("“engine” must be analog, awstats, goaccess or webalizer.".into());
    }
    c.warn(format!("“{engine}” does not run on this server. The panel counts visits itself."));
    Ok(json!([]))
}

// ---- domains ----

/// A page around somebody's own content. Plain, because the look of our screens belongs to files whose names change
/// with each version, and because the menu would need the visitor's session.
fn frame(c: &Ctx) -> Handled {
    let title = c.params.required("page_title")?;
    let mut safe = String::new();
    for letter in title.chars().filter(|l| !l.is_control()) {
        match letter {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            other => safe.push(other),
        }
    }
    let header = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n<title>{safe}</title>\n</head>\n\
         <body>\n<main>\n<h1>{safe}</h1>\n"
    );
    c.warn("The frame is a plain page with the title. It has no menu and no style.");
    Ok(json!({ "header": header, "footer": "</main>\n</body>\n</html>\n" }))
}

fn own_domain(c: &Ctx, domain: &str) -> Result<(), Stop> {
    let wanted = domain.to_ascii_lowercase();
    if crate::domains::account(c)?.domains().iter().any(|(_, d, _)| *d == wanted) {
        return Ok(());
    }
    Err(format!("The account has no domain “{}”.", wanted.escape_debug()).into())
}

fn vhosts(c: &Ctx) -> Handled {
    let a = crate::domains::account(c)?;
    let row = |(_, domain, w): (Kind, &str, &panelkeel_proto::domains::Website)| {
        // Names such as `webmail.` do not lead anywhere of their own here.
        json!({ "domain": domain, "vhost_name": w.domain, "vhost_is_ssl": w.https as u8, "proxy_subdomains": [] })
    };
    Ok(a.domains().into_iter().map(row).collect())
}

/// Every name of a website that visitors can use, so also `www`.
fn ssl_capable(c: &Ctx) -> Handled {
    // There are no temporary domains to hide.
    c.params.flag("hide_temporary_domains")?;
    let a = crate::domains::account(c)?;
    let mut out = vec![];
    for (kind, domain, w) in a.domains() {
        out.push(json!({ "domain": domain, "vhost_name": w.domain, "is_proxy": 0 }));
        if kind != Kind::Sub {
            out.push(json!({ "domain": format!("www.{domain}"), "vhost_name": w.domain, "is_proxy": 0 }));
        }
    }
    Ok(out.into())
}

// ---- how much of everything the account uses ----

/// What is counted: the name in questions, the feature, the text for people, and the part of the server.
struct Counted {
    id: &'static str,
    feature: &'static str,
    item: &'static str,
    module: &'static str,
    role: &'static str,
}

const fn counted(
    id: &'static str,
    feature: &'static str,
    item: &'static str,
    module: &'static str,
    role: &'static str,
) -> Counted {
    Counted { id, feature, item, module, role }
}

const COUNTED: &[Counted] = &[
    counted("addondomains", "addondomains", "Addon domains", "AddonDomain", "WebServer"),
    counted("autoresponders", "autoresponders", "Autoresponders", "Email", "MailReceive"),
    counted("bandwidthusage", "bandwidth", "Traffic this month", "Stats", "WebServer"),
    counted("cachedmysqldiskusage", "mysql", "Space of the MySQL databases", "Mysql", "MySQL"),
    counted("cachedpostgresdiskusage", "postgres", "Space of the PostgreSQL databases", "Postgres", "Postgres"),
    counted("diskusage", "", "Disk space", "Quota", "FileStorage"),
    counted("emailaccounts", "popaccts", "Email accounts", "Email", "MailReceive"),
    counted("emailfilters", "blockers", "Email filters", "Email", "MailReceive"),
    counted("emailforwarders", "forwarders", "Forwarders", "Email", "MailReceive"),
    counted("fileusage", "", "Files", "Quota", "FileStorage"),
    counted("ftpaccounts", "ftpaccts", "FTP accounts", "Ftp", "FTP"),
    counted("mysqldatabases", "mysql", "MySQL databases", "Mysql", "MySQL"),
    counted("mysqldiskusage", "mysql", "Space of the MySQL databases", "Mysql", "MySQL"),
    counted("parkeddomains", "parkeddomains", "Aliases", "Park", "WebServer"),
    counted("postgresdiskusage", "postgres", "Space of the PostgreSQL databases", "Postgres", "Postgres"),
    counted("postgresqldatabases", "postgres", "PostgreSQL databases", "Postgres", "Postgres"),
    counted("sqldatabases", "", "Databases", "Mysql", "MySQL"),
    counted("subdomains", "subdomains", "Subdomains", "SubDomain", "WebServer"),
];

/// Number, limit, and whether they are megabytes. Nothing if it cannot be counted now.
fn count(c: &Ctx, id: &str) -> Result<Option<(f64, Limit, bool)>, Stop> {
    let limits = || Ok::<_, Stop>(crate::account::account(c)?.0.limits);
    let domains =
        |kind| Ok::<_, Stop>(crate::domains::account(c)?.domains().iter().filter(|(k, ..)| *k == kind).count());
    let mb = |bytes: u64| bytes as f64 / 1048576.0;
    let space = |all: Option<Vec<u64>>| all.map(|a| (mb(a.iter().sum()), None, true));
    let number = |n: usize, limit: Limit| Some((n as f64, limit, false));
    Ok(match id {
        "addondomains" => number(domains(Kind::Addon)?, limits()?.addon_domains),
        "parkeddomains" => number(domains(Kind::Alias)?, limits()?.parked_domains),
        "subdomains" => number(domains(Kind::Sub)?, limits()?.subdomains),
        "emailaccounts" => number(crate::mail::overview(c)?.mailboxes.len(), limits()?.email_accounts),
        "autoresponders" => number(crate::mail::overview(c)?.responders.len(), None),
        "emailfilters" => number(crate::mail::overview(c)?.filters.len(), None),
        "emailforwarders" => number(crate::mail::overview(c)?.forwarders.len(), None),
        "ftpaccounts" => number(crate::ftp::logins(c)?.len(), limits()?.ftp_accounts),
        "bandwidthusage" => {
            let (bytes, _) = crate::stats::this_month(c)?;
            Some((mb(bytes), limits()?.bandwidth_mb, true))
        }
        "diskusage" => {
            let (bytes, _, limit) = crate::quota::usage(c)?;
            Some((mb(bytes), (limit > 0).then_some(limit), true))
        }
        "fileusage" => Some((crate::quota::usage(c)?.1 as f64, None, false)),
        "mysqldatabases" => match crate::tools::databases(c)? {
            Some(all) => number(all.len(), limits()?.databases),
            None => None,
        },
        // The limit counts for each kind of database.
        "postgresqldatabases" => match crate::tools::pg_databases(c)? {
            Some(all) => number(all.len(), limits()?.databases),
            None => None,
        },
        "sqldatabases" => {
            let all = [crate::tools::databases(c)?, crate::tools::pg_databases(c)?];
            number(all.iter().flatten().map(Vec::len).sum(), None)
        }
        "mysqldiskusage" | "cachedmysqldiskusage" => space(crate::tools::databases(c)?),
        "postgresdiskusage" | "cachedpostgresdiskusage" => space(crate::tools::pg_databases(c)?),
        _ => return Err(unexpected()),
    })
}

/// A fact that is a text, with its name for people. The outer `None` is a question that nobody can answer here.
fn told(c: &Ctx, id: &str) -> Result<Option<(&'static str, String)>, Stop> {
    let from_release = || {
        let file = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let name = file.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux");
        name.trim_matches('"').to_owned()
    };
    let exists = |path: &str| std::path::Path::new(path).exists().then(|| path.to_owned());
    Ok(match id {
        "cpanelversion" => Some(("Version of the panel", env!("CARGO_PKG_VERSION").into())),
        "hostingpackage" => Some(("Package", crate::account::account(c)?.0.package)),
        "hostname" => Some(("Server name", hostname(c)?)),
        "shorthostname" => Some(("Short server name", hostname(c)?.split('.').next().unwrap_or_default().into())),
        "sharedip" => Some(("Shared IP address", crate::account::account(c)?.0.ip)),
        "theme" => Some(("Theme", THEME.into())),
        "kernelversion" => Some(("Kernel version", kernel())),
        "machinetype" => Some(("Architecture", std::env::consts::ARCH.into())),
        "operatingsystem" => Some(("Operating system", from_release())),
        "mysqlversion" => or_warn(c, crate::mysql::server_version(c))?.map(|v| ("MySQL version", v)),
        "phpversion" => or_warn(c, crate::php::versions(c))?.and_then(|(_, d)| d).map(|v| ("PHP version", v)),
        "perlpath" => exists("/usr/bin/perl").map(|p| ("Path of Perl", p)),
        "sendmailpath" => exists("/usr/sbin/sendmail").map(|p| ("Path of sendmail", p)),
        _ => None,
    })
}

fn stats(c: &Ctx) -> Handled {
    let p = c.params;
    let warning = p.text("warninglevel").map(|l| l.parse::<f64>()).transpose();
    let warning = warning.map_err(|_| "“warninglevel” must be a number.")?;
    let only_warnings = p.flag("warnings")? == Some(true);
    let full = p.flag("warnout")?.unwrap_or(true);
    for name in ["infinityimg", "infinitylang"] {
        if p.text(name).is_some() {
            c.warn(format!("“{name}” had no effect."));
        }
    }
    let mut even = match p.text("rowcounter") {
        None | Some("odd") => false,
        Some("even") => true,
        Some(_) => return Err("“rowcounter” must be odd or even.".into()),
    };
    let has = crate::features::settings(c)?;
    let mut rows = vec![];
    for id in p.required("display")?.split('|').map(str::trim).filter(|d| !d.is_empty()) {
        let row = match COUNTED.iter().find(|k| k.id == id) {
            // Documented: some depend on what the account may use.
            Some(k) if has.get(k.feature) == Some(&false) => continue,
            Some(k) => match count(c, id)? {
                Some((n, limit, size)) => {
                    let (row, percent) = counted_row(k, n, limit, size);
                    // Undocumented: 80 percent, if “warninglevel” is missing.
                    let missing = only_warnings && percent < warning.unwrap_or(80.0) || !full && percent >= 100.0;
                    if missing {
                        continue;
                    }
                    row
                }
                None => continue,
            },
            None => match told(c, id)? {
                Some(_) if only_warnings => continue,
                Some((item, value)) => {
                    json!({ "id": id, "name": id, "item": item, "phrase": item, "value": value, "count": value })
                }
                None => {
                    c.warn(format!("This server cannot tell “{}”.", id.escape_debug()));
                    continue;
                }
            },
        };
        let mut row = row;
        row["rowtype"] = json!(if even { "even" } else { "odd" });
        even = !even;
        rows.push(row);
    }
    Ok(rows.into())
}

fn counted_row(k: &Counted, n: f64, limit: Limit, size: bool) -> (Value, f64) {
    let text = |n: f64| if size { crate::mail::human((n * 1048576.0) as u64, " ") } else { format!("{n:.0}") };
    let plain = |n: f64| if size { format!("{n:.2}") } else { format!("{n:.0}") };
    let percent = match limit {
        // None are allowed, so none are left.
        Some(0) => 100.0,
        Some(most) => (n * 100.0 / most as f64).min(100.0),
        None => 0.0,
    };
    let near = |step: f64| ((percent / step).round() * step) as u64;
    let full = limit.is_some_and(|most| n >= most as f64);
    let most = limit.map(|l| l as f64);
    let row = json!({
        "id": k.id, "name": k.id, "feature": k.feature, "module": k.module, "role": k.role,
        "item": k.item, "phrase": k.item, "count": text(n), "_count": plain(n),
        "max": most.map_or("unlimited".into(), text), "_max": most.map_or("unlimited".into(), plain),
        "is_maxed": full as u8, "_maxed": full as u8, "percent": percent as u64, "percent5": near(5.0),
        "percent10": near(10.0), "percent20": near(20.0), "units": if size { "MB" } else { "" },
        "zeroisunlimited": 0, "normalized": size as u8, "condition": 1,
        "near_limit_phrase": format!("{}: almost everything is used.", k.item),
        "maxed_phrase": format!("{}: everything is used.", k.item),
    });
    (row, percent)
}

// ---- the tools of the customer's screens ----

/// A tool under the names that others look for.
struct App {
    key: &'static str,
    feature: &'static str,
    group: &'static str,
    implements: &'static str,
    /// Our screen, which also names its icon.
    screen: &'static str,
    name: &'static str,
}

const fn app(
    key: &'static str,
    feature: &'static str,
    group: &'static str,
    implements: &'static str,
    screen: &'static str,
    name: &'static str,
) -> App {
    App { key, feature, group, implements, screen, name }
}

const GROUPS: &[(&str, &str)] = &[
    ("files", "Files"),
    ("databases", "Databases"),
    ("domains", "Domains"),
    ("email", "Email"),
    ("metrics", "Metrics"),
    ("security", "Security"),
    ("software", "Software"),
    ("advanced", "Advanced"),
    ("preferences", "Preferences"),
];

/// In the order of the groups. `implements` is empty where the documentation has no name.
const APPS: &[App] = &[
    app("file_manager", "filemanager", "files", "FileManager_Home", "files", "File manager"),
    app("images", "cpanelpro_images", "files", "", "images", "Images"),
    app("directory_privacy", "webprotect", "files", "", "folders", "Folder passwords"),
    app("disk_usage", "diskusageviewer", "files", "", "disk-usage", "Disk usage"),
    app("ftp_accounts", "ftpaccts", "files", "", "ftp", "FTP accounts"),
    app("backup", "backup", "files", "Backups_Home", "backups", "Backups"),
    app("version_control", "version_control", "files", "", "repositories", "Git repositories"),
    app("mysql_databases", "mysql", "databases", "Database_MySQL", "databases", "MySQL databases"),
    app("remote_mysql", "remotemysql", "databases", "", "remote-databases", "Remote access to MySQL"),
    app("domains", "", "domains", "", "domains", "Domains"),
    app("addon_domains", "addondomains", "domains", "Domains_AddonDomains", "domains", "Addon domains"),
    app("subdomains", "subdomains", "domains", "Domains_SubDomains", "domains", "Subdomains"),
    app("aliases", "parkeddomains", "domains", "", "domains", "Aliases"),
    app("redirects", "redirects", "domains", "", "domains", "Redirects"),
    app("zone_editor", "zoneedit", "domains", "", "zones", "DNS zone editor"),
    app("email_accounts", "popaccts", "email", "Email_Accounts", "mailboxes", "Email accounts"),
    app("forwarders", "forwarders", "email", "Email_Forwarders", "forwarders", "Email forwarders"),
    app("email_routing", "changemx", "email", "Email_Routing", "mail-routing", "Email routing"),
    app("autoresponders", "autoresponders", "email", "Email_AutoResponders", "responders", "Autoresponders"),
    app("default_address", "defaultaddress", "email", "Email_DefaultAddress", "forwarders", "Default address"),
    app("global_email_filters", "blockers", "email", "Email_AccountLevelFiltering", "filters", "Email filters"),
    app("email_deliverability", "emailauth", "email", "Email_Authentication", "mail-records", "Email deliverability"),
    app("apache_spam_assassin", "spamassassin", "email", "Email_SpamFilter", "spam", "Spam filter"),
    app("encryption", "pgp", "email", "", "encryption", "Encryption keys"),
    app("visitors", "lastvisits", "metrics", "", "logs", "Latest visitors"),
    app("errors", "errlog", "metrics", "", "logs", "Error logs"),
    app("bandwidth", "bandwidth", "metrics", "", "statistics", "Traffic"),
    app("raw_access", "rawlog", "metrics", "", "logs", "Saved visitor logs"),
    app("ssh_access", "ssh", "security", "", "ssh-keys", "SSH keys"),
    app("ip_blocker", "ipdeny", "security", "", "blocked-visitors", "Blocked visitors"),
    app("ssl_tls", "sslmanager", "security", "SSL_TLS_Manager", "certificates", "Certificates"),
    app("api_tokens", "apitokens", "security", "API_Tokens_Manager", "tokens", "API tokens"),
    app("hotlink_protection", "hotlink", "security", "", "site-settings", "Hotlink protection"),
    app("tls_status", "autossl", "security", "SSL_TLS_Status", "certificates", "Automatic certificates"),
    app("optimize_website", "optimizewebsite", "software", "", "compression", "Compression"),
    app("multiphp_manager", "multiphp", "software", "", "php", "PHP versions"),
    app("multiphp_ini_editor", "multiphp_ini_editor", "software", "", "php", "PHP settings"),
    app("cron_jobs", "cron", "advanced", "Cron_Home", "cron", "Cron jobs"),
    app("indexes", "indexmanager", "advanced", "", "folders", "Lists of files"),
    app("error_pages", "filemanager", "advanced", "", "error-pages", "Error pages"),
    app("apache_handlers", "handlers", "advanced", "", "file-types", "Files that PHP runs"),
    app("mime_types", "mime", "advanced", "", "file-types", "Types of files"),
    app("change_password", "password", "preferences", "Password_Change", "password", "Password"),
    app("change_language", "setlang", "preferences", "Locale_Change", "preferences", "Language"),
    app(
        "contact_information",
        "updatecontact",
        "preferences",
        "ContactInfo_Change",
        "preferences",
        "Contact addresses",
    ),
];

/// The tools that this account may use, with their place in their group.
fn open_apps(c: &Ctx) -> Result<Vec<(usize, &'static App)>, Stop> {
    let has = crate::features::settings(c)?;
    let mut out: Vec<(usize, &App)> = vec![];
    for app in APPS.iter().filter(|a| has.get(a.feature) != Some(&false)) {
        let place = out.iter().filter(|(_, o)| o.group == app.group).count();
        out.push((place, app));
    }
    Ok(out)
}

/// Undocumented for these three: sizes are texts, except in `get_application_information`.
fn app_row(place: usize, a: &App) -> Value {
    json!({
        "feature": a.feature, "file": a.screen, "group": a.group, "height": "24", "width": "24", "imgtype": "icon",
        "implements": a.implements, "itemdesc": a.name, "itemorder": (place + 1).to_string(), "key": a.key,
        "searchtext": a.name, "subtype": "img", "type": "image", "url": a.screen, "base64_png_image": "",
        "acontent": "",
    })
}

fn application(c: &Ctx) -> Handled {
    let key = c.params.required("app_key")?;
    let all = open_apps(c)?;
    let Some((place, a)) = all.iter().find(|(_, a)| a.key == key) else {
        return Err(format!("The account has no tool “{}”.", key.escape_debug()).into());
    };
    Ok(json!({
        "feature": a.feature, "file": a.screen, "group": a.group, "height": 24, "width": 24, "if": "", "imgtype": "icon",
        "itemdesc": a.name, "itemorder": place + 1, "module": "", "searchtext": a.name, "subtype": "img",
        "type": "image", "url": a.screen,
    }))
}

fn applications(c: &Ctx) -> Handled {
    let wanted: Option<Vec<&str>> = c.params.text("app_keys").map(|k| k.split(',').map(str::trim).collect());
    let all = open_apps(c)?.into_iter().filter(|(_, a)| wanted.as_ref().is_none_or(|w| w.contains(&a.key)));
    Ok(Value::Object(all.map(|(place, a)| (a.key.to_owned(), app_row(place, a))).collect()))
}

fn groups(c: &Ctx) -> Handled {
    let all = open_apps(c)?;
    let mut order: Vec<&(&str, &str)> = GROUPS.iter().filter(|(g, _)| all.iter().any(|(_, a)| a.group == *g)).collect();
    if let Some(wanted) = c.params.text("nvarglist").or(c.params.text("arglist")) {
        let wanted: Vec<&str> = wanted.split('|').collect();
        // Undocumented: groups that are not named come last, in their usual order.
        order.sort_by_key(|(g, _)| wanted.iter().position(|w| w == g).unwrap_or(usize::MAX));
    }
    let of = |g: &str| all.iter().filter(move |(_, a)| a.group == g).copied().collect::<Vec<_>>();
    let mut index = Map::new();
    for (n, (g, _)) in order.iter().enumerate() {
        for (place, a) in of(g) {
            index.insert(a.key.into(), json!([n, place]));
        }
    }
    let default: Map<String, Value> =
        GROUPS.iter().enumerate().map(|(n, (g, _))| (g.to_string(), json!(n + 1))).collect();
    let named = all.iter().filter(|(_, a)| !a.implements.is_empty());
    Ok(json!({
        "default_group_order": default,
        "grouporder": order.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
        "groups": order.iter().map(|(g, name)| json!({
            "group": g, "desc": name, "items": of(g).into_iter().map(|(place, a)| app_row(place, a)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "implements": named.map(|(_, a)| (a.implements.to_owned(), json!(a.key))).collect::<Map<_, _>>(),
        "index": index,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_read() {
        let (module, function, params) =
            command(r#"["Email","add_pop",{"email":"a","quota":0,"x":["1","2"]}]"#).unwrap();
        assert_eq!((module.as_str(), function.as_str()), ("Email", "add_pop"));
        assert_eq!((params.get("quota"), params.list("x").len()), (Some("0"), 2));
        assert!(command(r#"["Email","list_pops"]"#).is_some());
        for bad in ["", "{}", "[]", r#"["Email"]"#, r#"["Email",1]"#, r#"["a","b",3]"#, r#"["a","b",{},1]"#] {
            assert!(command(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn tools_are_in_the_order_of_their_groups() {
        let place = |a: &App| GROUPS.iter().position(|(g, _)| *g == a.group).expect("a known group");
        assert!(APPS.windows(2).all(|w| place(&w[0]) <= place(&w[1])));
        let keys: std::collections::BTreeSet<&str> = APPS.iter().map(|a| a.key).collect();
        assert_eq!(keys.len(), APPS.len());
    }
}
