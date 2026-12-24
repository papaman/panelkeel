//! API 2 functions that tell something about the account or the server, and
//! small settings: `Backups`, `Contactus`, `DenyIp`, `DnsLookup`, `Gpg`,
//! `Locale`, `News`, `PasswdStrength`, `PHPINI`, `Rand`, `StatsBar` and others.

use super::{Handler, Rows, all, uapi};
use crate::{Ctx, Stop, backup, domains, lookup, php, security, unexpected};
use panelkeel_proto::personal::LANGUAGES;
use panelkeel_proto::web::{self, SETTINGS, Scope};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const BACKUPS: &[(&str, Handler)] = &[("listfullbackups", backup::full_backups)];
pub const CONTACT_US: &[(&str, Handler)] = &[("isenabled", |c| all(uapi(c, "Contactus", "is_enabled", &[])))];
pub const DENY_IP: &[(&str, Handler)] = &[("listdenyips", |c| all(uapi(c, "DenyIp", "listdenyips", &[])))];
pub const DNS_LOOKUP: &[(&str, Handler)] = &[("name2ip", |c| {
    let domain = c.params.required("domain")?;
    let ip = lookup::address(c, domain)?;
    let text = if ip.is_some() { "Resolved" } else { "Could not resolve" };
    Ok(vec![json!({ "domain": domain, "ip": ip, "status": ip.is_some() as u8, "statusmsg": text })])
})];
pub const GPG: &[(&str, Handler)] = &[
    ("listgpgkeys", |c| keys(c, "list_public_keys")),
    ("listsecretgpgkeys", |c| keys(c, "list_secret_keys")),
    ("number_of_private_keys", |c| Ok(vec![json!({ "count": keys(c, "list_secret_keys")?.len() })])),
    ("number_of_public_keys", |c| Ok(vec![json!({ "count": keys(c, "list_public_keys")?.len() })])),
];
pub const LOCALE: &[(&str, Handler)] = &[
    ("get_encoding", |c| attribute(c, "encoding", "encoding")),
    ("get_html_dir_attr", |c| attribute(c, "dir", "direction")),
    ("get_locale_name", |c| match c.params.text("locale") {
        None => attribute(c, "name", "name"),
        Some(id) => match LANGUAGES.iter().find(|l| l.0 == id) {
            Some((_, _, name)) => Ok(vec![json!({ "name": name })]),
            None => Err(format!("There is no language “{}” here.", id.escape_debug()).into()),
        },
    }),
    ("get_user_locale", |c| attribute(c, "locale", "locale")),
    ("get_user_locale_name", |c| attribute(c, "name", "name")),
    ("numf", |c| {
        let decimals = match c.params.text("max_decimal_places") {
            None => 6,
            Some(n) => n.parse().ok().filter(|n| *n <= 20).ok_or("“max_decimal_places” must be from 0 to 20.")?,
        };
        let number = number(c.params.required("number")?, decimals).ok_or("“number” must be a number.")?;
        Ok(vec![json!({ "numf": number })])
    }),
];
pub const NEWS: &[(&str, Handler)] = &[
    ("does_news_exist", |c| all(uapi(c, "News", "does_news_exist", &[]))),
    ("does_news_type_exist", |c| news(c, "does_news_type_exist")),
    ("get_news", |c| news(c, "get_news")),
];
pub const PASSWD_STRENGTH: &[(&str, Handler)] = &[
    ("appstrengths", |c| {
        Ok(security::strengths(c)?.iter().map(|(app, n)| json!({ "app": app, "strength": n })).collect())
    }),
    ("get_password_strength", |c| {
        Ok(vec![json!({ "strength": security::measure(c, c.params.required("password")?)? })])
    }),
    ("get_required_strength", |c| all(uapi(c, "PasswdStrength", "get_required_strength", &[]))),
];
pub const PHP_INI: &[(&str, Handler)] = &[("getalloptions", all_php_options), ("getoptions", php_options)];
pub const RAND: &[(&str, Handler)] = &[("getranddata", random)];
pub const SET_LANG: &[(&str, Handler)] = &[("setlocale", |c| uapi(c, "Locale", "set_locale", &[]).map(|_| vec![]))];
pub const STATS_BAR: &[(&str, Handler)] = &[("stat", |c| all(uapi(c, "StatsBar", "get_stats", &[])))];
pub const THEMES: &[(&str, Handler)] = &[("get_available_themes", |c| all(uapi(c, "Themes", "list", &[])))];
pub const WEBMAIL_APPS: &[(&str, Handler)] = &[("listwebmailapps", |c| {
    let mut rows = all(uapi(c, "WebmailApps", "list_webmail_apps", &[]))?;
    // Documented: a condition for old screens. What is listed here is always there.
    rows.iter_mut().for_each(|r| r["if"] = json!(""));
    Ok(rows)
})];

fn attribute(c: &Ctx, name: &str, newer: &str) -> Rows {
    Ok(vec![json!({ name: uapi(c, "Locale", "get_attributes", &[])?[newer] })])
}

fn news(c: &Ctx, function: &str) -> Rows {
    // Undocumented: “local” is the name that the owner of the account has here.
    let kind = match c.params.required("type")? {
        "local" => "cpanel",
        other => other,
    };
    all(uapi(c, "News", function, &[("type", kind)]))
}

/// `Name (comment) <address>`.
fn keys(c: &Ctx, function: &str) -> Rows {
    let row = |k: &Value| {
        let text = |name: &str| k[name].as_str().map_or_else(|| k[name].to_string(), str::to_owned);
        let (id, owner) = (text("id"), text("user_id"));
        let (name, email) = owner.rsplit_once(" <").map_or((owner.as_str(), ""), |(n, e)| (n, e.trim_end_matches('>')));
        // The documentation shows the size with a letter for the kind.
        let bits = format!("{}{}", k["bits"], text("algorithm").chars().next().unwrap_or(' ').to_ascii_uppercase());
        let created = text("created").parse().ok().and_then(|at| chrono::DateTime::from_timestamp(at, 0));
        json!({
            "bits": bits, "date": created.map(|d| d.format("%Y-%m-%d").to_string()), "email": email, "id": id,
            "key": format!("{id} [{bits}] {name} ({email})"), "keyid": id, "name": name, "type": k["type"],
        })
    };
    Ok(all(uapi(c, "GPG", function, &[]))?.iter().map(row).collect())
}

/// With commas between the thousands, as in English, the only language here.
/// The digits stay as they are given, because a float would change long ones.
fn number(text: &str, decimals: usize) -> Option<String> {
    let text = text.trim();
    let (sign, digits) = text.strip_prefix('-').map_or(("", text), |d| ("-", d));
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let plain = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || whole.len() + part.len() > 40 || !plain(whole) || !plain(part) {
        return None;
    }
    let whole = whole.trim_start_matches('0');
    let mut number: Vec<u8> = format!("0{whole}{part:0<decimals$}").into_bytes();
    let point = 1 + whole.len();
    if number.get(point + decimals).is_some_and(|next| *next >= b'5') {
        // Up by one in the last place that stays.
        for digit in number[..point + decimals].iter_mut().rev() {
            if *digit < b'9' {
                *digit += 1;
                break;
            }
            *digit = b'0';
        }
    }
    let number = String::from_utf8(number[..point + decimals].to_vec()).ok()?;
    let (whole, part) = number.split_at(point);
    let (whole, part) = (whole.trim_start_matches('0'), part.trim_end_matches('0'));
    let whole = if whole.is_empty() { "0" } else { whole };
    let mut out = String::new();
    for (n, digit) in whole.chars().enumerate() {
        if n > 0 && (whole.len() - n) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    let point = if part.is_empty() { "" } else { "." };
    let sign = if out == "0" && part.is_empty() { "" } else { sign };
    Some(format!("{sign}{out}{point}{part}"))
}

fn random(c: &Ctx) -> Rows {
    const LETTERS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let length: usize = c.params.required("length")?.parse().unwrap_or(0);
    if !(1..=4096).contains(&length) {
        return Err("“length” must be from 1 to 4096.".into());
    }
    let mut out = String::with_capacity(length);
    let mut bytes = [0; 256];
    while out.len() < length {
        getrandom::fill(&mut bytes).map_err(|_| "The server has no random numbers now. Try again.".to_owned())?;
        // Numbers above the last whole round would make some letters more likely.
        let fair = bytes.iter().filter(|b| **b < 248).map(|b| LETTERS[usize::from(b % 62)] as char);
        out.extend(fair.take(length - out.len()));
    }
    Ok(vec![json!({ "random": out })])
}

// ---- PHP ----

/// What counts for the main website. The documentation has the file of the whole server here.
fn php_values(c: &Ctx) -> Result<BTreeMap<String, String>, Stop> {
    if c.params.text("php_prefix").is_some() {
        c.warn("“php_prefix” had no effect: these are the settings of the main website.");
    }
    let site = domains::account(c)?.websites.first().map(|w| w.domain.clone()).ok_or_else(unexpected)?;
    match php::call(c, web::Op::ReadSettings { scope: Scope::Website { account: c.user.into(), site } })? {
        web::Reply::Settings { values, .. } => Ok(values),
        _ => Err(unexpected()),
    }
}

fn php_option(s: &web::Setting, values: &BTreeMap<String, String>, name: &str) -> Value {
    let row = php::setting_row(s, values);
    // Undocumented here: like a line that is commented out, a setting that nobody made has PHP's own value.
    let own = !values.contains_key(s.name);
    json!({
        "commented": own as u8, "directive": s.name, "info": s.about, "section": "PHP", "subsection": "",
        name: row["value"],
    })
}

fn all_php_options(c: &Ctx) -> Rows {
    let values = php_values(c)?;
    let rows: Vec<Value> = SETTINGS.iter().map(|s| php_option(s, &values, "value")).collect();
    Ok(vec![json!({ "section": "PHP", "dirlist": rows })])
}

fn php_options(c: &Ctx) -> Rows {
    let values = php_values(c)?;
    let empty = c.params.flag("getnull")? == Some(true);
    let mut rows = vec![];
    let mut unknown = vec![];
    for name in c.params.text("dirlist").unwrap_or_default().split('|').map(str::trim).filter(|n| !n.is_empty()) {
        match SETTINGS.iter().find(|s| s.name == name) {
            Some(s) => rows.push(php_option(s, &values, "dirvalue")),
            None => {
                unknown.push(name);
                if empty {
                    rows.push(json!({
                        "commented": 1, "directive": name, "dirvalue": null, "info": "", "section": "PHP",
                        "subsection": "",
                    }));
                }
            }
        }
    }
    if !unknown.is_empty() {
        c.warn(format!("The panel does not know these settings: {}", unknown.join(", ").escape_debug()));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_have_commas() {
        let cases = [
            ("1234", 6, "1,234"),
            ("1000.234", 6, "1,000.234"),
            ("-1234567.5", 0, "-1,234,568"),
            ("999.9996", 3, "1,000"),
            ("0.05", 1, "0.1"),
            ("007", 6, "7"),
            ("-0.001", 2, "0"),
            ("12", 0, "12"),
        ];
        for (given, decimals, want) in cases {
            assert_eq!(super::number(given, decimals).as_deref(), Some(want), "{given}");
        }
        for wrong in ["", "x", "1,5", "1.2.3", "--1", "."] {
            assert_eq!(super::number(wrong, 6), None, "{wrong}");
        }
    }
}
