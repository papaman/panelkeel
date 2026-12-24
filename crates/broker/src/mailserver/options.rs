//! The mail servers' options, and the files that they become.
//!
//! deploy/mail holds the configuration of both servers. What can be chosen
//! there has a name that begins with `O_`, and a value for the case that the
//! file from here does not exist yet.

use super::State;
use crate::settings::{Key, KeyKind};
use ipnet::IpNet;
use panelkeel_places::here;
use panelkeel_proto::settings::Module;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Not among the settings of the whole server: these are changed together, and tested first.
const fn key(name: &'static str, kind: KeyKind, default: &'static str, part: &'static str) -> Key {
    Key { module: Module::Mail, name, kind, default, part }
}

use KeyKind::{Choice, Flag, Number, Text};

const TLS: Key = key("tls_minimum", Choice(&["1.2", "1.3"]), "1.2", "connections");
const CONNECTIONS: Key = key("max_connections", Number(10, 10_000), "200", "connections");
const PER_HOST: Key = key("max_connections_per_host", Number(1, 1000), "20", "connections");
const BLOCKED_HOSTS: Key = key("blocked_hosts", Text(networks), "", "connections");
const TRUSTED_HOSTS: Key = key("trusted_hosts", Text(networks), "", "connections");
const HELO: Key = key("check_greeting", Flag, "1", "checks");
const GUESSING: Key = key("stop_address_guessing", Flag, "1", "checks");
const SENDER: Key = key("verify_sender", Flag, "1", "checks");
const CALLOUT: Key = key("verify_sender_by_asking", Flag, "0", "checks");
const DKIM: Key = key("reject_broken_dkim", Flag, "0", "checks");
const DNS_LISTS: Key = key("dns_blocklists", Text(zones), "", "checks");
const SPAM_REJECT: Key = key("spam_reject_score", Number(0, 100), "0", "spam");
const SPAM_SIZE: Key = key("spam_scan_mb", Number(1, 50), "1", "spam");
const SPAM_OUT: Key = key("outgoing_spam_reject_score", Number(0, 100), "0", "spam");
const PROGRAMS: Key = key("reject_program_attachments", Flag, "0", "spam");
const SIZE: Key = key("message_size_mb", Number(1, 2000), "50", "limits");
const RECIPIENTS: Key = key("max_recipients", Number(1, 50_000), "500", "limits");
pub(super) const RETRY: Key = key("retry_days", Number(1, 14), "4", "limits");
const RELAY_HOST: Key = key("relay_host", Text(host), "", "relay");
const RELAY_PORT: Key = key("relay_port", Number(1, 65_535), "587", "relay");
const RELAY_USER: Key = key("relay_user", Text(login), "", "relay");
const PER_USER: Key = key("connections_per_mailbox", Number(1, 1000), "30", "mailboxes");
const SESSIONS: Key = key("max_sessions", Number(10, 20_000), "1024", "mailboxes");
const IDLE: Key = key("idle_notify_minutes", Number(1, 29), "2", "mailboxes");
const TRASH: Key = key("expunge_trash_days", Number(0, 3650), "0", "mailboxes");
const SPAM: Key = key("expunge_spam_days", Number(0, 3650), "0", "mailboxes");
const FULL: Key = key("full_mailbox_waits", Flag, "0", "mailboxes");

pub const ALL: &[Key] = &[
    TLS,
    CONNECTIONS,
    PER_HOST,
    BLOCKED_HOSTS,
    TRUSTED_HOSTS,
    HELO,
    GUESSING,
    SENDER,
    CALLOUT,
    DKIM,
    DNS_LISTS,
    SPAM_REJECT,
    SPAM_SIZE,
    SPAM_OUT,
    PROGRAMS,
    SIZE,
    RECIPIENTS,
    RETRY,
    RELAY_HOST,
    RELAY_PORT,
    RELAY_USER,
    PER_USER,
    SESSIONS,
    IDLE,
    TRASH,
    SPAM,
    FULL,
];

/// A list in a text: between spaces, commas or lines.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split([' ', ',', ';', '\n', '\r', '\t']).filter(|w| !w.is_empty())
}

fn joined(all: BTreeSet<String>, most: usize) -> Result<String, String> {
    if all.len() > most {
        return Err(format!("The list can have up to {most} entries."));
    }
    Ok(all.into_iter().collect::<Vec<_>>().join(" "))
}

fn networks(text: &str) -> Result<String, String> {
    let one = |w: &str| {
        let net = w.parse::<IpNet>().or_else(|_| w.parse::<IpAddr>().map(IpNet::from));
        let net = net.map_err(|_| format!("“{}” is not an IP address or network.", w.escape_debug()))?;
        if net.prefix_len() < 8 {
            return Err(format!("“{w}” is too large a part of the internet."));
        }
        Ok(net.trunc().to_string())
    };
    joined(words(text).map(one).collect::<Result<_, _>>()?, 5000)
}

fn name(text: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    text.len() <= 253 && text.contains('.') && text.split('.').all(label)
}

fn zones(text: &str) -> Result<String, String> {
    let one = |w: &str| {
        if name(w) { Ok(w.to_ascii_lowercase()) } else { Err(format!("“{}” is not a domain.", w.escape_debug())) }
    };
    joined(words(text).map(one).collect::<Result<_, _>>()?, 10)
}

fn host(text: &str) -> Result<String, String> {
    if text.is_empty() || name(text) || text.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(text.to_ascii_lowercase());
    }
    Err(format!("“{}” is not the name of a server.", text.escape_debug()))
}

/// It becomes part of Exim's configuration, where some signs have a meaning.
fn login(text: &str) -> Result<String, String> {
    if text.len() <= 200 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._+-=".contains(&b)) {
        return Ok(text.into());
    }
    Err("The user name for the other server can have letters, digits and the signs @ . _ + - =.".into())
}

/// A blocked domain: `*` stands for any part, but not for the whole.
/// Documented: at least a name, a dot and an ending.
pub fn pattern(text: &str) -> Result<String, String> {
    let text = text.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<_> = text.split('.').collect();
    let good = name(&text.replace('*', "x")) && labels.iter().all(|l| *l == "*" || !l.contains('*'));
    if !good || labels.iter().all(|l| *l == "*") {
        return Err(format!("“{}” is not a domain, such as example.com or *.example.com.", text.escape_debug()));
    }
    Ok(text)
}

/// Lines for Exim that match these domains. Undocumented: a star is one label or more.
fn patterns(domains: &BTreeSet<String>) -> String {
    domains.iter().map(|d| format!("^{}$ 1\n", d.replace('.', "\\.").replace('*', ".+"))).collect()
}

/// Lines of Exim's lookup for networks.
pub fn network_lines<T: std::fmt::Display>(all: impl Iterator<Item = T>) -> String {
    all.map(|n| format!("\"{n}\": 1\n")).collect()
}

const HEAD: &str = "# Written by the panel. Changes here are overwritten.\n";

/// The files for Exim, and whether a change needs a new start of its configuration.
pub struct Rendered {
    pub exim: String,
    pub dovecot: String,
    /// Read for each connection, so they need no reload.
    pub blocked_hosts: String,
    pub trusted_hosts: String,
    pub blocked_domains: String,
    pub password: String,
}

/// Without `receives`, mail comes only from this server itself, and nobody reads it from outside.
pub fn render(state: &State, receives: bool, retry_minutes: u64) -> Rendered {
    let v = &state.options;
    let mut exim = String::from(HEAD);
    let mut set = |name: &str, value: &dyn std::fmt::Display| exim += &format!("{name} = {value}\n");
    set("O_SIZE", &format!("{}M", v.number(&SIZE)));
    set("O_RECIPIENTS", &v.number(&RECIPIENTS));
    set("O_CONNECTIONS", &v.number(&CONNECTIONS));
    set("O_PER_HOST", &v.number(&PER_HOST));
    set("O_SCAN", &format!("{}M", v.number(&SPAM_SIZE)));
    set("O_RETRY", &v.number(&RETRY));
    set("O_AGAIN", &format!("{retry_minutes}m"));
    set("O_FULL", &if v.flag(&FULL) { "defer" } else { "deny" });
    // For those that are only there or not.
    for (name, key) in [
        ("O_GREETING", &HELO),
        ("O_GUESSING", &GUESSING),
        ("O_ASK_SENDER", &CALLOUT),
        ("O_DKIM", &DKIM),
        ("O_PROGRAMS", &PROGRAMS),
    ] {
        if v.flag(key) {
            set(name, &1);
        }
    }
    if !v.flag(&SENDER) {
        set("O_ANY_SENDER", &1);
    }
    if v.text(&TLS) == "1.3" {
        match here().exim_tls {
            // The last two are what Exim sets by itself, and the list replaces that.
            "openssl" => {
                set("O_OPENSSL", &"+no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1 +no_tlsv1_2 +single_dh_use +no_ticket")
            }
            _ => set("O_CIPHERS", &"NORMAL:-VERS-ALL:+VERS-TLS1.3"),
        }
    }
    // Exim counts in tenths.
    for (name, key) in [("O_REJECT_SPAM", &SPAM_REJECT), ("O_OUT_SPAM", &SPAM_OUT)] {
        if v.number(key) > 0 {
            set(name, &(v.number(key) * 10));
        }
    }
    if !v.text(&DNS_LISTS).is_empty() {
        set("O_DNS_LISTS", &v.text(&DNS_LISTS).replace(' ', " : "));
    }
    if !receives {
        set("O_HERE_ONLY", &1);
    }
    let relay = v.text(&RELAY_HOST);
    if !relay.is_empty() {
        set("O_RELAY", &format!("{relay}::{}", v.number(&RELAY_PORT)));
        if !v.text(&RELAY_USER).is_empty() && state.relay_password.is_some() {
            set("O_LOGIN", &v.text(&RELAY_USER));
        }
    }

    let expunge = |name: &str, key: &Key| match v.number(key) {
        0 => String::new(),
        days => format!("    mailbox {name} {{\n        autoexpunge = {days}d\n    }}\n"),
    };
    let folders = expunge("Trash", &TRASH) + &expunge("spam", &SPAM);
    let mut dovecot = format!(
        "{HEAD}ssl_min_protocol = TLSv{}\nimap_idle_notify_interval = {} mins\n\
         service imap {{\n    process_limit = {n}\n}}\nservice pop3 {{\n    process_limit = {n}\n}}\n\
         protocol imap {{\n    mail_max_userip_connections = {p}\n}}\n\
         protocol pop3 {{\n    mail_max_userip_connections = {p}\n}}\n",
        v.text(&TLS),
        v.number(&IDLE),
        n = v.number(&SESSIONS),
        p = v.number(&PER_USER),
    );
    if !folders.is_empty() {
        dovecot += &format!("namespace inbox {{\n{folders}}}\n");
    }
    if v.flag(&FULL) {
        dovecot += "quota_full_tempfail = yes\n";
    }
    if !receives {
        // The last one counts. It still brings mail into mailboxes.
        dovecot += "protocols = lmtp\n";
    }
    let password = state.relay_password.as_ref().map(|p| p.0.clone()).unwrap_or_default();
    Rendered {
        exim,
        dovecot,
        blocked_hosts: network_lines(words(v.text(&BLOCKED_HOSTS))),
        trusted_hosts: network_lines(words(v.text(&TRUSTED_HOSTS))),
        blocked_domains: patterns(&state.domains),
        password,
    }
}

/// What the options cannot say one by one.
pub fn together(state: &State) -> Result<(), String> {
    let v = &state.options;
    if v.text(&RELAY_USER).is_empty() != state.relay_password.is_none() {
        return Err("The server for outgoing mail needs both a user name and a password, or neither.".into());
    }
    if v.flag(&CALLOUT) && !v.flag(&SENDER) {
        return Err("“verify_sender_by_asking” has no effect without “verify_sender”.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_checked() {
        assert_eq!(
            networks("192.0.2.7, 10.1.2.3/16\n2001:db8::1/64").unwrap(),
            "10.1.0.0/16 192.0.2.7/32 2001:db8::/64"
        );
        assert!(networks("0.0.0.0/0").is_err() && networks("x").is_err());
        assert_eq!(zones("b.example A.example").unwrap(), "a.example b.example");
        for bad in ["x", "a..b", "a.example\"", "${run{x}}.b"] {
            assert!(zones(bad).is_err() && host(bad).is_err() && pattern(bad).is_err(), "{bad}");
        }
        assert!(login("a b").is_err() && login("a$b").is_err() && login("a^b").is_err());
        assert!(host("").is_ok() && host("192.0.2.1").is_ok());
    }

    #[test]
    fn patterns_match_what_they_say() {
        for good in ["example.com", "*.example.com", "example.*", "EXAMPLE.com."] {
            assert!(pattern(good).is_ok(), "{good}");
        }
        for bad in ["*", "*.*", "com", "ex*.com", "", ".", "a.com b.com"] {
            assert!(pattern(bad).is_err(), "{bad}");
        }
        assert_eq!(patterns(&["*.a.example".to_owned()].into()), "^.+\\.a\\.example$ 1\n");
    }

    #[test]
    fn a_name_is_not_the_start_of_another() {
        // Exim replaces a name wherever it finds it, also at the start of a longer one.
        let mut state = State::default();
        for key in ALL {
            let value = match key.kind {
                Flag => "1",
                Choice(all) => all[all.len() - 1],
                Number(..) | KeyKind::NumberOr(..) | KeyKind::Decimal(..) => "3",
                Text(_) => "a.example",
            };
            let value = if [BLOCKED_HOSTS.name, TRUSTED_HOSTS.name].contains(&key.name) { "192.0.2.1" } else { value };
            state.options.set(key, value.into());
        }
        state.options.set(&SENDER, "0".into());
        state.relay_password = Some(panelkeel_proto::Secret("x".into()));
        let text = render(&state, false, 15).exim;
        let names: Vec<_> = text.lines().filter_map(|l| l.split_once(" = ")).map(|(n, _)| n).collect();
        assert_eq!(names.len(), 21, "{text}");
        for (i, a) in names.iter().enumerate() {
            assert!(names.iter().enumerate().all(|(j, b)| i == j || !b.contains(a)), "{a}");
        }
        assert!(!text.contains(" = x\n"), "the password has a file of its own");
    }
}
