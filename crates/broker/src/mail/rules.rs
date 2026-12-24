//! Checks every value of the mail part, and writes filters and automatic
//! answers in Exim's language. Nothing that a customer sends reaches Exim
//! without passing through here.

use crate::validate;
use crate::zone::base64;
use panelkeel_proto::mail::*;
use std::net::IpAddr;

type Checked<T> = Result<T, String>;

/// The name of a mailbox or forwarder here. Lower case, because mail servers must treat both the same.
pub fn local_part(name: &str) -> Checked<String> {
    let name = name.to_ascii_lowercase();
    let good = (1..=64).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && !name.contains("..");
    if !good {
        return Err(format!(
            "“{}” cannot be used before the “@”. Letters, numbers, periods, dashes and underscores are possible.",
            name.escape_debug()
        ));
    }
    if name == "cpanel" {
        return Err("This name is reserved.".into());
    }
    Ok(name)
}

/// An address anywhere. Fewer characters than the standards allow, so that no
/// address can mean a list, a file, a program or an expression to Exim.
pub fn address(text: &str) -> Checked<String> {
    let bad = || format!("“{}” is not a valid email address.", text.escape_debug());
    let (local, domain) = text.rsplit_once('@').ok_or_else(bad)?;
    let good = (1..=64).contains(&local.len())
        && local.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+=&'~-".contains(&c))
        && local.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    if good { Ok(format!("{local}@{}", validate::domain(domain).map_err(|_| bad())?)) } else { Err(bad()) }
}

/// A path below the home directory, without steps back or characters that mean something to Exim.
fn own_path(path: &str, home: &str, more: &[u8]) -> Checked<String> {
    let inside = path.strip_prefix("$home/").or_else(|| path.strip_prefix(home)?.strip_prefix('/')).unwrap_or(path);
    let good = !inside.is_empty()
        && inside.len() <= 500
        && inside.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c) || more.contains(&c))
        && inside.trim_end_matches('/').split('/').all(|p| !p.is_empty() && p != "." && p != "..");
    if good {
        Ok(format!("{home}/{inside}"))
    } else {
        Err(format!("“{}” is not a usable path in the account's home directory.", path.escape_debug()))
    }
}

/// A program of the account and its arguments, as the forwarding file has it.
pub fn pipe(command: &str, home: &str) -> Checked<String> {
    let command = command.trim_start_matches('|').trim().trim_matches('"').trim();
    let (program, arguments) = command.split_once(' ').unwrap_or((command, ""));
    if !arguments.bytes().all(|c| c.is_ascii_alphanumeric() || b" ._-/=@:+%".contains(&c)) || arguments.len() > 500 {
        return Err("The program's arguments contain characters that are not possible here.".into());
    }
    let program = own_path(program, home, b"")?;
    Ok(format!("|{program} {arguments}").trim_end().to_owned())
}

/// Another mail server, by name or address. Customers may not name one that only
/// this server can reach: what they send it could be a command to something inside.
pub fn mail_server(text: &str, inside: bool) -> Result<String, String> {
    let Ok(ip) = text.parse::<IpAddr>() else {
        return crate::validate::domain(text.strip_suffix('.').unwrap_or(text))
            .map_err(|_| format!("“{}” is not the name or address of a mail server.", text.escape_debug()));
    };
    let ip = ip.to_canonical();
    let (nowhere, private) = match ip {
        IpAddr::V4(a) => {
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            (a.octets()[0] == 0 || a.is_broadcast(), a.is_private() || a.is_link_local() || shared)
        }
        IpAddr::V6(a) => (a.is_unspecified(), a.is_unique_local() || a.is_unicast_link_local()),
    };
    if nowhere || ip.is_loopback() || ip.is_multicast() || private && !inside {
        return Err(format!("Mail cannot go to {ip}: it is not the public address of another server."));
    }
    Ok(ip.to_string())
}

pub fn target(to: &Target, user: &str, home: &str) -> Checked<String> {
    match to {
        Target::Address(a) => address(a),
        Target::User(u) if u == user => Ok(user.into()),
        Target::User(_) => Err("Mail can be forwarded only to the account's own system user.".into()),
        Target::Fail(text) => {
            validate::line("message", text, 250)?;
            let text = if text.trim().is_empty() { "No such person at this address." } else { text.trim() };
            Ok(format!(":fail: {text}"))
        }
        Target::Discard => Ok(":blackhole:".into()),
        Target::Pipe(command) => pipe(command, home),
    }
}

// ---- filters ----

/// The published names, and what Exim calls the same thing.
const PARTS: &[(&str, &str)] = &[
    ("$header_from:", "$header_from:"),
    ("$header_subject:", "$header_subject:"),
    ("$header_to:", "$header_to:"),
    ("$reply_address:", "$reply_address:"),
    ("$message_body", "$message_body"),
    ("$message_headers", "$message_headers"),
    ("foranyaddress $h_to:,$h_cc:,$h_bcc:", "$h_to:,$h_cc:,$h_bcc:"),
    ("$h_x-Spam-Bar:", "$h_x-spam-bar:"),
    ("$h_x-Spam-Score:", "$h_x-spam-score:"),
    ("$h_X-Spam-Status:", "$h_x-spam-status:"),
    ("$h_List-Id:", "$h_list-id:"),
    ("not delivered", "not delivered"),
    ("error_message", "error_message"),
];

const TEXT_OPERATORS: &[&str] = &[
    "is",
    "matches",
    "contains",
    "does not contain",
    "begins",
    "does not begin",
    "ends",
    "does not end",
    "does not match",
];
const NUMBER_OPERATORS: &[&str] = &["is above", "is not above", "is below", "is not below"];

fn part(name: &str) -> Checked<&'static str> {
    // The documentation writes some of these with and without a final colon or space.
    let plain = |t: &str| t.to_ascii_lowercase().replace(' ', "").trim_end_matches(':').to_owned();
    let wanted = match plain(name) {
        p if p == "foranyaddress$h_to:,$h_cc" => plain("foranyaddress $h_to:,$h_cc:,$h_bcc:"),
        p => p,
    };
    let found = PARTS.iter().find(|(n, _)| plain(n) == wanted);
    found.map(|(n, _)| *n).ok_or_else(|| format!("Filters cannot look at “{}”.", name.escape_debug()))
}

fn alone(part: &str) -> bool {
    matches!(part, "not delivered" | "error_message")
}

/// Checks a filter and brings it into its stored form.
pub fn filter(f: Filter, user: &str, home: &str) -> Checked<Filter> {
    validate::line("filter name", &f.name, 128)?;
    if f.name.trim().is_empty() {
        return Err("A filter needs a name.".into());
    }
    if f.rules.is_empty() || f.actions.is_empty() {
        return Err("A filter needs at least one rule and one action.".into());
    }
    // Published for the rules. Exim reads the filters for each message, so the rest is limited too.
    if f.rules.len() > 4096 || f.actions.len() > 100 {
        return Err("The filter has too many rules or actions.".into());
    }
    let rules = f.rules.into_iter().map(|r| {
        let part = part(&r.part)?;
        let operator = r.operator.trim().to_ascii_lowercase();
        validate::line("filter value", &r.value, 1000)?;
        if NUMBER_OPERATORS.contains(&operator.as_str()) {
            let value: i32 =
                r.value.trim().parse().map_err(|_| "“is above” and “is below” need a whole number.".to_owned())?;
            if alone(part) || part.starts_with("foranyaddress") {
                return Err(format!("“{part}” cannot be compared with a number."));
            }
            return Ok(Rule { part: part.into(), operator, value: value.to_string(), and: r.and });
        }
        if !TEXT_OPERATORS.contains(&operator.as_str()) && !alone(part) {
            return Err(format!("There is no filter match “{}”.", r.operator.escape_debug()));
        }
        Ok(Rule { part: part.into(), operator, value: r.value, and: r.and })
    });
    let actions = f.actions.into_iter().map(|a| {
        Ok(match a {
            Action::Deliver(to) if to == user => Action::Deliver(to),
            Action::Deliver(to) => Action::Deliver(address(&to)?),
            Action::Pipe(command) => Action::Pipe(pipe(&command, home)?),
            Action::Save(path) => Action::Save(folder(&path, home)?),
            Action::Fail | Action::Finish => a,
        })
    });
    Ok(Filter {
        name: f.name.clone(),
        enabled: f.enabled,
        rules: rules.collect::<Checked<_>>()?,
        actions: actions.collect::<Checked<_>>()?,
    })
}

/// A mail folder of the account, or `/dev/null`.
fn folder(path: &str, home: &str) -> Checked<String> {
    if path == "/dev/null" {
        return Ok(path.into());
    }
    let mail = format!("{home}/mail");
    let full = own_path(path, home, b" @+&")?;
    match full.strip_prefix(&mail) {
        // The final slash makes Exim write a folder in the format of the mailboxes.
        Some(rest) if rest.is_empty() || rest.starts_with('/') => Ok(format!("{}/", full.trim_end_matches('/'))),
        _ => Err("Filters can save only to “/dev/null” and to mail folders, which are below “mail”.".into()),
    }
}

/// A text that means itself: first for Exim's expansion, then inside double quotes.
fn literal(text: &str) -> String {
    quoted(&text.replace('\\', "\\\\").replace('$', "\\$"))
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn condition(r: &Rule) -> String {
    let Some((name, exim)) = PARTS.iter().find(|(n, _)| *n == r.part) else { return "false".into() };
    if alone(name) {
        return (*exim).into();
    }
    if NUMBER_OPERATORS.contains(&r.operator.as_str()) {
        // Exim delays a message for which the left side is not a number. A stranger decides what is there.
        let number = format!("${{if match{{{exim}}}{{\\N^\\s*(-?\\d{{1,9}})\\N}}{{$1}}{{0}}}}");
        return format!("{} {} {}", quoted(&number), r.operator, r.value);
    }
    if name.starts_with("foranyaddress") {
        return format!("foranyaddress {} ($thisaddress {} {})", quoted(exim), r.operator, literal(&r.value));
    }
    format!("{} {} {}", quoted(exim), r.operator, literal(&r.value))
}

/// The filter file. `suspended` programs do not run.
pub fn filter_text(filters: &[Filter], user: &str, host: &str) -> String {
    let mut text = "# Exim filter\n# Written by the panel. Changes here are overwritten.\n".to_owned();
    for f in filters.iter().filter(|f| f.enabled) {
        let last = f.rules.len().saturating_sub(1);
        let joined = f.rules.iter().enumerate().map(|(i, r)| {
            let join = if i == last { "" } else { [" or\n   ", " and\n   "][r.and as usize] };
            format!("({}){join}", condition(r))
        });
        text += &format!("if {}\nthen\n", joined.collect::<String>());
        for action in &f.actions {
            text += &match action {
                Action::Deliver(to) if to == user => format!("  deliver {}\n", literal(&format!("{user}@{host}"))),
                Action::Deliver(to) => format!("  deliver {}\n", literal(to)),
                Action::Save(path) => format!("  save {} 0600\n", literal(path)),
                Action::Pipe(command) => format!("  pipe {}\n", literal(command.trim_start_matches('|'))),
                Action::Fail => "  fail \"The message was refused by a filter.\"\n".into(),
                Action::Finish => "  finish\n".into(),
            };
        }
        text += "endif\n";
    }
    text
}

/// A filter that only tries the regular expressions. Exim stops at the first
/// rule that decides, so running the real filter would not find a broken one.
pub fn expressions(filters: &[Filter]) -> Option<String> {
    let rules = filters.iter().flat_map(|f| &f.rules);
    let tries: String = rules
        .filter(|r| r.operator.ends_with("match") || r.operator == "matches")
        .map(|r| format!("if \"x\" matches {} then add 1 to n0 endif\n", literal(&r.value)))
        .collect();
    (!tries.is_empty()).then(|| format!("# Exim filter\n{tries}"))
}

// ---- automatic answers ----

pub fn responder(r: Responder, address: &str) -> Checked<Responder> {
    validate::line("sender's name", &r.from, 200)?;
    validate::line("subject", &r.subject, 500)?;
    let mut from = r.from.trim().to_owned();
    if let Some(name) = from.strip_suffix(&format!("<{address}>")) {
        from = name.trim().trim_matches('"').into();
    } else if from == address {
        from.clear();
    } else if from.contains(['<', '>', '@']) {
        return Err("The answer always comes from the address that it is for. Give only a name.".into());
    }
    if r.subject.contains("%subject%") || r.subject.contains("%from%") || r.subject.contains("%email%") {
        return Err("The tags %subject%, %from% and %email% work only in the body.".into());
    }
    let body = r.body.replace("\r\n", "\n");
    // Exim expands the text in pieces of 16 KB, each up to a line's end.
    if body.len() > 65536 || body.lines().any(|l| l.len() > 5000) {
        return Err("The body is too long, or has a line that is too long.".into());
    }
    if body.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("The body contains control characters.".into());
    }
    if r.stop != 0 && r.stop <= r.start || r.start < 0 || r.stop < 0 {
        return Err("The answer must end after it starts.".into());
    }
    if r.interval > 24 * 365 * 10 {
        return Err("The interval is too long.".into());
    }
    Ok(Responder { from, body, ..r })
}

/// Text for a message header. Anything but plain letters needs an encoding there.
fn header(text: &str) -> Option<String> {
    if text.bytes().all(|c| (b' '..=b'~').contains(&c)) && !text.contains("=?") {
        return None;
    }
    let mut words = vec![String::new()];
    for c in text.chars() {
        // 45 bytes make 60 letters. A word can have 75.
        if words.last().is_some_and(|w| w.len() + c.len_utf8() > 45) {
            words.push(String::new());
        }
        if let Some(w) = words.last_mut() {
            w.push(c);
        }
    }
    let words: Vec<_> = words.iter().map(|w| format!("=?utf-8?B?{}?=", base64(w.as_bytes()))).collect();
    Some(words.join(" "))
}

/// The answer's line in the list that Exim searches. `quoted` is what `extract` undoes.
pub fn responder_line(address: &str, r: &Responder, body: &str, remember: &str) -> String {
    let from = match r.from.as_str() {
        "" => address.to_owned(),
        name => format!("{} <{address}>", header(name).unwrap_or_else(|| quoted(name))),
    };
    let subject = header(&r.subject).unwrap_or_else(|| r.subject.clone());
    let stop = if r.stop == 0 { i64::MAX } else { r.stop };
    let once = if r.interval == 0 { "" } else { remember };
    let (every, kind) = (r.interval.max(1), if r.html { "text/html" } else { "text/plain" });
    format!(
        "{address}: start={} stop={stop} every={every} once=\"{once}\" type={kind} body={body} from={} subject={}\n",
        r.start,
        quoted(&from),
        quoted(&subject)
    )
}

/// The body as Exim expands it. The tags are from the public documentation.
pub fn responder_body(address: &str, body: &str) -> String {
    let safe = body.replace('\\', "\\\\").replace('$', "\\$");
    let text = safe.replace("%subject%", "$h_subject:").replace("%from%", "$h_from:").replace("%email%", address);
    if text.ends_with('\n') { text } else { text + "\n" }
}

// ---- spam ----

/// The settings that an account may give to SpamAssassin. Others could load
/// code, read files or slow the filter down for everybody.
pub fn preference(name: &str, values: &[String]) -> Checked<Vec<String>> {
    let number = |text: &str, low: f64, high: f64| text.parse::<f64>().ok().filter(|n| (low..=high).contains(n));
    let pattern = |v: &str| {
        // An address, or a pattern like *@example.com.
        (1..=254).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"@._+*?=&~-".contains(&c))
    };
    if values.len() > 1000 {
        return Err("There are too many values.".into());
    }
    let good = |v: &String| match name {
        "required_score" => values.len() == 1 && number(v, 0.1, 999.0).is_some(),
        // Tests with a low score are turned down, not off, by what is published: above 0 and below 1000.
        "score" => v.split_once(' ').is_some_and(|(test, score)| {
            (1..=100).contains(&test.len())
                && test.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && number(score.trim(), -999.0, 999.0).is_some()
        }),
        "whitelist_from" | "blacklist_from" | "whitelist_to" | "blacklist_to" | "whitelist_auth" => pattern(v),
        "ok_locales" => ["all", "en", "ja", "ko", "ru", "th", "zh"].contains(&v.as_str()),
        _ => false,
    };
    const NAMES: &[&str] = &[
        "required_score",
        "score",
        "whitelist_from",
        "blacklist_from",
        "whitelist_to",
        "blacklist_to",
        "whitelist_auth",
        "ok_locales",
    ];
    if !NAMES.contains(&name) {
        return Err(format!("The spam setting “{}” cannot be changed here.", name.escape_debug()));
    }
    match values.iter().find(|v| !good(v)) {
        Some(bad) => Err(format!("“{}” is not a valid value for “{name}”.", bad.escape_debug())),
        None => Ok(values.to_vec()),
    }
}

/// What a search for messages may contain. It becomes arguments of `doveadm`.
pub fn query(text: &str) -> Checked<Vec<String>> {
    let words: Vec<String> = text.split_whitespace().map(Into::into).collect();
    let good = !words.is_empty()
        && text.len() <= 500
        && words.iter().all(|w| !w.starts_with('-') && !w.contains(char::is_control));
    if good { Ok(words) } else { Err("The search for messages is not valid.".into()) }
}

/// A hash that both Dovecot and other servers understand.
pub fn password_hash(text: &str) -> Checked<()> {
    let good = ["$5$", "$6$", "$y$"].iter().any(|p| text.starts_with(p))
        && (20..=250).contains(&text.len())
        && text.bytes().all(|c| c.is_ascii_alphanumeric() || b"$./=,".contains(&c));
    if good { Ok(()) } else { Err("The password hash is not of a supported kind.".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_cannot_mean_anything_else_to_exim() {
        assert_eq!(address("Bob.X+y@Example.COM").unwrap(), "Bob.X+y@example.com");
        for bad in [
            "",
            "bob",
            "@a.com",
            "a@",
            "a@b",
            "a b@c.com",
            "a,b@c.com",
            "|x@c.com",
            "/x@c.com",
            ":fail:@c.com",
            "\"x\"@c.com",
            "a@c.com, d@e.com",
            "a@c.com\n",
            "$x@c.com",
            "a%b@c.com",
            "-x@c.com",
            "a@b@c.com",
            "(x)@c.com",
            "x{y}@c.com",
            "a\\b@c.com",
            ".a/../b@c.com",
        ] {
            assert!(address(bad).is_err(), "{bad:?}");
        }
        for bad in
            ["", "..", "a..b", ".a", "a.", "-a", "a/b", "a+b", "a b", "a:b", "ä", "cpanel", "CPANEL", "a\nb", "*"]
        {
            assert!(local_part(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn programs_stay_in_the_home_directory() {
        let home = "/home/bob";
        assert_eq!(pipe("in.pl a b", home).unwrap(), "|/home/bob/in.pl a b");
        assert_eq!(pipe("|/home/bob/bin/in.pl", home).unwrap(), "|/home/bob/bin/in.pl");
        for bad in [
            "",
            "/bin/sh",
            "../eve/x",
            "/home/bobby/x",
            "/home/bob/../eve/x",
            "a/./b",
            "x $home",
            "x ${run{id}}",
            "x \"y\"",
            "x a,b",
            "x\nb",
            "x `id`",
            "x;id",
            "$home",
            "x > y",
            "/home/bob",
        ] {
            assert!(pipe(bad, home).is_err(), "{bad:?}");
        }
    }

    fn one(part: &str, operator: &str, value: &str, action: Action) -> Filter {
        let rule = Rule { part: part.into(), operator: operator.into(), value: value.into(), and: true };
        Filter { name: "f".into(), enabled: true, rules: vec![rule], actions: vec![action] }
    }

    #[test]
    fn filter_values_mean_themselves() {
        let f = one("$header_subject:", "contains", "a\" then pipe \"/bin/id\" $x \\", Action::Finish);
        let text = filter_text(&[filter(f, "bob", "/home/bob").unwrap()], "bob", "h.example");
        assert!(text.contains(r#""a\" then pipe \"/bin/id\" \\$x \\\\""#), "{text}");
        let f = one("$H_x-Spam-Score:", "is above", "50", Action::Save("$home/mail/.Spam".into()));
        let text = filter_text(&[filter(f, "bob", "/home/bob").unwrap()], "bob", "h.example");
        assert!(text.contains(r#"{\\N^\\s*(-?\\d{1,9})\\N}{$1}{0}}" is above 50"#), "{text}");
        assert!(text.contains("save \"/home/bob/mail/.Spam/\" 0600"), "{text}");
        for (part, operator, value, action) in [
            ("$tls_privatekey", "is", "x", Action::Finish),
            ("${readfile{/etc/shadow}}", "is", "x", Action::Finish),
            ("$header_from:", "is\" then", "x", Action::Finish),
            ("$header_from:", "is", "x\nfinish", Action::Finish),
            ("$header_from:", "is above", "x", Action::Finish),
            ("$header_from:", "is", "x", Action::Save("/etc/x".into())),
            ("$header_from:", "is", "x", Action::Save("/home/bob/.ssh/authorized_keys".into())),
            ("$header_from:", "is", "x", Action::Save("/home/bob/mailx".into())),
            ("$header_from:", "is", "x", Action::Save("/home/bob/mail/../x".into())),
            ("$header_from:", "is", "x", Action::Deliver("eve".into())),
            ("$header_from:", "is", "x", Action::Pipe("/bin/sh".into())),
        ] {
            let f = one(part, operator, value, action);
            assert!(filter(f.clone(), "bob", "/home/bob").is_err(), "{f:?}");
        }
    }

    #[test]
    fn answers_cannot_run_expressions_or_add_headers() {
        let r = Responder {
            from: "Zoë \"Z\"".into(),
            subject: "Away ${run{/bin/id}}".into(),
            body: "Hi %from%, ${readfile{/etc/passwd}} \\n".into(),
            html: false,
            interval: 0,
            start: 0,
            stop: 0,
        };
        let r = responder(r, "bob@b.example").unwrap();
        assert_eq!(responder_body("bob@b.example", &r.body), "Hi $h_from:, \\${readfile{/etc/passwd}} \\\\n\n");
        let line = responder_line("bob@b.example", &r, "/b", "/o");
        assert!(line.contains("from=\"=?utf-8?B?") && line.contains("<bob@b.example>\""), "{line}");
        assert!(line.contains("once=\"\"") && line.lines().count() == 1, "{line}");
        let with = |f: fn(&mut Responder)| {
            let mut r = r.clone();
            f(&mut r);
            responder(r, "bob@b.example")
        };
        assert!(with(|r| r.from = "x\nBcc: y@z.example".into()).is_err());
        assert!(with(|r| r.from = "The bank <info@bank.example>".into()).is_err());
        assert!(with(|r| r.subject = "x\r\ny".into()).is_err());
        assert!(with(|r| (r.start, r.stop) = (10, 5)).is_err());
        assert_eq!(with(|r| r.from = "Bob <bob@b.example>".into()).unwrap().from, "Bob");
    }

    #[test]
    fn only_harmless_spam_settings() {
        let set = |n: &str, v: &str| preference(n, &[v.to_owned()]);
        assert!(set("score", "ACT_NOW_CAPS 5.0").is_ok() && set("whitelist_from", "*@example.com").is_ok());
        for (n, v) in [
            ("loadplugin", "Mail::Evil /tmp/x.pm"),
            ("include", "/etc/shadow"),
            ("score", "X 1\nloadplugin y"),
            ("whitelist_from", "a@b.c\nloadplugin x"),
            ("required_score", "abc"),
            ("required_score", "NaN"),
            ("score", "X nan"),
        ] {
            assert!(set(n, v).is_err(), "{n} {v:?}");
        }
    }
}
