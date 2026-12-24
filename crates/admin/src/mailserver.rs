//! The mail server's own settings, and whom it keeps away.

use crate::{Ctx, Handled, Handler, Stop, data, mail, server, unexpected};
use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_proto::mailserver::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};
use std::hash::{DefaultHasher, Hash, Hasher};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("block_incoming_email_from_country", |c| block(c, Blocked::Country, "country_code", true)),
    ("block_incoming_email_from_domain", |c| block(c, Blocked::Domain, "domain", true)),
    ("exim_configuration_check", |c| check(c, true)),
    ("generate_mobileconfig", phone_profile),
    ("list_blocked_incoming_email_countries", |c| data(json!({ "countries": blocks(c)?.0 }))),
    ("list_blocked_incoming_email_domains", |c| data(json!({ "domains": blocks(c)?.1 }))),
    ("remove_in_progress_exim_config_edit", |c| nothing(c, Op::CleanUp)),
    ("save_spamd_config", save_spamd),
    ("unblock_incoming_email_from_country", |c| block(c, Blocked::Country, "country_code", false)),
    ("unblock_incoming_email_from_domain", |c| block(c, Blocked::Domain, "domain", false)),
    ("validate_current_installed_exim_config", |c| check(c, false)),
    ("validate_exim_configuration_syntax", try_text),
    // Ours.
    ("panelkeel_mail_server_options", |c| options(call(c, Op::Options)?)),
    ("panelkeel_mail_server_text", text),
    ("panelkeel_reset_mail_server_options", |c| options(call(c, Op::ResetOptions)?)),
    ("panelkeel_set_mail_server_options", set_options),
    ("panelkeel_spam_service", spam_service),
    ("panelkeel_mail_countries", countries),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::MailServer(op))? {
        AnyReply::MailServer(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn nothing(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

// ---- countries and domains ----

fn block(c: &Ctx, what: Blocked, name: &str, on: bool) -> Handled {
    let names = c.params.list(name);
    if names.is_empty() {
        c.params.required(name)?;
    }
    match call(c, Op::Block { what, names, on })? {
        Reply::Updated(updated) => data(json!({ "updated": updated as u8 })),
        _ => Err(unexpected()),
    }
}

fn blocks(c: &Ctx) -> Result<(Value, Value), Stop> {
    let Reply::Blocks { countries, domains, .. } = call(c, Op::Blocks)? else { return Err(unexpected()) };
    let rows = |all: Vec<String>, name: &str| all.into_iter().map(|v| json!({ name: v })).collect();
    Ok((rows(countries, "country_code"), rows(domains, "domain")))
}

fn countries(c: &Ctx) -> Handled {
    let Reply::Blocks { countries, known, source, .. } = call(c, Op::Blocks)? else { return Err(unexpected()) };
    data(json!({ "blocked": countries, "known": known, "source": source }))
}

// ---- the configuration ----

fn check(c: &Ctx, repair: bool) -> Handled {
    match call(c, Op::Check { repair })? {
        // Documented for the first function: only if something is wrong.
        Reply::Checked(None) if repair => data(json!({})),
        Reply::Checked(None) => data(json!({ "message": "The mail server's configuration is valid." })),
        Reply::Checked(Some(fault)) => data(json!({ "message": fault.message })),
        _ => Err(unexpected()),
    }
}

/// Documented: the answer is a success also for a broken text, and its data tell.
fn try_text(c: &Ctx) -> Handled {
    if c.params.text("section").is_some() {
        return Err("“section” is not supported. Give the complete configuration as “cfg_text”.".into());
    }
    let text = c.params.text("cfg_text").map(|t| t.replace("\r\n", "\n"));
    let op = match &text {
        Some(text) => Op::Try(text.clone()),
        None => Op::Check { repair: false },
    };
    let Reply::Checked(fault) = call(c, op)? else { return Err(unexpected()) };
    let Some(fault) = fault else {
        let Reply::Abilities { version, options } = call(c, Op::Abilities)? else { return Err(unexpected()) };
        return Ok(("OK".into(), Some(json!({ "exim_caps": abilities(&version, options) })), Some(version)));
    };
    let text = match text {
        Some(text) => text,
        None => match call(c, Op::Text)? {
            Reply::Text { exim, .. } => exim,
            _ => return Err(unexpected()),
        },
    };
    // The documented mark around the line with the mistake.
    let marked: Vec<_> = (1..)
        .zip(text.lines())
        .map(|(n, l)| if Some(n) == fault.line { format!("==>{l}<==") } else { l.to_owned() })
        .collect();
    let marked = marked.join("\n");
    let html = marked.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let answer = json!({
        "broken_cfg_html": format!("<pre>{html}</pre>"), "broken_cfg_text": marked,
        // Undocumented: 0 if the mistake is not in one line.
        "error_line": fault.line.unwrap_or(0), "error_msg": fault.message,
    });
    Ok(("OK".into(), Some(answer), Some(fault.message)))
}

/// The documented names. What this server's Exim or panel cannot do is 0.
fn abilities(version: &str, options: Vec<String>) -> Value {
    let has = |word: &str| version.split_whitespace().any(|w| w.eq_ignore_ascii_case(word)) as u8;
    let directives: Map<_, _> = options.into_iter().map(|name| (name, json!(1))).collect();
    json!({
        "add_header": 1, "archive": 1, "boxtrapper": 1, "content_scanning": has("Content_Scanning"),
        "directives": directives, "dkim": has("DKIM"), "domainkeys": 0, "dovecot": has("dovecot"),
        "exiscan": has("Content_Scanning"), "force_command": 1, "maildir": has("appendfile/maildir/mailstore/mbx"),
        // The program with this name has a follower here, which Exim reaches in another way.
        "mailman": 0,
        "no_forward_outbound_spam": 0, "no_forward_outbound_spam_over_int": 0, "notquit": 1, "passwd": has("passwd"),
        "rewrite_from_all": 0, "rewrite_from_remote": 0, "spf": has("SPF"), "srs": has("SRS"),
    })
}

fn text(c: &Ctx) -> Handled {
    match call(c, Op::Text)? {
        Reply::Text { exim, dovecot } => data(json!({ "exim": exim, "dovecot": dovecot })),
        _ => Err(unexpected()),
    }
}

// ---- options ----

fn options(reply: Reply) -> Handled {
    let Reply::Options { options, password_set } = reply else { return Err(unexpected()) };
    let options: Vec<_> = options.into_iter().map(server::setting).collect();
    data(json!({ "options": options, "relay_password_set": password_set as u8 }))
}

/// Each parameter is an option, and `relay_password` is the password. An empty value counts too.
fn set_options(c: &Ctx) -> Handled {
    let given = |name: &str| !name.starts_with("api.") && name != "relay_password";
    let values = c.params.iter().filter(|(name, _)| given(name)).map(|(k, v)| (k.into(), v.trim().into())).collect();
    let password = c.params.get("relay_password").map(|p| Secret(p.into()));
    options(call(c, Op::SetOptions { values, password })?)
}

// ---- the spam filter's service ----

fn spam_service(c: &Ctx) -> Handled {
    let Reply::SpamFilter(s) = call(c, Op::SpamFilter)? else { return Err(unexpected()) };
    data(json!({
        "maxchildren": s.children, "maxconnperchild": s.connections, "timeoutchild": s.child_timeout,
        "timeouttcp": s.tcp_timeout,
    }))
}

/// Undocumented: what is missing stays as it is.
fn save_spamd(c: &Ctx) -> Handled {
    // Only Exim on this machine asks it. Others could read and slow down the filter.
    if let Some(ips) = c.params.text("allowedips")
        && !ips.split(',').map(str::trim).all(|ip| ip == "127.0.0.1" || ip == "::1")
    {
        return Err("“allowedips” can only be 127.0.0.1: the spam filter works for this server alone.".into());
    }
    if c.params.text("pidfile").is_some_and(|p| p != "/run/spamd.pid" && p != "/var/run/spamd.pid") {
        return Err("“pidfile” can only be /run/spamd.pid, where the system expects it.".into());
    }
    let number = |name: &str| -> Result<Option<u32>, String> {
        let parse = |t: &str| t.trim().parse().map_err(|_| format!("“{name}” must be a whole number."));
        c.params.text(name).map(parse).transpose()
    };
    nothing(
        c,
        Op::SetSpamFilter(SpamFilter {
            children: number("maxchildren")?,
            connections: number("maxconnperchild")?,
            child_timeout: number("timeoutchild")?,
            tcp_timeout: number("timeouttcp")?,
        }),
    )
}

// ---- phones ----

/// A profile that sets up a mailbox on Apple's devices. It is not signed, and they say so.
fn phone_profile(c: &Ctx) -> Handled {
    let ssl = c.params.flag("use_ssl")?.ok_or("The parameter “use_ssl” is required.")?;
    let (account, login) = mail::mailbox(c)?;
    let o = mail::overview(c, &account)?;
    if o.host.is_empty() {
        return Err("This server has no mail server.".into());
    }
    if login.contains('@') && !o.mailboxes.iter().any(|m| m.address == login) {
        return Err("There is no mailbox with this address.".into());
    }
    let wanted: Vec<_> = c.params.text("selected_account_services").unwrap_or("email").split(',').collect();
    if !wanted.iter().any(|w| w.trim() == "email") {
        return Err("This server has no calendars and contacts, only “email”.".into());
    }
    let address = if login.contains('@') { login.clone() } else { format!("{login}@{}", o.host) };
    // The same every time, so that a new profile takes the place of the old one.
    let id = |part: &str| {
        let half = |n: u8| {
            let mut h = DefaultHasher::new();
            (n, part, &address, &o.host).hash(&mut h);
            h.finish()
        };
        let (a, b) = (half(0), half(1));
        format!(
            "{:08X}-{:04X}-4{:03X}-8{:03X}-{:012X}",
            a >> 32,
            a >> 16 & 0xffff,
            a & 0xfff,
            b >> 48 & 0xfff,
            b & 0xffff_ffff_ffff
        )
    };
    let text = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let string = |key: &str, value: &str| format!("<key>{key}</key><string>{}</string>\n", text(value));
    let number = |key: &str, value: u16| format!("<key>{key}</key><integer>{value}</integer>\n");
    let yes = |key: &str| format!("<key>{key}</key><true/>\n");
    // Without TLS from the first byte, the connection is encrypted after a greeting. A password in the open is refused.
    let (imap, smtp) = if ssl { (993, 465) } else { (143, 587) };
    let account = [
        string("PayloadType", "com.apple.mail.managed"),
        string("PayloadIdentifier", &format!("panelkeel.mail.{address}.account")),
        string("PayloadUUID", &id("account")),
        number("PayloadVersion", 1),
        string("PayloadDisplayName", &address),
        string("EmailAccountType", "EmailTypeIMAP"),
        string("EmailAccountDescription", &address),
        string("EmailAddress", &address),
        string("IncomingMailServerAuthentication", "EmailAuthPassword"),
        string("IncomingMailServerHostName", &o.host),
        number("IncomingMailServerPortNumber", imap),
        yes("IncomingMailServerUseSSL"),
        string("IncomingMailServerUsername", &login),
        string("OutgoingMailServerAuthentication", "EmailAuthPassword"),
        string("OutgoingMailServerHostName", &o.host),
        number("OutgoingMailServerPortNumber", smtp),
        yes("OutgoingMailServerUseSSL"),
        string("OutgoingMailServerUsername", &login),
        yes("OutgoingPasswordSameAsIncomingPassword"),
    ];
    let profile = [
        string("PayloadType", "Configuration"),
        string("PayloadIdentifier", &format!("panelkeel.mail.{address}")),
        string("PayloadUUID", &id("profile")),
        number("PayloadVersion", 1),
        string("PayloadDisplayName", &format!("{address}, mail")),
    ];
    let whole = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n{}\
         <key>PayloadContent</key><array><dict>\n{}</dict></array>\n</dict></plist>\n",
        profile.concat(),
        account.concat()
    );
    data(json!({ "payload": STANDARD.encode(whole) }))
}
