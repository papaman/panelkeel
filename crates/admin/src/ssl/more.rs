//! Stored certificates of all accounts, the choices for automatic certificates, their logs, and mail.

use super::*;
use panelkeel_proto::ssl::{Deferred, Find, Item, ServiceKind, Shown, Tone, Which};
use std::collections::BTreeMap;

fn text(key: &Option<Secret>) -> &str {
    key.as_ref().map_or("", |k| k.0.as_str())
}

fn show(c: &Ctx, user: Option<String>, find: Find, explain: bool) -> Result<Vec<Shown>, crate::Stop> {
    let Reply::Shown(all) = call(c, Ssl::Show { account: None, user, find, explain })? else {
        return Err(unexpected());
    };
    Ok(all)
}

pub fn fetch_certificates(c: &Ctx) -> Handled {
    let domains = c.params.required("domains")?.split(',').map(|d| d.trim().to_owned()).collect();
    let rows = show(c, None, Find::Domains(domains), false)?.into_iter().map(|s| {
        let mut row = s.info.describe(&[
            "created",
            "domains",
            "ecdsa_curve_name",
            "ecdsa_public",
            "friendly_name",
            "id",
            "is_self_signed",
            "issuer.commonName",
            "issuer.organizationName",
            "key_algorithm",
            "modulus",
            "modulus_length",
            "not_after",
            "not_before",
            "signature_algorithm",
            "subject.commonName",
            "validation_type",
        ]);
        row["cab"] = json!(s.chain);
        row["crt"] = json!(s.text);
        row["key"] = json!(text(&s.key));
        row["users"] = json!([s.info.user]);
        // Undocumented: what this holds for a good certificate.
        row["verify_error"] = json!(s.problem.unwrap_or_default());
        row
    });
    data(json!({ "payload": rows.collect::<Vec<_>>() }))
}

pub fn fetch_info(c: &Ctx) -> Handled {
    let user = c.params.required("user")?.into();
    let id = c.params.required("id")?.into();
    let s = show(c, Some(user), Find::Which(Which::Id(id)), false)?.pop().ok_or_else(unexpected)?;
    data(json!({
        "cabundle": s.chain, "certificate": s.text, "is_self_signed": s.info.self_signed as u8, "key": text(&s.key),
        "subject.commonName_ip": s.ip,
    }))
}

pub fn enqueue(c: &Ctx) -> Handled {
    let [users, chains, certificates, keys, sites] =
        ["username", "cab", "crt", "key", "vhost_name"].map(|key| c.params.numbered(key));
    let count = users.len();
    if count == 0 || [&chains, &certificates, &keys, &sites].iter().any(|v| v.len() != count) {
        return Err("Give “username”, “cab”, “crt”, “key” and “vhost_name” equally often, at least once.".into());
    }
    let rest = chains.into_iter().zip(certificates).zip(keys).zip(sites);
    let all = users.into_iter().zip(rest).map(|(user, (((chain, certificate), key), site))| Deferred {
        user,
        site,
        certificate,
        key: Secret(key),
        chain,
    });
    call(c, Ssl::Enqueue(all.collect()))?;
    data(json!({}))
}

fn iso(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn schedule(c: &Ctx) -> Handled {
    let Reply::Next(at) = call(c, Ssl::AutoSchedule)? else { return Err(unexpected()) };
    // A program that always runs looks every minute, so there is no entry in a cron table.
    data(json!({ "cron": ["*", "*", "*", "*", "*"], "next_time": iso(at) }))
}

pub fn logs(c: &Ctx) -> Handled {
    let Reply::Logs(all) = call(c, Ssl::AutoLogs)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|l| {
        json!({
            "in_progress": l.in_progress as u8, "provider": l.provider, "start_time": l.start, "username": l.user,
        })
    });
    data(json!({ "payload": rows.collect::<Vec<_>>() }))
}

pub fn log(c: &Ctx) -> Handled {
    let Reply::Log(lines) = call(c, Ssl::AutoLog { start: c.params.required("start_time")?.into() })? else {
        return Err(unexpected());
    };
    let rows = lines.into_iter().map(|l| {
        let kind = match l.tone {
            Tone::Out => "out",
            Tone::Warn => "warn",
            Tone::Success => "success",
            Tone::Failure => "failure",
        };
        json!({
            "contents": l.text, "indent": l.indent, "partial": 0, "pid": l.pid, "timestamp": l.at, "type": kind,
        })
    });
    data(json!({ "payload": rows.collect::<Vec<_>>() }))
}

pub fn options(c: &Ctx) -> Handled {
    let Reply::Options(all) = call(c, Ssl::AutoOptions)? else { return Err(unexpected()) };
    data(json!({ "payload": object(all.into_iter().map(|(k, on)| (k, json!(on as u8)))) }))
}

pub fn set_options(c: &Ctx) -> Handled {
    let bad = || "“metadata_json” must be a JSON object with the values 1 and 0.";
    let given: BTreeMap<String, Value> =
        serde_json::from_str(c.params.required("metadata_json")?).map_err(|_| bad())?;
    let mut values = BTreeMap::new();
    for (key, value) in given {
        let on = match &value {
            Value::Bool(on) => *on,
            _ if value == 1 || value == "1" => true,
            _ if value == 0 || value == "0" => false,
            _ => return Err(bad().into()),
        };
        values.insert(key, on);
    }
    c.done(Op::Ssl(Ssl::SetAutoOptions { values, reset: true }), "OK")
}

pub fn set_option(c: &Ctx) -> Handled {
    let key = c.params.required("key")?.to_owned();
    let on = c.params.flag("value")?.ok_or("Give a “value”.")?;
    c.done(Op::Ssl(Ssl::SetAutoOptions { values: [(key, on)].into(), reset: false }), "OK")
}

pub fn reset_provider(c: &Ctx) -> Handled {
    let op = Ssl::AutoRegister { provider: c.params.required("provider")?.into() };
    let unused: Vec<&str> = c.params.keys().filter(|k| k.starts_with("x_")).collect();
    let mut reason = "The next check, within a minute, registers this server again.".to_owned();
    if !unused.is_empty() {
        // The terms are accepted where the authority is chosen, in the program's own settings.
        reason += &format!(" Not used: {}.", unused.join(", "));
    }
    c.done(Op::Ssl(op), &reason)
}

pub fn best_name(c: &Ctx) -> Handled {
    let service = match c.params.required("service")? {
        "whostmgr" | "cpanel" | "webmail" => ServiceKind::Panel,
        "imap" | "pop3" | "pop" | "smtp" | "dovecot" | "exim" => ServiceKind::Mail,
        // Undocumented: which names there are.
        _ => return Err("“service” must be whostmgr, cpanel, webmail, dovecot, exim, imap, pop3 or smtp.".into()),
    };
    let Reply::Match(m) = call(c, Ssl::ServiceName { account: None, service, domain: None })? else {
        return Err(unexpected());
    };
    data(m.describe())
}

/// All customers share the server's addresses, so names decide which certificate is shown.
pub fn sni_supported(c: &Ctx) -> Handled {
    c.call(Op::Privileges)?;
    data(json!({ "sni": 1 }))
}

pub(super) fn has_mail(c: &Ctx) -> Result<bool, crate::Stop> {
    match call(c, Ssl::ServiceName { account: None, service: ServiceKind::Mail, domain: None }) {
        Ok(_) => Ok(true),
        Err(crate::Stop::Message(_)) => Ok(false),
        Err(other) => Err(other),
    }
}

fn foreign_domains(c: &Ctx, domains: Vec<String>) -> Result<Vec<String>, crate::Stop> {
    match call(c, Ssl::Foreign { account: None, domains })? {
        Reply::Domains(foreign) => Ok(foreign.into_iter().collect()),
        _ => Err(unexpected()),
    }
}

pub fn mail_sni_status(c: &Ctx) -> Handled {
    if let Some(d) = foreign_domains(c, vec![c.params.required("domain")?.into()])?.first() {
        return Err(format!("No account has the domain “{d}”.").into());
    }
    data(json!({ "enabled": has_mail(c)? as u8 }))
}

const ALWAYS: &str = "The mail servers always use the certificates of the domains. Nothing was changed.";

/// Documented: this succeeds with a warning, because it is always on, and only
/// domains of others fail.
pub fn enable_mail_sni(c: &Ctx) -> Handled {
    let domains = c.params.list("domain");
    if domains.is_empty() {
        c.params.required("domain")?;
    }
    let given = domains.len();
    let foreign = foreign_domains(c, domains)?;
    if foreign.len() >= given {
        return Err("None of your accounts has these domains.".into());
    }
    let failed = foreign.into_iter().map(|d| (d, json!("None of your accounts has this domain.")));
    let failed: serde_json::Map<_, _> = failed.collect();
    data(json!({ "failed_domains": failed, "updated_domains": {} }))
}

/// The documented place of the warning.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    if function == "enable_mail_sni" && answer["metadata"]["result"] == 1 {
        answer["metadata"]["warnings"] = json!([ALWAYS]);
    }
}

/// Documented: this always fails.
pub fn disable_mail_sni(c: &Ctx) -> Handled {
    c.call(Op::Privileges)?;
    Err("The mail servers always use the certificates of the domains. This cannot be switched off.".into())
}

pub fn rebuild_mail_sni(c: &Ctx) -> Handled {
    let reload = c.params.flag("reload_dovecot")?.unwrap_or(false);
    let Reply::Files(files) = call(c, Ssl::RebuildMail { account: None, reload })? else { return Err(unexpected()) };
    let mut out = json!({ "success": 1 });
    // Documented: only root sees them.
    if !files.is_empty() {
        out["configs_built"] = json!(files);
    }
    data(out)
}

pub fn rebuild_users(c: &Ctx) -> Handled {
    // The panel reads the certificates themselves each time, so nothing can be out of date.
    let op = Op::Domains(panelkeel_proto::domains::Op::List { account: None });
    let panelkeel_proto::Reply::Domains(panelkeel_proto::domains::Reply::Accounts(all)) = c.call(op)? else {
        return Err(unexpected());
    };
    data(json!({ "records": all.into_iter().map(|a| a.user).collect::<Vec<_>>() }))
}

/// Ours: everything that is stored, for the screen.
pub fn items(c: &Ctx) -> Handled {
    let Reply::Items(all) = call(c, Ssl::Items)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|i| {
        json!({
            "user": i.user, "type": i.item.name(), "id": i.id, "friendly_name": i.name, "domains": i.domains,
            "created": i.created, "not_after": i.not_after.unwrap_or(0), "is_self_signed": i.self_signed as u8,
            "in_use": i.in_use as u8,
        })
    });
    data(json!({ "items": rows.collect::<Vec<_>>() }))
}

fn named(c: &Ctx) -> Result<(String, Item, String), crate::Stop> {
    let item = Item::from_name(c.params.required("type")?).ok_or("“type” must be key, csr or crt.")?;
    Ok((c.params.required("user")?.into(), item, c.params.required("id")?.into()))
}

pub fn show_item(c: &Ctx) -> Handled {
    let (user, item, id) = named(c)?;
    if user == "root" {
        let Reply::Text(text) = call(c, Ssl::ShowGenerated { item, id })? else { return Err(unexpected()) };
        return data(json!({ "text": text.0, "explained": "" }));
    }
    let which = Which::Id(id);
    let (text, explained) = match item {
        Item::Key => {
            let Reply::KeyShown { text, explained, .. } = call(c, Ssl::ShowKey { account: user, which })? else {
                return Err(unexpected());
            };
            (text.0, explained.0)
        }
        Item::Request => {
            let Reply::RequestShown { info, explained, .. } = call(c, Ssl::ShowRequest { account: user, which })?
            else {
                return Err(unexpected());
            };
            (info.text, explained)
        }
        Item::Certificate => {
            let s = show(c, Some(user), Find::Which(which), true)?.pop().ok_or_else(unexpected)?;
            (format!("{}{}", s.text, s.chain), s.explained)
        }
    };
    data(json!({ "text": text, "explained": explained }))
}

pub fn delete_item(c: &Ctx) -> Handled {
    let (account, item, id) = named(c)?;
    let which = Which::Id(id.clone());
    let op = match (account.as_str(), item) {
        ("root", _) => Ssl::RemoveGenerated { item, id },
        (_, Item::Key) => Ssl::RemoveKey { account, which },
        (_, Item::Request) => Ssl::RemoveRequest { account, which },
        (_, Item::Certificate) => Ssl::RemoveCertificate { account, which },
    };
    c.done(Op::Ssl(op), "OK")
}
