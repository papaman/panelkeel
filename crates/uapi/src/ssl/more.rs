//! Stored keys, requests and certificates in detail, certificates of the mail servers, and redirects to https.

use super::*;
use crate::domains::{self, https_only};
use panelkeel_proto::domains::{Op as Domains, Redirect, Www};
use panelkeel_proto::ssl::{Find, Item, ServiceKind, Shown};

/// What `show_cert`, `show_csr` and `show_key` document of a certificate, a request and a key.
const SHOWN: &[&str] = &[
    "domains",
    "ecdsa_curve_name",
    "ecdsa_public",
    "friendly_name",
    "id",
    "is_self_signed",
    "key_algorithm",
    "modulus",
    "not_after",
    "not_before",
    "signature_algorithm",
    "validation_type",
];
const NAMES: &[&str] =
    &["commonName", "countryName", "emailAddress", "localityName", "organizationName", "stateOrProvinceName"];

/// The parts of a name. Those that it does not have are empty.
fn parts(name: &[(String, String)], wanted: &[&str]) -> Value {
    let value = |w: &str| name.iter().find(|(k, _)| k == w).map_or("", |(_, v)| v);
    panelkeel_api::object(wanted.iter().map(|w| (w.to_string(), json!(value(w)))))
}

fn show(c: &Ctx, find: Find, explain: bool) -> Result<Vec<Shown>, Stop> {
    let op = Op::Show { account: Some(c.user.into()), user: None, find, explain };
    let Reply::Shown(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all)
}

fn show_one(c: &Ctx, explain: bool) -> Result<Shown, Stop> {
    show(c, Find::Which(which(c.params)?), explain)?.pop().ok_or_else(unexpected)
}

fn text(key: &Option<Secret>) -> &str {
    key.as_ref().map_or("", |k| k.0.as_str())
}

pub fn fetch_cert_info(c: &Ctx) -> Handled {
    let s = show_one(c, false)?;
    Ok(json!({
        "cabundle": s.chain, "certificate": s.text, "is_self_signed": s.info.self_signed as u8, "key": text(&s.key),
        "subject.commonName_ip": s.ip,
    }))
}

pub fn fetch_certificates(c: &Ctx) -> Handled {
    let domains = c.params.required("domains")?.split(',').map(|d| d.trim().to_owned()).collect();
    let all = show(c, Find::Domains(domains), false)?;
    let rows = all.iter().map(|s| {
        let mut row = s.info.describe(&with(CERTIFICATE, &["domain_is_configured"]));
        row["cab"] = json!(s.chain);
        row["crt"] = json!(s.text);
        row["key"] = json!(text(&s.key));
        // Undocumented: what this holds for a good certificate.
        row["verify_error"] = json!(s.problem.as_deref().unwrap_or_default());
        row
    });
    Ok(rows.collect())
}

pub fn fetch_for_certificate(c: &Ctx) -> Handled {
    let certificate = c.params.required("certificate")?.to_owned();
    let op = Op::Best { account: Some(c.user.into()), domain: None, certificate: Some(certificate.clone()) };
    let Reply::Bundles(mut found) = call(c, op)? else { return Err(unexpected()) };
    let mut b = found.pop().ok_or_else(unexpected)?;
    if b.chain.is_empty() {
        (_, b.chain, _) = chain(c, certificate)?;
    }
    Ok(best(b))
}

/// The name of the issuer, the certificates of the authorities, and the domain.
fn chain(c: &Ctx, certificate: String) -> Result<(String, String, String), Stop> {
    let Reply::Chain { name, chain, domain } = call(c, Op::Chain { account: c.user.into(), certificate })? else {
        return Err(unexpected());
    };
    Ok((name, chain, domain))
}

pub fn get_cabundle(c: &Ctx) -> Handled {
    let (name, chain, domain) = chain(c, c.params.required("cert")?.into())?;
    if chain.is_empty() {
        return Err("The server does not know the certificates of the authority that signed this one.".into());
    }
    Ok(json!({ "bundle": name, "cab": chain, "domain": domain }))
}

fn stored_certificates(c: &Ctx) -> Result<Vec<panelkeel_proto::ssl::CertificateInfo>, Stop> {
    let op = Op::Certificates { account: Some(c.user.into()), user: None };
    let Reply::Certificates(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all)
}

fn stored_requests(c: &Ctx) -> Result<Vec<panelkeel_proto::ssl::RequestInfo>, Stop> {
    let Reply::Requests(all) = call(c, Op::Requests { account: c.user.into() })? else { return Err(unexpected()) };
    Ok(all)
}

fn stored_keys(c: &Ctx) -> Result<Vec<panelkeel_proto::ssl::KeyInfo>, Stop> {
    let Reply::Keys(all) = call(c, Op::Keys { account: c.user.into() })? else { return Err(unexpected()) };
    Ok(all)
}

fn wanted_key(c: &Ctx) -> Result<panelkeel_proto::ssl::PublicKey, Stop> {
    let which = which(c.params)?;
    let mut fits = stored_keys(c)?.into_iter().filter(|k| match &which {
        Which::Id(id) => k.id == *id,
        Which::Name(name) => k.name == *name,
    });
    match (fits.next(), fits.next()) {
        (Some(k), None) => Ok(k.key),
        (None, _) => Err("The account has no such key.".into()),
        _ => Err("More than one key has this name. Use its “id”.".into()),
    }
}

pub fn certificates_for_key(c: &Ctx) -> Handled {
    let key = wanted_key(c)?;
    let fields = without(CERTIFICATE, &["serial"]);
    Ok(stored_certificates(c)?.iter().filter(|i| i.key == key).map(|i| i.describe(&fields)).collect())
}

pub fn requests_for_key(c: &Ctx) -> Handled {
    let key = wanted_key(c)?;
    Ok(stored_requests(c)?.iter().filter(|r| r.key == key).map(|r| r.describe(REQUEST)).collect())
}

pub fn generate_cert(c: &Ctx) -> Handled {
    let key_id = c.params.required("key_id")?.into();
    let op = Op::SelfSign { account: c.user.into(), name: name(c.params), key_id, subject: subject(c)? };
    let Reply::Shown(mut all) = call(c, op)? else { return Err(unexpected()) };
    let s = all.pop().ok_or_else(unexpected)?;
    let mut out = s.info.describe(&without(CERTIFICATE, &["issuer_text", "subject_text"]));
    out["text"] = json!(s.text);
    Ok(out)
}

/// The names of the kinds are separated by commas, or by bars. Undocumented: which.
fn names(value: &str) -> impl Iterator<Item = &str> {
    value.split([',', '|', ' ']).map(str::trim).filter(|n| !n.is_empty())
}

pub fn list_items(c: &Ctx) -> Handled {
    let mut kinds = vec![];
    for name in names(c.params.text("item").unwrap_or("key")) {
        kinds.push(Item::from_name(name).ok_or("“item” must be key, csr or crt.")?);
    }
    let domains: Vec<String> = names(c.params.text("domains").unwrap_or_default()).map(str::to_lowercase).collect();
    let (certificates, requests) = (stored_certificates(c)?, stored_requests(c)?);
    let mut rows = vec![];
    let mut add = |kind: Item, id: &str, all: Vec<&String>| {
        let host = if domains.is_empty() {
            // Undocumented: a key that nothing uses has no host.
            Some(all.first().map_or("", |d| d.as_str()))
        } else {
            all.iter().find(|d| domains.contains(d)).map(|d| d.as_str())
        };
        if let Some(host) = host {
            rows.push(json!({ "host": host, "id": id, "type": kind.name() }));
        }
    };
    for kind in kinds {
        match kind {
            Item::Key => {
                for k in stored_keys(c)? {
                    let signed = certificates.iter().filter(|i| i.key == k.key).flat_map(|i| &i.domains);
                    let asked = requests.iter().filter(|r| r.key == k.key).flat_map(|r| &r.domains);
                    add(kind, &k.id, signed.chain(asked).collect());
                }
            }
            Item::Request => requests.iter().for_each(|r| add(kind, &r.id, r.domains.iter().collect())),
            Item::Certificate => certificates.iter().for_each(|i| add(kind, &i.id, i.domains.iter().collect())),
        }
    }
    Ok(rows.into())
}

pub fn show_cert(c: &Ctx) -> Handled {
    let s = show_one(c, true)?;
    let mut details = s.info.describe(SHOWN);
    details["issuer"] = parts(&s.info.issuer, NAMES);
    details["subject"] = parts(&s.info.subject, NAMES);
    Ok(json!({ "cert": s.text, "details": details, "text": s.explained }))
}

pub fn show_csr(c: &Ctx) -> Handled {
    let op = Op::ShowRequest { account: c.user.into(), which: which(c.params)? };
    let Reply::RequestShown { info, subject, explained } = call(c, op)? else { return Err(unexpected()) };
    let mut details = parts(&subject, &with(NAMES, &["organizationalUnitName"]));
    let more = info.describe(&["created", "domains", "friendly_name", "id", "key_algorithm", "modulus"]);
    if let (Value::Object(details), Value::Object(more)) = (&mut details, more) {
        details.extend(more);
    }
    Ok(json!({ "csr": info.text, "details": details, "text": explained }))
}

pub fn show_key(c: &Ctx) -> Handled {
    let op = Op::ShowKey { account: c.user.into(), which: which(c.params)? };
    let Reply::KeyShown { info, text, explained } = call(c, op)? else { return Err(unexpected()) };
    let mut details = info.describe(KEY);
    details["key"] = json!(text.0);
    Ok(json!({ "details": details, "text": explained.0 }))
}

fn rename(c: &Ctx, item: Item) -> Handled {
    let name = c.params.required("new_friendly_name")?.into();
    call(c, Op::Rename { account: c.user.into(), item, which: which(c.params)?, name })?;
    Ok(json!({}))
}

pub fn rename_cert(c: &Ctx) -> Handled {
    rename(c, Item::Certificate)
}

pub fn rename_csr(c: &Ctx) -> Handled {
    rename(c, Item::Request)
}

pub fn rename_key(c: &Ctx) -> Handled {
    rename(c, Item::Key)
}

pub fn set_key_type(c: &Ctx) -> Handled {
    let kind = match c.params.required("type")? {
        "system" => None,
        name => {
            let known = || format!("“type” must be system or one of: {}.", KeyKind::NAMES.join(", "));
            Some(KeyKind::from_name(name).ok_or_else(known)?)
        }
    };
    call(c, Op::SetKeyType { account: c.user.into(), kind })?;
    Ok(Value::Null)
}

/// Ours, for the screen: the functions of the documentation only set it.
pub fn get_key_type(c: &Ctx) -> Handled {
    let Reply::KeyType { own, server } = call(c, Op::KeyType { account: c.user.into() })? else {
        return Err(unexpected());
    };
    Ok(json!({ "type": own.map_or("system", KeyKind::name), "system": server.name() }))
}

pub fn rebuild_database(c: &Ctx) -> Handled {
    // The panel reads the certificates themselves each time, so no list of them can be out of date.
    stored_keys(c)?;
    Ok(Value::Null)
}

pub fn in_progress(c: &Ctx) -> Handled {
    let Reply::Flag(busy) = call(c, Op::AutoProgress { user: c.user.into() })? else { return Err(unexpected()) };
    Ok(json!(busy as u8))
}

/// All customers share the server's addresses, so names decide which certificate is shown.
pub fn sni_supported(c: &Ctx) -> Handled {
    domains::account(c)?;
    Ok(json!(1))
}

/// No account has an address of its own, so none has this.
pub fn shared_cert(c: &Ctx) -> Handled {
    domains::account(c)?;
    Ok(json!(0))
}

const NO_ADDRESS: &str = "The account has no IP address of its own, which this function is about. “installed_hosts” \
                          shows the certificates of all websites.";

pub fn installed_host(c: &Ctx) -> Handled {
    domains::account(c)?;
    Err(NO_ADDRESS.into())
}

pub fn set_primary(c: &Ctx) -> Handled {
    c.params.required("servername")?;
    installed_host(c)
}

/// Documented: whether the feature is on. The broker refuses everybody without it.
pub fn mail_sni_supported(c: &Ctx) -> Handled {
    let on = crate::features::settings(c)?.get("sslinstall") == Some(&true);
    Ok(json!(on as u8))
}

pub(super) fn has_mail(c: &Ctx) -> Result<bool, Stop> {
    let op = Op::ServiceName { account: Some(c.user.into()), service: ServiceKind::Mail, domain: None };
    match call(c, op) {
        Ok(_) => Ok(true),
        Err(Stop::Message(_)) => Ok(false),
        Err(other) => Err(other),
    }
}

fn foreign(c: &Ctx, domains: Vec<String>) -> Result<std::collections::BTreeSet<String>, Stop> {
    let Reply::Domains(all) = call(c, Op::Foreign { account: Some(c.user.into()), domains })? else {
        return Err(unexpected());
    };
    Ok(all)
}

pub fn mail_sni_status(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.to_owned();
    if !foreign(c, vec![domain])?.is_empty() {
        return Err("The account has no such domain.".into());
    }
    Ok(json!({ "enabled": has_mail(c)? as u8 }))
}

/// The part that both have in common: the domains that are not the account's.
fn switch(c: &Ctx, reason: Option<&str>) -> Handled {
    let domains: Vec<String> = names(c.params.required("domains")?).map(str::to_lowercase).collect();
    let mut failed: serde_json::Map<String, Value> =
        foreign(c, domains.clone())?.into_iter().map(|d| (d, json!("The account has no such domain."))).collect();
    if let Some(reason) = reason {
        for d in domains {
            failed.entry(d).or_insert(json!(reason));
        }
    }
    Ok(json!({ "failed_domains": failed, "updated_domains": {} }))
}

/// Documented: this succeeds with a warning, because it is always on.
pub fn enable_mail_sni(c: &Ctx) -> Handled {
    c.warn("The mail servers always use the certificates of the domains. Nothing was changed.");
    switch(c, None)
}

/// Documented: this always fails.
pub fn disable_mail_sni(c: &Ctx) -> Handled {
    c.warn("The mail servers always use the certificates of the domains. This cannot be switched off.");
    switch(c, Some("This cannot be switched off."))
}

pub fn rebuild_mail_sni(c: &Ctx) -> Handled {
    let reload = c.params.flag("reload_dovecot")?.unwrap_or(true);
    call(c, Op::RebuildMail { account: Some(c.user.into()), reload })?;
    Ok(json!({ "success": 1 }))
}

pub fn get_cn_name(c: &Ctx) -> Handled {
    let service = match c.params.required("service")? {
        "cpanel" => ServiceKind::Panel,
        "imap" | "pop3" | "smtp" => ServiceKind::Mail,
        _ => return Err("“service” must be cpanel, imap, pop3 or smtp.".into()),
    };
    let given = c.params.required("domain")?;
    let mut domain = match given.rsplit_once('@') {
        Some((_, domain)) => domain.to_lowercase(),
        None if given == c.user => {
            let a = domains::account(c)?;
            a.websites.first().ok_or_else(unexpected)?.domain.clone()
        }
        None => given.to_lowercase(),
    };
    if c.params.flag("add_mail_subdomain")? == Some(true) {
        domain = format!("mail.{domain}");
    }
    if !foreign(c, vec![domain.clone()])?.is_empty() {
        return Err("The account has no such domain.".into());
    }
    let op = Op::ServiceName { account: Some(c.user.into()), service, domain: Some(domain) };
    let Reply::Match(m) = call(c, op)? else { return Err(unexpected()) };
    Ok(m.describe())
}

/// Undocumented: for which domains. Here for at least one, because each is asked about later by itself.
pub fn can_redirect(c: &Ctx) -> Handled {
    Ok(json!(domains::account(c)?.websites.iter().any(|w| w.trusted) as u8))
}

pub fn toggle_redirect(c: &Ctx) -> Handled {
    let a = domains::account(c)?;
    let on = c.params.flag("state")?.ok_or("Give “state”.")?;
    let wanted: Vec<String> = names(c.params.required("domains")?).map(str::to_lowercase).collect();
    let all = a.domains();
    // Everything is checked before anything changes.
    for d in &wanted {
        let Some((kind, _, w)) = all.iter().find(|(_, name, _)| name == d) else {
            return Err(format!("The account has no domain “{d}”.").into());
        };
        if *kind == panelkeel_proto::domains::Kind::Addon && !wanted.contains(&w.domain) {
            return Err(format!("“{d}” shows the website of {0}. Give {0} too.", w.domain).into());
        }
        if !on || https_only(&a, d) {
            continue;
        }
        if !w.trusted {
            return Err(format!("“{d}” has no certificate that browsers accept for every name of the website.").into());
        }
        if a.redirects.iter().any(|r| r.domain == *d && r.path == "/") {
            return Err(format!("“{d}” already leads to another address. Delete that redirect first.").into());
        }
    }
    for d in wanted.iter().filter(|d| https_only(&a, d) != on) {
        let account = c.user.to_owned();
        let op = if on {
            let redirect = Redirect {
                domain: d.clone(),
                www: Www::Both,
                path: "/".into(),
                target: format!("https://{d}"),
                wildcard: true,
                permanent: true,
            };
            Domains::AddRedirect { account, redirect }
        } else {
            Domains::RemoveRedirect { account, domain: d.clone(), path: "/".into() }
        };
        domains::change(c, op)?;
    }
    Ok(json!(wanted))
}
