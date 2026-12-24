//! UAPI `SSL`: certificates and private keys of one account.
//!
//! `friendly_name` and `id` name stored items. Items never come from another account.

use crate::{Ctx, Handled, Handler, Stop};
pub(crate) use more::get_key_type as key_type;
use panelkeel_api::Params;
use panelkeel_proto::ssl::{Bundle, Change, KeyKind, Op, Reply, Subject, Which};
use panelkeel_proto::{Op as Any, Reply as AnyReply, Secret};
use serde_json::{Value, json};

mod dcv;
mod more;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_autossl_excluded_domains", exclude_add),
    ("can_ssl_redirect", more::can_redirect),
    ("check_shared_cert", more::shared_cert),
    ("delete_cert", delete_cert),
    ("delete_csr", delete_csr),
    ("delete_key", delete_key),
    ("delete_ssl", delete_ssl),
    ("disable_mail_sni", more::disable_mail_sni),
    ("enable_mail_sni", more::enable_mail_sni),
    ("fetch_best_for_domain", fetch_best),
    ("fetch_cert_info", more::fetch_cert_info),
    ("fetch_certificates_for_fqdns", more::fetch_certificates),
    ("fetch_key_and_cabundle_for_certificate", more::fetch_for_certificate),
    ("find_certificates_for_key", more::certificates_for_key),
    ("find_csrs_for_key", more::requests_for_key),
    ("generate_cert", more::generate_cert),
    ("generate_csr", generate_csr),
    ("generate_key", generate_key),
    ("get_autossl_excluded_domains", excluded),
    ("get_autossl_problems", problems),
    ("get_autossl_renewal_status", renewal_status),
    ("get_cabundle", more::get_cabundle),
    ("get_cn_name", more::get_cn_name),
    ("install_ssl", install),
    ("installed_host", more::installed_host),
    ("installed_hosts", installed_hosts),
    ("is_autossl_check_in_progress", more::in_progress),
    ("is_mail_sni_supported", more::mail_sni_supported),
    ("is_sni_supported", more::sni_supported),
    ("list_certs", list_certs),
    ("list_csrs", list_csrs),
    ("list_keys", list_keys),
    ("list_ssl_items", more::list_items),
    ("mail_sni_status", more::mail_sni_status),
    ("rebuild_mail_sni_config", more::rebuild_mail_sni),
    ("rebuildssldb", more::rebuild_database),
    ("remove_autossl_excluded_domains", exclude_remove),
    ("set_autossl_excluded_domains", exclude_replace),
    ("set_cert_friendly_name", more::rename_cert),
    ("set_csr_friendly_name", more::rename_csr),
    ("set_default_key_type", more::set_key_type),
    ("set_key_friendly_name", more::rename_key),
    ("set_primary_ssl", more::set_primary),
    ("show_cert", more::show_cert),
    ("show_csr", more::show_csr),
    ("show_key", more::show_key),
    ("start_autossl_check", start_check),
    ("toggle_ssl_redirect_for_domains", more::toggle_redirect),
    ("upload_cert", upload_cert),
    ("upload_key", upload_key),
];
/// Ours, because the documentation has no function for what the screen shows.
pub const DCV: &[(&str, Handler)] = dcv::DCV;
pub const OWN: &[(&str, Handler)] = &[("get_key_type", more::get_key_type)];

const KEY: &[&str] = &[
    "created",
    "ecdsa_curve_name",
    "ecdsa_public",
    "friendly_name",
    "id",
    "key_algorithm",
    "modulus",
    "modulus_length",
];
const REQUEST: &[&str] = &[
    "commonName",
    "created",
    "domains",
    "ecdsa_curve_name",
    "ecdsa_public",
    "friendly_name",
    "id",
    "key_algorithm",
    "modulus",
];
const CERTIFICATE: &[&str] = &[
    "created",
    "domains",
    "ecdsa_curve_name",
    "ecdsa_public",
    "friendly_name",
    "id",
    "is_self_signed",
    "issuer.commonName",
    "issuer.organizationName",
    "issuer_text",
    "key_algorithm",
    "modulus",
    "modulus_length",
    "not_after",
    "not_before",
    "serial",
    "signature_algorithm",
    "subject.commonName",
    "subject_text",
    "validation_type",
];

fn with(fields: &[&'static str], more: &[&'static str]) -> Vec<&'static str> {
    [fields, more].concat()
}

/// The functions document slightly different sets of fields.
fn without(fields: &'static [&'static str], less: &[&str]) -> Vec<&'static str> {
    fields.iter().copied().filter(|f| !less.contains(f)).collect()
}

fn unexpected() -> Stop {
    "The server's account service sent an unexpected answer.".into()
}

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(Any::Ssl(op))? {
        AnyReply::Ssl(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn name(p: &Params) -> String {
    p.text("friendly_name").unwrap_or_default().into()
}

fn which(p: &Params) -> Result<Which, Stop> {
    match (p.text("id"), p.text("friendly_name")) {
        (Some(id), _) => Ok(Which::Id(id.into())),
        (None, Some(name)) => Ok(Which::Name(name.into())),
        _ => Err("Give an “id” or a “friendly_name”.".into()),
    }
}

fn install(c: &Ctx) -> Handled {
    let p = c.params;
    let domain = p.required("domain")?;
    // A certificate goes to one website at a time.
    if p.list("vhost_names").iter().any(|v| !v.eq_ignore_ascii_case(domain)) {
        return Err("“vhost_names” can only name the website of “domain”.".into());
    }
    let op = Op::Install {
        account: Some(c.user.into()),
        domain: domain.into(),
        ip: None,
        certificate: p.required("cert")?.into(),
        key: p.text("key").map(|k| Secret(k.into())),
        chain: p.text("cabundle").unwrap_or_default().into(),
    };
    let Reply::Installed(done) = call(c, op)? else { return Err(unexpected()) };
    let mut message = format!("The certificate is installed on {}.", done.domain);
    for note in &done.notes {
        message += &format!(" {note}");
    }
    // These belong to certificates bought in a store that this panel does not have.
    let store = ["domain_dcv_method", "order_item_id", "originating_certificate_id", "parent_cert_expiry"];
    let ignored: Vec<&str> = store.into_iter().filter(|k| p.text(k).is_some()).collect();
    if !ignored.is_empty() {
        message += &format!(" Not used by this version: {}.", ignored.join(", "));
    }
    Ok(json!({
        "action": if done.replaced { "update" } else { "install" },
        "cert_id": done.certificate_id, "key_id": done.key_id, "domain": done.domain, "ip": done.ip,
        "user": done.user, "extra_certificate_domains": done.extra, "warning_domains": done.uncovered,
        "working_domains": done.covered, "html": message, "message": message, "statusmsg": message,
    }))
}

fn delete_ssl(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.into();
    call(c, Op::Uninstall { account: Some(c.user.into()), domain })?;
    Ok(json!({}))
}

fn installed_hosts(c: &Ctx) -> Handled {
    let Reply::Hosts(all) = call(c, Op::Hosts { account: Some(c.user.into()) })? else { return Err(unexpected()) };
    let mail = more::has_mail(c)? as u8;
    let rows = all.into_iter().map(|h| {
        let mut certificate = h
            .certificate
            .describe(&with(&without(CERTIFICATE, &["created", "friendly_name", "serial"]), &["is_autossl"]));
        let provider = if h.certificate.automatic { "ACME" } else { "" };
        certificate["auto_ssl_provider"] = json!(provider);
        certificate["auto_ssl_provider_display_name"] = json!(provider);
        json!({
            "certificate": certificate, "certificate_text": h.certificate_text, "docroot": h.docroot,
            "domains": h.names, "fqdns": h.names, "ip": h.ip, "servername": h.domain,
            // One shared address.
            "is_primary_on_ip": 0, "mail_sni_status": mail, "needs_sni": 1,
        })
    });
    Ok(rows.collect())
}

fn fetch_best(c: &Ctx) -> Handled {
    let domain = Some(c.params.required("domain")?.into());
    let op = Op::Best { account: Some(c.user.into()), domain, certificate: None };
    let Reply::Bundles(found) = call(c, op)? else { return Err(unexpected()) };
    let Some(b) = found.into_iter().next() else { return Err(unexpected()) };
    Ok(best(b))
}

fn best(b: Bundle) -> Value {
    let key_origin = if b.key.is_some() { b.user.as_str() } else { "" };
    json!({
        "cab": b.chain, "crt": b.certificate, "crt_origin": b.user, "domain": b.domain, "ip": b.ip,
        "key": b.key.as_ref().map_or("", |k| k.0.as_str()), "key_origin": key_origin,
        "searched_users": [b.user], "status": 1, "statusmsg": "ok", "user": b.user,
    })
}

fn certificates(c: &Ctx, op: Op, fields: &[&str]) -> Handled {
    let Reply::Certificates(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all.iter().map(|i| i.describe(fields)).collect())
}

fn list_certs(c: &Ctx) -> Handled {
    let op = Op::Certificates { account: Some(c.user.into()), user: None };
    certificates(c, op, &with(CERTIFICATE, &["domain_is_configured"]))
}

fn upload_cert(c: &Ctx) -> Handled {
    let certificate = c.params.required("crt")?.into();
    let op = Op::AddCertificate { account: c.user.into(), name: name(c.params), certificate };
    certificates(c, op, &without(CERTIFICATE, &["issuer_text", "serial", "subject_text"]))
}

fn delete_cert(c: &Ctx) -> Handled {
    let op = Op::RemoveCertificate { account: c.user.into(), which: which(c.params)? };
    certificates(c, op, CERTIFICATE)
}

fn list_keys(c: &Ctx) -> Handled {
    let Reply::Keys(all) = call(c, Op::Keys { account: c.user.into() })? else { return Err(unexpected()) };
    Ok(all.iter().map(|k| k.describe(KEY)).collect())
}

fn generate_key(c: &Ctx) -> Handled {
    let kind = match (c.params.text("keytype"), c.params.text("keysize")) {
        (Some(_), Some(_)) => return Err("Give “keytype” or “keysize”, not both.".into()),
        // What the account prefers.
        (None | Some("default"), None) => None,
        (None, Some("2048")) => Some(KeyKind::Rsa2048),
        (None, Some("4096")) => Some(KeyKind::Rsa4096),
        (Some(name), None) => Some(KeyKind::from_name(name).ok_or("The key type is not known.")?),
        (None, Some(_)) => return Err("“keysize” must be 2048 or 4096.".into()),
    };
    let op = Op::CreateKey { account: c.user.into(), name: name(c.params), kind };
    let Reply::KeyCreated { info, text } = call(c, op)? else { return Err(unexpected()) };
    let mut out = info.describe(KEY);
    out["text"] = json!(text.0);
    Ok(out)
}

fn upload_key(c: &Ctx) -> Handled {
    // The published request body names the same thing “crt”.
    let key = match (c.params.text("key"), c.params.text("crt")) {
        (Some(key), Some(other)) if key != other => return Err("“key” and “crt” are not the same key.".into()),
        (Some(key), _) | (None, Some(key)) => Secret(key.into()),
        (None, None) => return Err("Give the “key”.".into()),
    };
    let op = Op::AddKey { account: c.user.into(), name: name(c.params), key };
    let Reply::KeyCreated { info, .. } = call(c, op)? else { return Err(unexpected()) };
    Ok(json!([info.describe(KEY)]))
}

fn delete_key(c: &Ctx) -> Handled {
    let op = Op::RemoveKey { account: c.user.into(), which: which(c.params)? };
    let Reply::Keys(gone) = call(c, op)? else { return Err(unexpected()) };
    Ok(gone.iter().map(|k| k.describe(&without(KEY, &["id"]))).collect())
}

fn requests(c: &Ctx, op: Op, fields: &[&str]) -> Result<Vec<Value>, Stop> {
    let Reply::Requests(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all.iter().map(|r| r.describe(fields)).collect())
}

fn list_csrs(c: &Ctx) -> Handled {
    Ok(requests(c, Op::Requests { account: c.user.into() }, REQUEST)?.into())
}

/// Who a request or a certificate is for.
fn subject(c: &Ctx) -> Result<Subject, Stop> {
    let p = c.params;
    let text = |key: &str| p.text(key).unwrap_or_default().to_owned();
    Ok(Subject {
        domains: p.required("domains")?.split(',').map(|d| d.trim().to_owned()).collect(),
        country: p.required("countryName")?.into(),
        state: p.required("stateOrProvinceName")?.into(),
        locality: p.required("localityName")?.into(),
        organization: p.required("organizationName")?.into(),
        unit: text("organizationalUnitName"),
        email: text("emailAddress"),
    })
}

fn generate_csr(c: &Ctx) -> Handled {
    let p = c.params;
    let key_id = p.required("key_id")?.into();
    let op = Op::CreateRequest { account: c.user.into(), name: name(p), key_id, subject: subject(c)? };
    requests(c, op, &with(REQUEST, &["text"]))?.pop().ok_or_else(unexpected)
}

fn delete_csr(c: &Ctx) -> Handled {
    Ok(requests(c, Op::RemoveRequest { account: c.user.into(), which: which(c.params)? }, REQUEST)?.into())
}

/// For the account that calls. Undocumented: how often. Here once an hour.
fn start_check(c: &Ctx) -> Handled {
    call(c, Op::AutoCheck { user: Some(c.user.into()) })?;
    Ok(Value::Null)
}

fn problems(c: &Ctx) -> Handled {
    let op = Op::AutoProblems { user: Some(c.user.into()), domain: None };
    let Reply::Problems(all) = call(c, op)? else { return Err(unexpected()) };
    Ok(all.into_iter().map(|p| json!({ "domain": p.domain, "problem": p.text, "time": p.at })).collect())
}

fn renewal_status(c: &Ctx) -> Handled {
    let op = Op::AutoStatus { user: c.user.into(), domain: c.params.required("domain")?.into() };
    let Reply::Status(s) = call(c, op)? else { return Err(unexpected()) };
    Ok(json!({
        "has_problems": s.problems as u8, "is_active": s.active as u8, "is_excluded": s.excluded as u8,
        "will_renew": s.will_renew as u8,
    }))
}

fn excluded(c: &Ctx) -> Handled {
    let Reply::Domains(all) = call(c, Op::AutoExcluded { user: c.user.into() })? else { return Err(unexpected()) };
    Ok(all.into_iter().map(|d| json!({ "excluded_domain": d })).collect())
}

fn exclude(c: &Ctx, change: Change) -> Handled {
    let domains: Vec<String> = match (c.params.text("domains"), change) {
        (Some(all), _) => all.split(',').map(|d| d.trim().to_owned()).collect(),
        // Documented: without the parameter, no domain is excluded any more.
        (None, Change::Replace) => vec![],
        (None, _) => return Err("Give at least one domain.".into()),
    };
    call(c, Op::AutoExclude { user: c.user.into(), change, domains })?;
    Ok(Value::Null)
}

fn exclude_add(c: &Ctx) -> Handled {
    exclude(c, Change::Add)
}

fn exclude_remove(c: &Ctx) -> Handled {
    exclude(c, Change::Remove)
}

fn exclude_replace(c: &Ctx) -> Handled {
    exclude(c, Change::Replace)
}
