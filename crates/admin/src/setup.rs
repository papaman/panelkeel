//! Server functions (API 1) for the certificates of the server's own services,
//! and for who issues certificates.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::setup::{Daemon, Op, Reply, Service, TERMS};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("disable_autossl", stop_automatic),
    ("fetch_service_ssl_components", certificates),
    ("install_service_ssl_certificate", install),
    ("reset_service_ssl_certificate", reset),
    ("set_autossl_provider", set_provider),
];

/// The fields that both functions about certificates show.
const FIELDS: &[&str] = &[
    "domains",
    "ecdsa_curve_name",
    "ecdsa_public",
    "is_self_signed",
    "issuer.commonName",
    "issuer.organizationName",
    "issuer_text",
    "key_algorithm",
    "modulus",
    "modulus_length",
    "not_after",
    "not_before",
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Setup(op))? {
        panelkeel_proto::Reply::Setup(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn row(service: &Service, name: &str, fields: &[&str]) -> Value {
    let mut fields = service.info.describe(&[FIELDS, fields].concat());
    if service.info.domains.is_empty() {
        fields["domains"] = json!([]);
    }
    json!({ "certificate": service.certificate, "certificate_info": fields, "service": name })
}

fn certificates(c: &Ctx) -> Handled {
    let Reply::Services(all) = call(c, Op::Certificates)? else { return Err(unexpected()) };
    let mut rows = Vec::new();
    for service in &all {
        let names: &[&str] = match service.daemon {
            Daemon::Panel => &["cpanel"],
            Daemon::Mail => &["dovecot", "exim"],
            Daemon::Ftp => &["ftp"],
        };
        for name in names {
            let mut row = row(service, name, &[]);
            row["key"] = json!(service.key.0);
            row["cabundle"] = json!(Some(&service.chain).filter(|c| !c.is_empty()));
            rows.push(row);
        }
    }
    data(json!({ "services": rows }))
}

/// The service that the caller names, and how people know it.
fn daemon(name: &str) -> Result<(Daemon, &'static str), Stop> {
    match name {
        "cpanel" => Ok((Daemon::Panel, "The panel")),
        "exim" | "dovecot" => Ok((Daemon::Mail, "Mail (Exim and Dovecot share one certificate)")),
        "ftp" => Ok((Daemon::Ftp, "FTP")),
        _ => Err("“service” must be cpanel, dovecot, exim or ftp.".into()),
    }
}

fn install(c: &Ctx) -> Handled {
    let p = c.params;
    let name = p.required("service")?;
    let (daemon, description) = daemon(name)?;
    let op = Op::InstallCertificate {
        daemon,
        certificate: p.required("crt")?.into(),
        key: Secret(p.required("key")?.into()),
        chain: p.text("cabundle").unwrap_or_default().into(),
    };
    let Reply::Services(all) = call(c, op)? else { return Err(unexpected()) };
    let mut row = row(all.first().ok_or_else(unexpected)?, name, &["signature_algorithm", "validation_type"]);
    row["service_description"] = json!(description);
    let reason = format!("The certificate is installed. Used by: {description}.");
    Ok((reason, Some(row), None))
}

fn reset(c: &Ctx) -> Handled {
    let name = c.params.required("service")?;
    let (daemon, description) = daemon(name)?;
    let Reply::Services(all) = call(c, Op::ResetCertificate { daemon })? else { return Err(unexpected()) };
    let row = row(all.first().ok_or_else(unexpected)?, name, &[]);
    Ok((format!("A new self-signed certificate is installed. Used by: {description}."), Some(row), None))
}

fn set_provider(c: &Ctx) -> Handled {
    let p = c.params;
    if p.required("provider")? != "LetsEncrypt" {
        return Err("The only provider is LetsEncrypt.".into());
    }
    // Undocumented which values count. This takes a yes, or the address that the list of providers gives.
    if !matches!(p.text("x_terms_of_service_accepted"), Some("1" | TERMS)) {
        return Err(format!(
            "Let's Encrypt needs your consent. Read its terms at {TERMS}, then send x_terms_of_service_accepted=1."
        )
        .into());
    }
    let ignored: Vec<&str> =
        p.pairs().map(|(n, _)| n).filter(|n| n.starts_with("x_") && *n != "x_terms_of_service_accepted").collect();
    let Reply::Notes(mut notes) = call(c, Op::UseLetsEncrypt)? else { return Err(unexpected()) };
    if !ignored.is_empty() {
        notes.push(format!("These parameters had no effect: {}.", ignored.join(", ")));
    }
    notes.insert(0, "Certificates now come from Let's Encrypt.".into());
    Ok((notes.join(" "), None, None))
}

fn stop_automatic(c: &Ctx) -> Handled {
    call(c, Op::StopAutomatic)?;
    Ok(("Automatic certificates are off. Those that are installed stay until they expire.".into(), None, None))
}
