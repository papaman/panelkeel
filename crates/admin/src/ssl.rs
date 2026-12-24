//! Server functions (API 1) for certificates of websites.

use crate::{Ctx, Handled, Handler, data, unexpected};
use panelkeel_api::{Params, object};
use panelkeel_proto::setup::TERMS;
use panelkeel_proto::ssl::{Change, Generated, KeyKind, Op as Ssl, Reply, Subject};
use panelkeel_proto::{Op, Secret, session};
use serde_json::{Value, json};

pub(crate) mod more;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_autossl_user_excluded_domains", exclude_add),
    ("delete_ssl_vhost", delete_vhost),
    ("disable_mail_sni", more::disable_mail_sni),
    ("enable_mail_sni", more::enable_mail_sni),
    ("enqueue_deferred_ssl_installations", more::enqueue),
    ("fetch_ssl_certificates_for_fqdns", more::fetch_certificates),
    ("fetch_ssl_vhosts", vhosts),
    ("fetch_vhost_ssl_components", components),
    ("fetchcrtinfo", more::fetch_info),
    ("fetchsslinfo", fetch),
    ("generatessl", generate),
    ("get_autossl_check_schedule", more::schedule),
    ("get_autossl_log", more::log),
    ("get_autossl_logs_catalog", more::logs),
    ("get_autossl_metadata", more::options),
    ("get_autossl_problems_for_domain", problems_for_domain),
    ("get_autossl_problems_for_user", problems_for_user),
    ("get_autossl_providers", providers),
    ("get_autossl_user_excluded_domains", excluded),
    ("get_best_ssldomain_for_service", more::best_name),
    ("installssl", install),
    ("is_sni_supported", more::sni_supported),
    ("listcrts", list),
    ("mail_sni_status", more::mail_sni_status),
    ("rebuild_mail_sni_config", more::rebuild_mail_sni),
    ("rebuildinstalledssldb", rebuild),
    ("rebuilduserssldb", more::rebuild_users),
    ("remove_autossl_user_excluded_domains", exclude_remove),
    ("reset_autossl_provider", more::reset_provider),
    ("set_autossl_metadata", more::set_options),
    ("set_autossl_metadata_key", more::set_option),
    ("set_autossl_user_excluded_domains", exclude_replace),
    ("start_autossl_check_for_all_users", check_all),
    ("start_autossl_check_for_one_user", check_one),
];
/// Ours, for the screen with everything that is stored.
pub const OWN: &[(&str, Handler)] = &[
    ("panelkeel_delete_ssl_item", more::delete_item),
    ("panelkeel_show_ssl_item", more::show_item),
    ("panelkeel_ssl_items", more::items),
];

fn call(c: &Ctx, op: Ssl) -> Result<Reply, crate::Stop> {
    match c.call(Op::Ssl(op))? {
        panelkeel_proto::Reply::Ssl(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn owned(p: &Params, key: &str) -> Option<String> {
    p.text(key).map(Into::into)
}

fn install(c: &Ctx) -> Handled {
    let p = c.params;
    let op = Ssl::Install {
        account: None,
        domain: p.required("domain")?.into(),
        ip: owned(p, "ip"),
        certificate: p.required("crt")?.into(),
        key: Some(Secret(p.required("key")?.into())),
        chain: p.text("cab").unwrap_or_default().into(),
    };
    let Reply::Installed(done) = call(c, op)? else { return Err(unexpected()) };
    let mut message = format!("The certificate is installed on {}.", done.domain);
    for note in &done.notes {
        message += &format!(" {note}");
    }
    let answer = json!({
        "action": "install", "aliases": done.aliases, "domain": done.domain, "ip": done.ip, "user": done.user,
        "extra_certificate_domains": done.extra, "warning_domains": done.uncovered, "working_domains": done.covered,
        "servername": done.domain, "status": 1, "message": message, "statusmsg": message, "html": message,
    });
    Ok((message.clone(), Some(answer), Some(message)))
}

fn delete_vhost(c: &Ctx) -> Handled {
    let domain = c.params.required("host")?.to_owned();
    let Reply::Uninstalled { host, configuration } = call(c, Ssl::Uninstall { account: None, domain })? else {
        return Err(unexpected());
    };
    data(json!({
        "output": [format!("{} no longer answers over HTTPS.", host.domain)],
        "removed_vhost_data": [{
            "ip_port": [format!("{}:443", host.ip)], "is_ssl": 1, "servername": host.domain,
            // The panel's own site answers first on every address.
            "primary_on_ip_port": "", "vhost_entry": configuration,
        }],
    }))
}

fn vhosts(c: &Ctx) -> Handled {
    let Reply::Hosts(all) = call(c, Ssl::Hosts { account: None })? else { return Err(unexpected()) };
    let mail = more::has_mail(c)? as u8;
    let rows = all.into_iter().map(|h| {
        let mut crt = h.certificate.describe(&[
            "created",
            "domains",
            "ecdsa_curve_name",
            "ecdsa_public",
            "encryption_algorithm",
            "id",
            "is_self_signed",
            "issuer.commonName",
            "issuer.organizationName",
            "issuer_text",
            "modulus",
            "modulus_length",
            "not_after",
            "not_before",
            "public_exponent",
            "signature_algorithm",
            "subject_text",
            "validation_type",
        ]);
        // Documented as an object in this function only.
        crt["subject.commonName"] = json!({ "commonName": h.certificate.common_name() });
        json!({
            "crt": crt, "docroot": h.docroot, "domains": h.names, "ip": h.ip, "servername": h.domain, "user": h.user,
            // One shared IPv4 address.
            "iptype": "shared", "ipv6": h.ipv6.map(crate::ipv6::full).unwrap_or_default(), "is_primary_on_ip": 0, "mail_sni_status": mail, "needs_sni": 1, "type": "main",
        })
    });
    data(json!({ "vhosts": rows.collect::<Vec<_>>() }))
}

fn components(c: &Ctx) -> Handled {
    let Reply::Bundles(all) = call(c, Ssl::HostParts)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|b| {
        // Undocumented: how the identifier of a bundle is made. Ours names the certificate it belongs to.
        let (chain, chain_id) = match b.chain.as_str() {
            "" => (Value::Null, Value::Null),
            text => (json!(text), json!(format!("cab_{}", b.certificate_id))),
        };
        json!({
            "cabundle": chain, "cabundle_id": chain_id, "certificate": b.certificate,
            "certificate_id": b.certificate_id, "key": b.key.map(|k| k.0), "key_id": b.key_id, "servername": b.domain,
        })
    });
    data(json!({ "components": rows.collect::<Vec<_>>() }))
}

fn fetch(c: &Ctx) -> Handled {
    let (domain, certificate) = (owned(c.params, "domain"), owned(c.params, "crtdata"));
    let Reply::Bundles(found) = call(c, Ssl::Best { account: None, domain, certificate })? else {
        return Err(unexpected());
    };
    let Some(b) = found.into_iter().next() else { return Err(unexpected()) };
    let key_origin = if b.key.is_some() { b.user.as_str() } else { "" };
    data(json!({
        "cab": b.chain, "crt": b.certificate, "crt_origin": b.user, "domain": b.domain, "ip": b.ip,
        "key": b.key.as_ref().map_or("", |k| k.0.as_str()), "key_origin": key_origin, "searched_users": [b.user],
        "user": b.user,
    }))
}

fn list(c: &Ctx) -> Handled {
    let registered = c.params.flag("registered")?.unwrap_or(false);
    let Reply::Certificates(all) = call(c, Ssl::Certificates { account: None, user: owned(c.params, "user") })? else {
        return Err(unexpected());
    };
    let rows = all.into_iter().filter(|i| i.installed && !(registered && i.self_signed)).map(|i| {
        i.describe(&[
            "domain",
            "domain_owners",
            "domains",
            "ecdsa_curve_name",
            "friendly_name",
            "id",
            "is_self_signed",
            "issuer.organizationName",
            "key_algorithm",
            "modulus_length",
            "not_after",
            "registered",
            "signature_algorithm",
            "validation_type",
        ])
    });
    data(json!({ "crt": rows.collect::<Vec<_>>() }))
}

fn generate(c: &Ctx) -> Handled {
    let p = c.params;
    let passphrase = p.text("pass").map(|t| Secret(t.into()));
    // The default size is undocumented. Ours is the kind of key that the administrator chose.
    let kind = match p.text("keysize") {
        None => None,
        Some("2048") => Some(KeyKind::Rsa2048),
        Some("4096") => Some(KeyKind::Rsa4096),
        Some(_) => return Err("“keysize” must be 2048 or 4096.".into()),
    };
    let text = |key: &str| p.text(key).unwrap_or_default().to_owned();
    let subject = Subject {
        domains: p.required("domains")?.split(',').map(|d| d.trim().to_owned()).collect(),
        country: text("countryName"),
        state: text("stateOrProvinceName"),
        locality: text("localityName"),
        organization: text("organizationName"),
        unit: text("organizationalUnitName"),
        email: text("emailAddress"),
    };
    let certificate = !p.flag("skip_certificate")?.unwrap_or(false);
    let made = call(c, Ssl::Generate { subject, kind, certificate, passphrase })?;
    let Reply::Generated { key, request, certificate, hostname } = made else { return Err(unexpected()) };
    let mut out = Vec::new();
    // Undocumented: what these fields hold without a certificate. Ours are empty.
    let empty = Generated { id: String::new(), path: String::new(), text: Secret(String::new()) };
    for (name, g) in [("key", key), ("csr", request), ("cert", certificate.unwrap_or(empty))] {
        out.extend([
            (name.to_owned(), json!(g.text.0)),
            (format!("{name}_id"), json!(g.id)),
            (format!("{name}file"), json!(g.path)),
        ]);
    }
    let panelkeel_proto::Reply::Session(session::Reply::User(sender)) = c.call(Op::Session(session::Op::WhoAmI))?
    else {
        return Err(unexpected());
    };
    out.extend([("sender".into(), json!(sender)), ("sender_host".into(), json!(hostname))]);
    data(object(out))
}

fn rebuild(c: &Ctx) -> Handled {
    // Documented to succeed without doing anything.
    c.call(Op::Privileges)?;
    data(json!({}))
}

fn providers(c: &Ctx) -> Handled {
    let Reply::Provider(running) = call(c, Ssl::AutoProvider)? else { return Err(unexpected()) };
    // Listed without an account when it is not in use, so that it can be chosen.
    let official = running.as_ref().is_none_or(|p| p.directory.contains(".api.letsencrypt.org/"));
    let row = json!({
        "display_name": if official { "Let's Encrypt" } else { "ACME" },
        "module_name": if official { "LetsEncrypt" } else { "ACME" },
        "enabled": running.is_some() as u8,
        "x_account_id": running.as_ref().map_or("", |p| &p.account),
        "x_terms_of_service": if official { TERMS } else { "" },
        "x_terms_of_service_accepted": running.is_some() as u8,
        "specs": {
            "AVERAGE_DELIVERY_TIME": 60, "DCV_METHODS": ["http"], "DELIVERY_METHOD": "api",
            // Limits that Let's Encrypt publishes. Other authorities have their own.
            "HTTP_DCV_MAX_REDIRECTS": 10, "MAX_DOMAINS_PER_CERTIFICATE": 100,
            "RATE_LIMIT_CERTIFICATES_PER_REGISTERED_DOMAIN_PER_WEEK": 50, "VALIDITY_PERIOD": 7776000,
            "SUPPORTS_ANCESTOR_DCV": 0, "SUPPORTS_WILDCARD": 0,
        },
    });
    data(json!({ "payload": [row] }))
}

fn check(c: &Ctx, user: Option<String>) -> Handled {
    let Reply::Started { pid } = call(c, Ssl::AutoCheck { user })? else { return Err(unexpected()) };
    data(json!({ "pid": pid }))
}

fn check_all(c: &Ctx) -> Handled {
    check(c, None)
}

fn check_one(c: &Ctx) -> Handled {
    check(c, Some(c.params.required("username")?.into()))
}

fn problems(c: &Ctx, user: Option<String>, domain: Option<String>) -> Handled {
    let Reply::Problems(all) = call(c, Ssl::AutoProblems { user, domain })? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|p| json!({ "domain": p.domain, "problem": p.text, "time": p.at, "log": p.log }));
    data(json!({ "problems_by_domain": rows.collect::<Vec<_>>() }))
}

fn problems_for_user(c: &Ctx) -> Handled {
    problems(c, Some(c.params.required("username")?.into()), None)
}

fn problems_for_domain(c: &Ctx) -> Handled {
    problems(c, None, Some(c.params.required("domain")?.into()))
}

fn excluded(c: &Ctx) -> Handled {
    let user = c.params.required("username")?.into();
    let Reply::Domains(all) = call(c, Ssl::AutoExcluded { user })? else { return Err(unexpected()) };
    data(json!({ "payload": all.into_iter().map(|d| json!({ "excluded_domain": d })).collect::<Vec<_>>() }))
}

fn exclude(c: &Ctx, change: Change) -> Handled {
    let domains = c.params.list("domain");
    if domains.is_empty() && change != Change::Replace {
        return Err("Give at least one domain.".into());
    }
    c.done(Op::Ssl(Ssl::AutoExclude { user: c.params.required("username")?.into(), change, domains }), "OK")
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
