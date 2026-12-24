//! API 2 `SSL` and `SSLInfo`. Here a host name stands for the stored item,
//! where UAPI has names and ids.

use super::{Handler, Rows, all, uapi};
use crate::{Ctx, Handled, Stop, unexpected};
use panelkeel_proto::ssl::{Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};

pub const SSL: &[(&str, Handler)] = &[
    ("fetchcabundle", |c| {
        let certificate = c.params.required("crt")?;
        all(ssl(c, "get_cabundle", &[("cert", certificate)]))
    }),
    ("fetchinfo", fetch_info),
    ("gencrt", |c| {
        ssl(c, "generate_cert", &subject(c)?)?;
        Ok(vec![json!({ "output": "The certificate was made. Browsers do not trust it.", "result": 1 })])
    }),
    ("gencsr", |c| {
        ssl(c, "generate_csr", &subject(c)?)?;
        Ok(vec![json!({ "output": "The request was made.", "result": 1 })])
    }),
    ("genkey", |c| {
        let key = ssl(c, "generate_key", &host(c)?)?;
        Ok(vec![json!({ "output": "The key was made.", "result": 1, "key": key["text"] })])
    }),
    ("getcnname", |c| {
        // Web disk is part of the panel's own service here.
        let service = match c.params.required("service")? {
            "dav" => "cpanel",
            other => other,
        };
        all(ssl(c, "get_cn_name", &[("service", service)]))
    }),
    ("installssl", |c| {
        let message = ssl(c, "install_ssl", &[("cert", c.params.required("crt")?)])?;
        // The documentation shows an empty answer for a success, and a field for the text.
        Ok(vec![json!({ "output": message["message"], "result": 1 })])
    }),
    ("listcrts", |c| {
        let row = |i: &Value| {
            let shown = ssl(c, "show_cert", &[("id", i["id"].as_str().unwrap_or_default())])?;
            let end = i["not_after"].as_i64().and_then(|at| chrono::DateTime::from_timestamp(at, 0));
            Ok(json!({
                "expiredate": end.map(|e| e.format("%b %e %H:%M:%S %Y GMT").to_string()),
                "host": i["subject.commonName"], "issuer": i["issuer.commonName"], "ssltxt": shown["text"],
            }))
        };
        all(ssl(c, "list_certs", &[] as &[(&str, &str)]))?.iter().map(row).collect()
    }),
    ("listcsrs", |c| hosts(c, "list_csrs", "commonName")),
    ("listkeys", |c| hosts(c, "list_keys", "friendly_name")),
    ("listsslitems", |c| {
        let mut rows = vec![];
        for (kind, function, name) in [
            ("key", "list_keys", "friendly_name"),
            ("csr", "list_csrs", "commonName"),
            ("crt", "list_certs", "subject.commonName"),
        ] {
            rows.extend(hosts(c, function, name)?.iter().map(|h| json!({ "type": kind, "host": h["host"] })));
        }
        Ok(rows)
    }),
    ("uploadcrt", |c| {
        let stored = all(ssl(c, "upload_cert", &[] as &[(&str, &str)]))?;
        let name = stored.first().map(|s| s["subject.commonName"].clone());
        Ok(vec![json!({ "output": name })])
    }),
    ("uploadkey", |c| {
        ssl(c, "upload_key", &host(c)?)?;
        Ok(vec![json!({ "output": c.params.text("host") })])
    }),
];

pub const SSL_INFO: &[(&str, Handler)] = &[("fetchinfo", |c| {
    let mut rows = fetch_info(c)?;
    for row in &mut rows {
        let user = row["user"].clone();
        row["key_origin"] = if row["key"] == "" { json!("") } else { user.clone() };
        (row["crt_origin"], row["searched_users"]) = (user.clone(), json!([user]));
    }
    Ok(rows)
})];

fn ssl(c: &Ctx, function: &str, more: &[(&str, impl AsRef<str>)]) -> Handled {
    let more: Vec<(&str, &str)> = more.iter().map(|(name, value)| (*name, value.as_ref())).collect();
    uapi(c, "SSL", function, &more)
}

fn host<'a>(c: &'a Ctx) -> Result<[(&'static str, &'a str); 1], String> {
    Ok([("friendly_name", c.params.required("host")?)])
}

fn hosts(c: &Ctx, function: &str, name: &str) -> Rows {
    Ok(all(ssl(c, function, &[] as &[(&str, &str)]))?.iter().map(|i| json!({ "host": i[name] })).collect())
}

/// Uses the newest key that has the host's name, as `genkey` and `uploadkey` give it.
fn subject(c: &Ctx) -> Result<Vec<(&'static str, String)>, Stop> {
    let p = c.params;
    let host = p.required("host")?;
    let keys = all(ssl(c, "list_keys", &[] as &[(&str, &str)]))?;
    let key = keys.iter().filter(|k| k["friendly_name"] == host).max_by_key(|k| k["created"].as_i64());
    let key = key.and_then(|k| k["id"].as_str()).ok_or("There is no key for this host. Make one with “genkey”.")?;
    if p.text("password").is_some() {
        // It would be readable in the request, and no authority asks for it any more.
        c.warn("“password” had no effect.");
    }
    let subject = [
        ("domains", host),
        ("friendly_name", host),
        ("key_id", key),
        ("countryName", p.required("country")?),
        ("stateOrProvinceName", p.required("state")?),
        ("localityName", p.required("city")?),
        ("organizationName", p.required("company")?),
        ("organizationalUnitName", p.text("companydivision").unwrap_or_default()),
        ("emailAddress", p.text("email").unwrap_or_default()),
    ];
    Ok(subject.map(|(name, value)| (name, value.to_owned())).into())
}

/// By the domain, or by a certificate.
fn fetch_info(c: &Ctx) -> Rows {
    let text = |name: &str| c.params.text(name).map(str::to_owned);
    let (domain, certificate) = (text("domain"), text("crtdata"));
    if domain.is_none() && certificate.is_none() {
        return Err("Give a “domain” or “crtdata”.".into());
    }
    let op = Op::Best { account: Some(c.user.into()), domain, certificate };
    let AnyReply::Ssl(Reply::Bundles(found)) = c.call(AnyOp::Ssl(op))? else { return Err(unexpected()) };
    let row = |b: panelkeel_proto::ssl::Bundle| {
        json!({
            "domain": b.domain, "ip": b.ip, "user": b.user, "crt": b.certificate, "cab": b.chain,
            "key": b.key.map_or(Value::from(""), |k| json!(k.0)), "status": 1, "statusmsg": "ok",
        })
    };
    Ok(found.into_iter().take(1).map(row).collect())
}
