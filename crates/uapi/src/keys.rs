//! UAPI `GPG`, keys for encrypted messages and files, and `KnownHosts`, the
//! keys of servers that a customer's programs reach with SSH.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
use chrono::{DateTime, Months, Utc};
use md5::Digest;
use panelkeel_proto::apps::{Op, Reply};
use panelkeel_proto::keyring::{Found, Trust, Work};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const GPG: &[(&str, Handler)] = &[
    ("delete_keypair", |c| {
        call(c, Work::Delete { id: id(c)? })?;
        Ok(Value::Null)
    }),
    ("export_public_key", |c| export(c, false)),
    ("export_secret_key", |c| export(c, true)),
    ("generate_key", generate),
    ("import_key", |c| {
        let key = Secret(c.params.required("key_data")?.into());
        Ok(json!({ "key_id": text(call(c, Work::Import { key })?)? }))
    }),
    ("list_public_keys", |c| list(c, false)),
    ("list_secret_keys", |c| list(c, true)),
];
pub const KNOWN_HOSTS: &[(&str, Handler)] = &[
    ("create", |c| known(c, |host, port| Work::AddHost { host, port, replace: false })),
    ("delete", |c| {
        let (host, port) = server(c)?;
        call(c, Work::ForgetHost { host, port })?;
        Ok(Value::Null)
    }),
    ("update", |c| known(c, |host, port| Work::AddHost { host, port, replace: true })),
    ("verify", verify),
];

fn call(c: &Ctx, work: Work) -> Result<Found, Stop> {
    match c.call(AnyOp::Apps(Op::Keys { account: c.user.into(), work }))? {
        AnyReply::Apps(Reply::Keys(found)) => Ok(found),
        _ => Err(unexpected()),
    }
}

fn text(found: Found) -> Result<String, Stop> {
    match found {
        Found::Text(text) => Ok(text.0),
        _ => Err(unexpected()),
    }
}

fn id(c: &Ctx) -> Result<String, Stop> {
    Ok(c.params.required("key_id")?.into())
}

fn list(c: &Ctx, secret: bool) -> Handled {
    let Found::Keys(all) = call(c, Work::List { secret })? else { return Err(unexpected()) };
    let row = |k: panelkeel_proto::keyring::Key| {
        // Documented as texts for public keys, and as numbers for secret ones.
        let (created, expires) = if secret {
            (json!(k.created), json!(k.expires))
        } else {
            (json!(k.created.to_string()), json!(k.expires.map(|e| e.to_string()).unwrap_or_default()))
        };
        json!({
            "id": k.id, "type": if secret { "sec" } else { "pub" }, "algorithm": k.algorithm, "bits": k.bits,
            "created": created, "expires": expires, "user_id": k.owner,
        })
    };
    Ok(all.into_iter().map(row).collect())
}

fn export(c: &Ctx, secret: bool) -> Handled {
    let passphrase = Secret(c.params.get("passphrase").unwrap_or_default().into());
    Ok(json!({ "key_data": text(call(c, Work::Export { id: id(c)?, secret, passphrase })?)? }))
}

fn generate(c: &Ctx) -> Handled {
    let p = c.params;
    let expires = if p.flag("no_expire")? == Some(true) {
        None
    } else {
        Some(match p.text("expire") {
            Some(at) => at.parse().map_err(|_| "“expire” must be a Unix time.")?,
            None => (Utc::now() + Months::new(12)).timestamp(),
        })
    };
    let bits = match p.text("keysize") {
        Some(bits) => bits.parse().map_err(|_| "“keysize” must be a whole number.")?,
        None => 2048,
    };
    let work = Work::Make {
        name: p.required("name")?.into(),
        email: p.required("email")?.into(),
        comment: p.text("comment").unwrap_or_default().into(),
        passphrase: Secret(p.required("passphrase")?.into()),
        bits,
        expires,
    };
    call(c, work)?;
    if let Some(at) = expires.and_then(|e| DateTime::from_timestamp(e, 0)) {
        c.notes.borrow_mut().push(format!("The key is valid until {}.", at.format("%Y-%m-%d")));
    }
    Ok(Value::Null)
}

// ---- servers ----

fn server(c: &Ctx) -> Result<(String, u16), Stop> {
    let port = match c.params.text("port") {
        Some(port) => port.parse().map_err(|_| "“port” must be a number from 1 to 65535.")?,
        None => 22,
    };
    Ok((c.params.required("host_name")?.into(), port))
}

fn hosts(c: &Ctx, work: Work) -> Result<(Trust, Vec<Value>), Stop> {
    match call(c, work)? {
        Found::Host { trust, lines } => Ok((trust, lines.iter().filter_map(|l| host_row(l)).collect())),
        _ => Err(unexpected()),
    }
}

fn known(c: &Ctx, work: impl Fn(String, u16) -> Work) -> Handled {
    let (host, port) = server(c)?;
    Ok(json!({ "host": hosts(c, work(host, port))?.1 }))
}

fn verify(c: &Ctx) -> Handled {
    let (host, port) = server(c)?;
    let (trust, rows) = hosts(c, Work::CheckHost { host: host.clone(), port })?;
    let (failure, error) = match trust {
        Trust::Known => return Ok(json!({ "status": 1, "host": rows })),
        Trust::New => ("new", format!("The server “{host}” is not known yet.")),
        Trust::Changed => ("changed", format!("The server “{host}” shows other keys than before.")),
    };
    Ok(json!({ "status": 0, "host": rows, "failure_type": failure, "errors": [error] }))
}

/// A line of the file as the documentation shows it. Nothing for a line that is damaged.
fn host_row(line: &str) -> Option<Value> {
    let mut parts = line.split_whitespace();
    let (host, algorithm, body) = (parts.next()?, parts.next()?, parts.next()?);
    let key = BASE64_STANDARD.decode(body).ok()?;
    let hex = |bytes: &[u8], between: &str| bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(between);
    let (md5, sha256) = (md5::Md5::digest(&key), sha2::Sha256::digest(&key));
    Some(json!({
        "host": host, "line": line, "key": format!("{algorithm} {body}"),
        "meta": {
            "algorithm": algorithm, "body": body,
            "md5": hex(&md5, ""), "md5-printable": format!("MD5:{}", hex(&md5, ":")),
            "sha256": hex(&sha256, ""), "sha256-printable": format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode(sha256)),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compared with what `ssh-keygen -l` prints for this key.
    #[test]
    fn fingerprints_are_those_that_programs_show() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let row = host_row(&format!("github.com {key}")).unwrap();
        assert_eq!(row["key"], key);
        assert_eq!(row["meta"]["sha256-printable"], "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
        assert_eq!(row["meta"]["md5-printable"], "MD5:65:96:2d:fc:e8:d5:a9:11:64:0c:0f:ea:00:6e:5b:bd");
        assert!(host_row("github.com").is_none() && host_row("a b !!").is_none());
    }
}
