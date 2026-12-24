//! `SSH`: the keys in `~/.ssh`, and how to reach the server.

use crate::{Ctx, Handler, Stop, api2, fileman, unexpected};
use panelkeel_proto::files::{Reply as FilesReply, Work as FilesWork, keys::*};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("delkey", |c| Ok(json!([delete(c)?]))),
    ("fetchkey", |c| Ok(json!([fetch(c)?]))),
    ("genkey", |c| {
        let (_, open) = make(c)?;
        // Documented: only for a key without a passphrase.
        Ok(if open { json!({ "warnings": OPEN }) } else { json!({}) })
    }),
    ("get_port", |c| match c.call(AnyOp::SshPort)? {
        AnyReply::SshPort(Some(port)) => Ok(json!({ "port": port })),
        AnyReply::SshPort(None) => Err("This server has no SSH server.".into()),
        _ => Err(unexpected()),
    }),
    ("get_shell", crate::security::get_shell),
    ("listkeys", |c| Ok(list(c)?.into())),
];
pub(crate) const API2: &[(&str, api2::Handler)] = &[
    ("authkey", |c| {
        let on = match c.params.required("action")? {
            "authorize" => true,
            "deauthorize" => false,
            _ => return Err("“action” must be authorize or deauthorize.".into()),
        };
        match work(c, Work::Authorize { name: name(c.params.required("key")?)?, on })? {
            Reply::Done { name } => {
                Ok(vec![json!({ "name": name, "status": if on { "authorized" } else { "deauthorized" } })])
            }
            _ => Err(unexpected()),
        }
    }),
    ("delkey", |c| Ok(vec![delete(c)?])),
    ("fetchkey", |c| Ok(vec![fetch(c)?])),
    ("genkey", make_old),
    ("genkey_legacy", make_old),
    ("importkey", |c| {
        let key = Secret(c.params.required("key")?.into());
        let name = c.params.text("name").map(name).transpose()?;
        match work(c, Work::Import { name, key, passphrase: secret(c, "pass") })? {
            Reply::Done { name } => Ok(vec![json!({ "name": name })]),
            _ => Err(unexpected()),
        }
    }),
    ("listkeys", list),
];

fn make_old(c: &Ctx) -> api2::Rows {
    let (reason, open) = make(c)?;
    let mut row = json!({ "reason": reason, "result": 1 });
    if open {
        row["warnings"] = json!(OPEN);
    }
    Ok(vec![row])
}

const OPEN: &str = "The private key has no passphrase. Whoever gets the file can use it at once.";

fn work(c: &Ctx, work: Work) -> Result<Reply, Stop> {
    match fileman::work(c, FilesWork::Key(work))? {
        FilesReply::Key(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn secret(c: &Ctx, name: &str) -> Option<Secret> {
    c.params.get(name).filter(|p| !p.is_empty()).map(|p| Secret(p.into()))
}

/// Documented: slashes, spaces and “..” are left out. What remains is checked where the files are.
fn name(text: &str) -> Result<String, Stop> {
    let name: String = text.chars().filter(|c| *c != '/' && !c.is_whitespace()).collect();
    let name = name.replace("..", "");
    if name.is_empty() { Err("The name of the key is missing.".into()) } else { Ok(name) }
}

/// The file that `name` and `pub` mean.
fn file(c: &Ctx) -> Result<String, Stop> {
    let name = name(c.params.required("name")?)?;
    let public = c.params.flag("pub")? == Some(true) && !name.ends_with(".pub");
    Ok(if public { format!("{name}.pub") } else { name })
}

fn delete(c: &Ctx) -> Result<Value, Stop> {
    let (file, keep) = (file(c)?, c.params.flag("leave_authorized")?);
    match work(c, Work::Delete { name: file.clone(), keep_access: keep == Some(true) })? {
        Reply::Deleted { path } => Ok(json!({ "keyfile": path, "leave_authorized": keep.map(u8::from), "name": file })),
        _ => Err(unexpected()),
    }
}

fn fetch(c: &Ctx) -> Result<Value, Stop> {
    let name = file(c)?;
    match work(c, Work::Fetch { name: name.clone() })? {
        Reply::Text(text) => Ok(json!({ "key": text.map(|t| t.0), "name": name })),
        _ => Err(unexpected()),
    }
}

/// Returns what was made, and whether it has no passphrase.
fn make(c: &Ctx) -> Result<(String, bool), Stop> {
    match c.params.text("type") {
        None | Some("rsa") => {}
        Some("dsa") => return Err("DSA keys are not safe, and SSH servers refuse them. Make an RSA key.".into()),
        // Documented.
        Some(other) => c.warn(format!("“{other}” is not a known type, so this is an RSA key.")),
    }
    if c.params.flag("abort_on_existing_key")? == Some(true) {
        // Documented: the old one is renamed before anything could fail.
        c.warn("“abort_on_existing_key” had no effect: a key with the same name is always renamed, never replaced.");
    }
    let bits = c.params.text("bits").unwrap_or("4096");
    let passphrase = secret(c, "passphrase").or_else(|| secret(c, "pass"));
    let open = passphrase.is_none();
    let what = Work::Make {
        name: c.params.text("name").unwrap_or("id_rsa").into(),
        bits: bits.parse().map_err(|_| "“bits” must be a number.")?,
        comment: c.params.text("comment").unwrap_or_default().into(),
        passphrase,
    };
    match work(c, what)? {
        Reply::Made { path, fingerprint, .. } => {
            let text =
                format!("The private key is in {path}.\nThe public key is in {path}.pub.\nFingerprint: {fingerprint}");
            Ok((text, open))
        }
        _ => Err(unexpected()),
    }
}

fn list(c: &Ctx) -> api2::Rows {
    let only = c.params.text("keys");
    let public = match (c.params.flag("pub")?, c.params.text("types")) {
        (Some(true), _) | (_, Some("pub")) => true,
        (None, None) => only.is_some_and(|k| k.ends_with(".pub")),
        (_, None | Some("priv")) => false,
        _ => return Err("“types” must be pub or priv.".into()),
    };
    let Reply::Keys(keys) = work(c, Work::List { public })? else { return Err(unexpected()) };
    let row = |k: Key| {
        let (auth, action, status) = match &k.access {
            _ if !public => (Value::Null, json!(0), json!(0)),
            None => (json!(0), json!("Authorize"), json!("not authorized")),
            Some(options) if options.is_empty() => (json!(1), json!("Deauthorize"), json!("authorized")),
            Some(options) => (json!(options), json!("Deauthorize"), json!("authorized")),
        };
        json!({
            "auth": auth, "authaction": action, "authstatus": status, "ctime": k.ctime, "mtime": k.mtime,
            "file": k.path, "haspub": k.has_public as u8, "name": k.file.trim_end_matches(".pub"), "key": k.file,
        })
    };
    Ok(keys.into_iter().filter(|k| only.is_none_or(|o| o == k.file)).map(row).collect())
}
