//! UAPI `DNSSEC`: signing the zones of one account. The server functions read
//! the same parameters and show the same details, so they share what is public here.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::dns::{KeyKind, NewKey, Nsec3, Op, Reply, Signing, SigningChange};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("activate_zone_key", activate),
    ("add_zone_key", add),
    ("deactivate_zone_key", deactivate),
    ("disable_dnssec", disable),
    ("enable_dnssec", enable),
    ("export_zone_dnskey", export_public),
    ("export_zone_key", export_private),
    ("fetch_ds_records", fetch),
    ("import_zone_key", import),
    ("remove_zone_key", remove),
    ("set_nsec3", set_nsec3),
    ("unset_nsec3", unset_nsec3),
];

fn number<T: std::str::FromStr>(p: &Params, name: &str) -> Result<Option<T>, String> {
    p.text(name).map(|t| t.parse().map_err(|_| format!("“{name}” is not a valid number."))).transpose()
}

pub fn key_id(p: &Params) -> Result<u32, String> {
    p.required("key_id")?;
    number(p, "key_id").map(Option::unwrap_or_default)
}

fn key_kind(p: &Params) -> Result<KeyKind, String> {
    match p.required("key_type")?.to_ascii_lowercase().as_str() {
        "ksk" => Ok(KeyKind::Ksk),
        "zsk" => Ok(KeyKind::Zsk),
        _ => Err("“key_type” must be ksk or zsk.".into()),
    }
}

/// The documented sizes for keys without one.
fn usual_bits(kind: KeyKind, algorithm: u8) -> u16 {
    match (algorithm, kind) {
        (13, _) => 256,
        (14, _) => 384,
        (_, KeyKind::Ksk) => 2048,
        (_, KeyKind::Zsk) => 1024,
    }
}

pub fn new_key(p: &Params) -> Result<SigningChange, String> {
    p.required("algo_num")?;
    let (kind, algorithm) = (key_kind(p)?, number(p, "algo_num")?.unwrap_or_default());
    let bits = number(p, "key_size")?.unwrap_or_else(|| usual_bits(kind, algorithm));
    // Undocumented: what “active” is if nobody says. The function for the first keys has the same.
    Ok(SigningChange::Add(NewKey { kind, algorithm, bits: Some(bits), active: p.flag("active")?.unwrap_or(true) }))
}

pub fn imported_key(p: &Params) -> Result<SigningChange, String> {
    Ok(SigningChange::Import { kind: key_kind(p)?, key: Secret(p.required("key_data")?.into()) })
}

/// The settings that `set_nsec3` needs and that the function for new keys may have.
/// Undocumented defaults: those that RFC 9276 recommends, and no narrow mode,
/// because other servers cannot get a copy of such a zone.
fn nsec3(p: &Params) -> Result<Nsec3, String> {
    let salt = p.text("nsec3_salt").filter(|s| *s != "-").unwrap_or_default().to_ascii_lowercase();
    Ok(Nsec3 {
        iterations: number(p, "nsec3_iterations")?.unwrap_or(0),
        salt,
        narrow: p.flag("nsec3_narrow")?.unwrap_or(false),
        opt_out: p.flag("nsec3_opt_out")?.unwrap_or(false),
    })
}

pub fn denial(p: &Params) -> Result<SigningChange, String> {
    for name in ["nsec3_iterations", "nsec3_narrow", "nsec3_opt_out", "nsec3_salt"] {
        p.required(name)?;
    }
    Ok(SigningChange::Denial(Some(nsec3(p)?)))
}

/// What `enable_dnssec` asks for.
pub fn first_keys(p: &Params) -> Result<SigningChange, String> {
    // Undocumented: the algorithm if nobody names one. This is the one that the documentation recommends.
    let algorithm = number(p, "algo_num")?.unwrap_or(13);
    let elliptic = matches!(algorithm, 13 | 14);
    let one = match p.text("key_setup").unwrap_or("auto") {
        "auto" => elliptic,
        "simple" if elliptic => true,
        "simple" => return Err("“key_setup” can be simple only for the algorithms 13 and 14.".into()),
        "classic" => false,
        _ => return Err("“key_setup” must be simple, classic or auto.".into()),
    };
    let active = p.flag("active")?.unwrap_or(true);
    let kinds: &[KeyKind] = if one { &[KeyKind::Ksk] } else { &[KeyKind::Ksk, KeyKind::Zsk] };
    let key = |kind: &KeyKind| NewKey { kind: *kind, algorithm, bits: Some(usual_bits(*kind, algorithm)), active };
    let nsec3 = if p.flag("use_nsec3")?.unwrap_or(true) { Some(nsec3(p)?) } else { None };
    Ok(SigningChange::Start { keys: kinds.iter().map(key).collect(), nsec3 })
}

fn algorithm(number: u8) -> (&'static str, &'static str) {
    match number {
        5 => ("RSA/SHA-1", "RSASHA1"),
        7 => ("RSASHA1-NSEC3-SHA1", "RSASHA1NSEC3SHA1"),
        8 => ("RSA/SHA-256", "RSASHA256"),
        10 => ("RSA/SHA-512", "RSASHA512"),
        13 => ("ECDSA Curve P-256 with SHA-256", "ECDSAP256SHA256"),
        14 => ("ECDSA Curve P-384 with SHA-384", "ECDSAP384SHA384"),
        _ => ("Unknown", "UNKNOWN"),
    }
}

/// The keys and the DS records of a zone. “privatekey” is documented too. We
/// leave it out: whoever has it can forge the zone.
pub fn details(s: &Signing) -> Value {
    let keys: Map<String, Value> = s
        .keys
        .iter()
        .map(|k| {
            let (name, tag) = algorithm(k.algorithm);
            let mut key = json!({
                "active": k.active as u8, "algo_desc": name, "algo_num": k.algorithm, "algo_tag": tag,
                "bits": k.bits, "created": k.created, "flags": k.flags, "key_id": k.id, "key_tag": k.tag,
                "key_type": k.kind,
            });
            // The parent zone only wants the digests of keys that sign keys.
            if k.flags == 257 {
                let digest = |(number, digest): &(u8, String)| {
                    let name = match number {
                        1 => "SHA-1",
                        2 => "SHA-256",
                        4 => "SHA-384",
                        _ => "Unknown",
                    };
                    json!({ "algo_desc": name, "algo_num": number, "digest": digest })
                };
                key["digests"] = k.digests.iter().map(digest).collect();
            }
            (k.tag.to_string(), key)
        })
        .collect();
    let nsec = match &s.nsec3 {
        None => json!({ "nsec_version": "NSEC" }),
        Some(n) => json!({
            "nsec_version": "NSEC3", "nsec3_hash_algo_desc": "SHA-1", "nsec3_hash_algo_num": 1,
            "nsec3_iterations": n.iterations, "nsec3_narrow": n.narrow as u8, "nsec3_opt_out": n.opt_out as u8,
            "nsec3_salt": if n.salt.is_empty() { "-" } else { &n.salt },
        }),
    };
    json!({ "keys": keys, "nsec_details": nsec })
}

pub fn domains(p: &Params) -> Result<Vec<String>, String> {
    p.list("domain").is_empty().then(|| p.required("domain")).transpose()?;
    Ok(p.list("domain"))
}

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(op))? {
        AnyReply::Dns(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn change(c: &Ctx, zone: &str, change: SigningChange) -> Result<Option<u32>, Stop> {
    match call(c, Op::ChangeSigning { account: Some(c.user.into()), zone: zone.into(), change })? {
        Reply::SigningChanged { key } => Ok(key),
        _ => Err(unexpected()),
    }
}

fn read(c: &Ctx, zone: &str) -> Result<Signing, Stop> {
    match call(c, Op::Signing { account: Some(c.user.into()), zone: zone.into() })? {
        Reply::Signing(s) => Ok(s),
        _ => Err(unexpected()),
    }
}

/// Several domains are independent of each other: one that fails says so, and
/// the call fails only if all do.
fn each(c: &Ctx, answer: &str, one: impl Fn(&str) -> Result<Value, Stop>) -> Handled {
    let (mut good, mut problem) = (Map::new(), None);
    for domain in domains(c.params)? {
        match one(&domain) {
            Ok(value) => {
                good.insert(domain, value);
            }
            Err(Stop::Message(m)) => {
                c.warn(format!("{domain}: {m}"));
                problem = Some(m);
            }
            Err(denied) => return Err(denied),
        }
    }
    match problem {
        Some(m) if good.is_empty() => Err(Stop::Message(m)),
        _ if answer.is_empty() => Ok(Value::Object(good)),
        _ => Ok(json!({ answer: good })),
    }
}

fn enable(c: &Ctx) -> Handled {
    let keys = first_keys(c.params)?;
    let SigningChange::Start { nsec3, .. } = &keys else { return Err(unexpected()) };
    let version = if nsec3.is_some() { "NSEC3" } else { "NSEC" };
    each(c, "enabled", |domain| {
        let id = change(c, domain, keys.clone())?;
        Ok(json!({ "enabled": 1, "new_key_id": id, "nsec_version": version }))
    })
}

fn disable(c: &Ctx) -> Handled {
    each(c, "disabled", |domain| change(c, domain, SigningChange::Stop).map(|_| json!(1)))
}

fn set_nsec3(c: &Ctx) -> Handled {
    let new = denial(c.params)?;
    each(c, "enabled", |domain| change(c, domain, new.clone()).map(|_| json!(1)))
}

fn unset_nsec3(c: &Ctx) -> Handled {
    each(c, "disabled", |domain| change(c, domain, SigningChange::Denial(None)).map(|_| json!(1)))
}

fn fetch(c: &Ctx) -> Handled {
    each(c, "", |domain| read(c, domain).map(|s| details(&s)))
}

/// Runs a change of one key. `new` is the field for the new key's number.
fn one_key(c: &Ctx, what: SigningChange) -> Handled {
    let domain = c.params.required("domain")?;
    let id = change(c, domain, what)?;
    Ok(match id {
        Some(id) => json!({ "domain": domain, "new_key_id": id.to_string(), "success": 1 }),
        None => json!({ "domain": domain, "key_id": c.params.required("key_id")?, "success": 1 }),
    })
}

fn activate(c: &Ctx) -> Handled {
    one_key(c, SigningChange::Activate { id: key_id(c.params)? })
}

fn deactivate(c: &Ctx) -> Handled {
    one_key(c, SigningChange::Deactivate { id: key_id(c.params)? })
}

fn remove(c: &Ctx) -> Handled {
    one_key(c, SigningChange::Remove { id: key_id(c.params)? })
}

fn add(c: &Ctx) -> Handled {
    one_key(c, new_key(c.params)?)
}

fn import(c: &Ctx) -> Handled {
    one_key(c, imported_key(c.params)?)
}

pub fn no_key(id: u32) -> String {
    format!("The zone has no key with the number {id}.")
}

fn export_public(c: &Ctx) -> Handled {
    let (domain, id) = (c.params.required("domain")?, key_id(c.params)?);
    let signing = read(c, domain)?;
    let key = signing.keys.iter().find(|k| k.id == id).ok_or_else(|| no_key(id))?;
    Ok(json!({ "dnskey": key.dnskey, "key_id": id, "success": 1 }))
}

fn export_private(c: &Ctx) -> Handled {
    let (domain, id) = (c.params.required("domain")?, key_id(c.params)?);
    let signing = read(c, domain)?;
    let key = signing.keys.iter().find(|k| k.id == id).ok_or_else(|| no_key(id))?;
    let op = Op::PrivateKey { account: Some(c.user.into()), zone: domain.into(), id };
    let Reply::PrivateKey(content) = call(c, op)? else { return Err(unexpected()) };
    Ok(json!({
        "domain": domain, "key_content": content.0, "key_id": id, "key_tag": key.tag, "key_type": key.kind,
        "success": 1,
    }))
}
