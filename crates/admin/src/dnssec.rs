//! Server functions (API 1) for signing zones.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::dns::{Op, Reply, Signing, SigningChange};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use panelkeel_uapi::dnssec::{denial, details, domains, first_keys, imported_key, key_id, new_key, no_key};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("activate_zone_key", activate),
    ("add_zone_key", add),
    ("deactivate_zone_key", deactivate),
    ("disable_dnssec_for_domains", disable),
    ("enable_dnssec_for_domains", enable),
    ("export_zone_dnskey", export_public),
    ("export_zone_key", export),
    ("fetch_ds_records_for_domains", fetch),
    ("import_zone_key", import),
    ("remove_zone_key", remove),
    ("set_nsec3_for_domains", set_nsec3),
    ("unset_nsec3_for_domains", unset_nsec3),
];

fn change(c: &Ctx, zone: &str, change: SigningChange) -> Result<Option<u32>, Stop> {
    match c.call(AnyOp::Dns(Op::ChangeSigning { account: None, zone: zone.into(), change }))? {
        AnyReply::Dns(Reply::SigningChanged { key }) => Ok(key),
        _ => Err(unexpected()),
    }
}

fn read(c: &Ctx, zone: &str) -> Result<Signing, Stop> {
    match c.call(AnyOp::Dns(Op::Signing { account: None, zone: zone.into() }))? {
        AnyReply::Dns(Reply::Signing(s)) => Ok(s),
        _ => Err(unexpected()),
    }
}

/// Several domains are independent of each other. The call fails only if all do.
fn each(c: &Ctx, done: &str, one: impl Fn(&str) -> Result<Value, Stop>) -> Handled {
    let (mut rows, mut good, mut problem) = (vec![], false, None);
    for domain in domains(c.params)? {
        let mut row = json!({ "domain": domain });
        match one(&domain) {
            Ok(Value::Object(more)) => {
                good = true;
                row[done] = json!(1);
                row.as_object_mut().into_iter().for_each(|r| r.extend(more.clone()));
            }
            Err(Stop::Message(m)) => {
                row[done] = json!(0);
                row["error"] = json!(m);
                problem = Some(m);
            }
            Err(denied) => return Err(denied),
            Ok(_) => return Err(unexpected()),
        }
        rows.push(row);
    }
    match problem {
        Some(m) if !good => Err(Stop::Message(m)),
        _ => data(json!({ "domains": rows })),
    }
}

fn enable(c: &Ctx) -> Handled {
    let keys = first_keys(c.params)?;
    let SigningChange::Start { nsec3, .. } = &keys else { return Err(unexpected()) };
    let version = if nsec3.is_some() { "NSEC3" } else { "NSEC" };
    each(c, "enabled", |domain| {
        let id = change(c, domain, keys.clone())?.unwrap_or_default();
        Ok(json!({ "new_key_id": id.to_string(), "nsec_version": version }))
    })
}

fn disable(c: &Ctx) -> Handled {
    each(c, "disabled", |domain| change(c, domain, SigningChange::Stop).map(|_| json!({})))
}

fn set_nsec3(c: &Ctx) -> Handled {
    let new = denial(c.params)?;
    each(c, "enabled", |domain| change(c, domain, new.clone()).map(|_| json!({})))
}

fn unset_nsec3(c: &Ctx) -> Handled {
    each(c, "disabled", |domain| change(c, domain, SigningChange::Denial(None)).map(|_| json!({})))
}

fn fetch(c: &Ctx) -> Handled {
    let mut rows = vec![];
    for domain in domains(c.params)? {
        rows.push(json!({ "domain": domain, "ds_records": details(&read(c, &domain)?) }));
    }
    data(json!({ "domains": rows }))
}

fn one_key(c: &Ctx, what: SigningChange) -> Result<Option<u32>, Stop> {
    change(c, c.params.required("domain")?, what)
}

fn activate(c: &Ctx) -> Handled {
    one_key(c, SigningChange::Activate { id: key_id(c.params)? }).map(|_| ("The key signs now.".into(), None, None))
}

fn deactivate(c: &Ctx) -> Handled {
    let id = key_id(c.params)?;
    one_key(c, SigningChange::Deactivate { id }).map(|_| ("The key does not sign any more.".into(), None, None))
}

fn remove(c: &Ctx) -> Handled {
    one_key(c, SigningChange::Remove { id: key_id(c.params)? }).map(|_| ("Removed the key.".into(), None, None))
}

fn add(c: &Ctx) -> Handled {
    let id = one_key(c, new_key(c.params)?)?.unwrap_or_default();
    data(json!({ "new_key_id": id.to_string() }))
}

fn import(c: &Ctx) -> Handled {
    data(json!({ "import_key_id": one_key(c, imported_key(c.params)?)? }))
}

fn export_public(c: &Ctx) -> Handled {
    let id = key_id(c.params)?;
    let signing = read(c, c.params.required("domain")?)?;
    let key = signing.keys.iter().find(|k| k.id == id).ok_or_else(|| no_key(id))?;
    data(json!({ "dnskey": key.dnskey, "key_id": id }))
}

/// The published answer of this one has no place for the key itself.
fn export(c: &Ctx) -> Handled {
    let id = key_id(c.params)?;
    let signing = read(c, c.params.required("domain")?)?;
    let key = signing.keys.iter().find(|k| k.id == id).ok_or_else(|| no_key(id))?;
    data(json!({ "key_tag": key.tag, "key_type": key.kind }))
}
