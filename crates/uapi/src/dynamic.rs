//! UAPI `DynamicDNS`: names whose address follows the device that calls a secret address.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::dynamic::{Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret, dns};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] =
    &[("create", create), ("delete", delete), ("list", list), ("recreate", renew), ("set_description", describe)];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Dns(dns::Op::Dynamic(op)))? {
        AnyReply::Dns(dns::Reply::Dynamic(reply)) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn id(c: &Ctx) -> Result<Secret, String> {
    c.params.required("id").map(|t| Secret(t.into()))
}

fn create(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.to_owned();
    let description = c.params.text("description").unwrap_or_default().to_owned();
    let Reply::Made { id, created, replaces } =
        call(c, Op::Create { account: c.user.into(), domain: domain.clone(), description })?
    else {
        return Err(unexpected());
    };
    if !replaces.is_empty() {
        let all: Vec<_> = replaces.iter().map(ToString::to_string).collect();
        c.warn(format!("{domain} keeps the address {} until the first call replaces it.", all.join(" and ")));
    }
    Ok(json!({ "created_time": created, "id": id.0 }))
}

fn delete(c: &Ctx) -> Handled {
    let Reply::Deleted(there) = call(c, Op::Delete { account: c.user.into(), id: id(c)? })? else {
        return Err(unexpected());
    };
    Ok(json!({ "deleted": there as u8 }))
}

fn list(c: &Ctx) -> Handled {
    let Reply::Names(all) = call(c, Op::List { account: c.user.into() })? else { return Err(unexpected()) };
    let row = |n: &panelkeel_proto::dynamic::Name| {
        json!({
            "created_time": n.created, "description": n.description, "domain": n.domain, "id": n.id.0,
            "last_run_times": n.calls, "last_update_time": n.changed,
        })
    };
    Ok(all.iter().map(row).collect())
}

fn renew(c: &Ctx) -> Handled {
    let Reply::Renewed { id } = call(c, Op::Renew { account: c.user.into(), id: id(c)? })? else {
        return Err(unexpected());
    };
    Ok(json!({ "id": id.0 }))
}

fn describe(c: &Ctx) -> Handled {
    // An empty one takes the description away.
    let description = c.params.get("description").ok_or("“description” is missing.")?.to_owned();
    call(c, Op::Describe { account: c.user.into(), id: id(c)?, description })?;
    Ok(Value::Null)
}
