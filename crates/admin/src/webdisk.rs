//! The administrator's functions for sign-in to an account's web disk without sending the password.

use crate::{Ctx, Handled, Handler, data, unexpected};
use panelkeel_proto::webdisk::{Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::json;

pub const FUNCTIONS: &[(&str, Handler)] = &[("has_digest_auth", has_digest), ("set_digest_auth", set_digest)];

fn has_digest(c: &Ctx) -> Handled {
    let account = c.params.required("user")?.to_owned();
    match c.call(AnyOp::WebDisk(Op::List { account }))? {
        AnyReply::WebDisk(Reply::Logins(all)) => {
            let on = all.iter().any(|l| l.main && l.digest);
            data(json!({ "digestauth": on as u8 }))
        }
        _ => Err(unexpected()),
    }
}

/// Both names are documented for the same choice. The required one counts, and they may not disagree.
fn set_digest(c: &Ctx) -> Handled {
    let p = c.params;
    let account = p.required("user")?.to_owned();
    let password = Some(Secret(p.required("password")?.into()));
    let on = p.flag("enabledigest")?.ok_or("The “enabledigest” parameter is missing.")?;
    if p.flag("digestauth")?.is_some_and(|other| other != on) {
        return Err("“enabledigest” and “digestauth” say different things.".into());
    }
    c.done(AnyOp::WebDisk(Op::Digest { login: account.clone(), account, password, on }), "OK")
}
