//! UAPI `Features`: which tools the account has. And `Resellers`: the accounts of a reseller.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, features, resellers};
use serde_json::{Map, Value, json};

pub const FEATURES: &[(&str, Handler)] = &[
    ("get_feature_metadata", metadata),
    ("has_feature", has),
    ("has_features_like", has_like),
    ("list_features", list),
    ("list_features_like", list_like),
];

pub const RESELLERS: &[(&str, Handler)] = &[("list_accounts", accounts)];

pub(crate) fn settings(c: &Ctx) -> Result<features::Settings, Stop> {
    match c.call(AnyOp::Features(features::Op::OfAccount { account: c.user.into() }))? {
        AnyReply::Features(features::Reply::Settings(all)) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn metadata(c: &Ctx) -> Handled {
    let AnyReply::Features(features::Reply::Known(all)) = c.call(AnyOp::Features(features::Op::Known))? else {
        return Err(unexpected());
    };
    Ok(all.into_iter().map(|f| json!({ "id": f.id, "is_plugin": f.plugin as u8, "name": f.name })).collect())
}

/// Documented: the status is the answer. 1 is yes, 0 is no, and null is a feature that the server does not have.
fn has(c: &Ctx) -> Handled {
    let name = c.params.required("name")?;
    match settings(c)?.get(name) {
        Some(true) => Ok(json!({})),
        Some(false) => Err(Stop::Answer(json!(0), Some(format!("The account does not have the feature “{name}”.")))),
        None => Err(Stop::Answer(Value::Null, None)),
    }
}

fn list(c: &Ctx) -> Handled {
    Ok(Value::Object(settings(c)?.into_iter().map(|(id, on)| (id, json!(on as u8))).collect::<Map<_, _>>()))
}

/// The names of the enabled features that match.
fn like(c: &Ctx) -> Result<Vec<String>, Stop> {
    let pattern = c.params.required("pattern")?;
    // Undocumented: capital letters count.
    let regex = if c.params.flag("is_regex")?.unwrap_or(false) {
        regex::Regex::new(pattern).map_err(|_| "“pattern” is not a valid regular expression.")?
    } else {
        regex::Regex::new(&regex::escape(pattern)).map_err(|_| "“pattern” is too long.")?
    };
    Ok(settings(c)?.into_iter().filter(|(id, on)| *on && regex.is_match(id)).map(|(id, _)| id).collect())
}

fn has_like(c: &Ctx) -> Handled {
    Ok(json!({ "has_matching_features": !like(c)?.is_empty() as u8 }))
}

fn list_like(c: &Ctx) -> Handled {
    Ok(json!(like(c)?))
}

fn accounts(c: &Ctx) -> Handled {
    match c.call(AnyOp::Resellers(resellers::Op::Owned { account: c.user.into() }))? {
        AnyReply::Resellers(resellers::Reply::Owned(all)) => Ok(all
            .into_iter()
            // Undocumented whose sign-in “select” means. This is the account that the call is for.
            .map(|(user, domain)| json!({ "select": if user == c.user { "1" } else { "" }, "user": user, "domain": domain }))
            .collect()),
        _ => Err(unexpected()),
    }
}
