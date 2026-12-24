//! UAPI `Tokens`: an account's own API tokens.

use crate::{Ctx, Handled, Handler, unexpected};
use panelkeel_proto::{Op, Reply, session};
use serde_json::json;

pub const FUNCTIONS: &[(&str, Handler)] =
    &[("create_full_access", create), ("list", list), ("rename", rename), ("revoke", revoke)];

fn create(c: &Ctx) -> Handled {
    let expires_at = match c.params.text("expires_at") {
        None => None,
        Some(v) => Some(v.parse().map_err(|_| "“expires_at” must be a Unix time.")?),
    };
    let op = session::Op::CreateToken {
        user: c.user.into(),
        name: c.params.required("name")?.into(),
        expires_at,
        read_only: c.params.flag("readonly")?.unwrap_or(false),
    };
    match c.call(Op::Session(op))? {
        Reply::Session(session::Reply::Token { created_at, token }) => {
            Ok(json!({ "create_time": created_at, "token": token.0 }))
        }
        _ => Err(unexpected()),
    }
}

fn list(c: &Ctx) -> Handled {
    let op = session::Op::ListTokens { user: c.user.into() };
    let Reply::Session(session::Reply::Tokens(all)) = c.call(Op::Session(op))? else { return Err(unexpected()) };
    let row = |t: session::AccountTokenInfo| {
        json!({
            "name": t.name, "create_time": t.created_at, "expires_at": t.expires_at, "features": [],
            "has_full_access": 1, "readonly": t.read_only as u8,
        })
    };
    Ok(all.into_iter().map(row).collect())
}

fn rename(c: &Ctx) -> Handled {
    let name = c.params.required("name")?.into();
    let new_name = c.params.required("new_name")?.into();
    c.call(Op::Session(session::Op::RenameToken { user: c.user.into(), name, new_name }))?;
    Ok(json!({}))
}

/// Documented to succeed for a token that does not exist.
fn revoke(c: &Ctx) -> Handled {
    let name = c.params.required("name")?.into();
    c.call(Op::Session(session::Op::RevokeToken { user: c.user.into(), name }))?;
    Ok(json!(1))
}
