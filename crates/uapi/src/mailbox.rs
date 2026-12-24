//! Our own `PanelKeelWebmail`: what the owner of a mailbox does in webmail
//! without the account, and how the account helps an owner who lost the app
//! for signing in. The published functions are all for the account.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::mailbox::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Value, json};

pub const OWN: &[(&str, Handler)] = &[
    ("change_password", change_password),
    ("disable_two_factor", |c| done(c, Op::RemoveFactor { code: code(c)? })),
    ("enable_two_factor", |c| {
        done(c, Op::SetFactor { password: secret(c, "password")?, secret: secret(c, "secret")?, code: code(c)? })
    }),
    ("forget_two_factor", |c| {
        done(c, Op::ForgetFactor { account: c.user.into(), address: c.params.required("email")?.into() })
    }),
    ("generate_two_factor", generate),
    ("get_profile", profile),
    ("list_two_factor", |c| match call(c, Op::Factors { account: c.user.into() })? {
        Reply::Factors(all) => Ok(json!(all)),
        _ => Err(unexpected()),
    }),
    ("set_contacts", set_contacts),
    ("set_open_inbox", |c| done(c, Op::OpenInbox(flag(c, "enabled")?))),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Mailbox(op))? {
        AnyReply::Mailbox(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    match call(c, op)? {
        Reply::Done => Ok(Value::Null),
        _ => Err(unexpected()),
    }
}

fn secret(c: &Ctx, key: &str) -> Result<Secret, String> {
    c.params.required(key).map(|t| Secret(t.into()))
}

/// Apps show it with a space in the middle.
fn code(c: &Ctx) -> Result<String, String> {
    Ok(c.params.required("code")?.chars().filter(|c| !c.is_whitespace()).collect())
}

fn flag(c: &Ctx, key: &str) -> Result<bool, String> {
    c.params.flag(key)?.ok_or_else(|| format!("The “{key}” parameter is required."))
}

fn change_password(c: &Ctx) -> Handled {
    done(c, Op::ChangePassword { old: secret(c, "password")?, new: secret(c, "new_password")? })
}

fn set_contacts(c: &Ctx) -> Handled {
    let notices = Notices { sign_in: flag(c, "sign_in")?, known_network: flag(c, "known_network")? };
    done(c, Op::SetContacts { password: secret(c, "password")?, addresses: c.params.list("address"), notices })
}

fn generate(c: &Ctx) -> Handled {
    match call(c, Op::NewFactor)? {
        Reply::Factor { secret, address } => Ok(json!({ "secret": secret.0, "otpauth_str": address.0 })),
        _ => Err(unexpected()),
    }
}

fn profile(c: &Ctx) -> Handled {
    let Reply::Me(me) = call(c, Op::Me)? else { return Err(unexpected()) };
    Ok(json!({
        "login": me.login,
        "address": me.address,
        "host": me.host,
        "folder": me.folder,
        "uuid": me.uuid,
        "open_inbox": me.open_inbox as u8,
        "contacts": me.contacts,
        "sign_in": me.notices.sign_in as u8,
        "known_network": me.notices.known_network as u8,
        "two_factor": me.two_factor.is_some() as u8,
        "two_factor_since": me.two_factor,
        "two_factor_possible": me.two_factor_possible as u8,
        "auto_create": me.auto_create as u8,
        "lists": me.lists,
    }))
}
