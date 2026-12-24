//! What an account tells the server that it moves to. The archive itself is no
//! JSON and has an address of its own.

use crate::{Ctx, Handled, Handler, Stop};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, transfer::*};
use serde_json::json;

pub const FUNCTIONS: &[(&str, Handler)] = &[("transfer_receipt", receipt)];

fn receipt(c: &Ctx) -> Handled {
    let op = Op::Sent { account: c.user.into(), id: c.params.required("id")?.into() };
    match c.call(AnyOp::Transfer(op))? {
        AnyReply::Transfer(Reply::Receipt(r)) => Ok(json!({ "receipt": r })),
        _ => Err(Stop::Message("The server's account service sent an unexpected answer.".into())),
    }
}
