//! Hooks around the functions of accounts. The broker decides which there are and runs them.

use crate::{Ctx, Stop, unexpected};
use panelkeel_proto::hooks::{Function, MOST_OUTPUT, Op, Output, Reply};
use serde_json::Value;

/// What the broker wants to know at the end of the function.
pub(crate) struct Hooks(Option<String>);

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Hooks(op))? {
        panelkeel_proto::Reply::Hooks(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// An error is the refusal of a hook, or of the broker.
pub(crate) fn before(c: &Ctx, older: bool, module: &str, function: &str) -> Result<Hooks, Stop> {
    let args = c.params.pairs().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
    let (account, module, function) = (c.user.to_owned(), module.to_owned(), function.to_owned());
    match call(c, Op::Before(Function { account, older, module, function, args }))? {
        Reply::Begun { ticket } => Ok(Hooks(ticket)),
        _ => Err(unexpected()),
    }
}

impl Hooks {
    /// The function is done, so a problem with its hooks changes nothing for the caller.
    /// `output` is the function's data. Undocumented for UAPI, and shown in an example for API 2.
    pub(crate) fn after(self, c: &Ctx, output: &Value) {
        let Some(ticket) = self.0 else { return };
        let output = Output(Some(output.clone()).filter(|o| o.to_string().len() <= MOST_OUTPUT));
        if call(c, Op::After { ticket, output }).is_err() {
            panelkeel_log::warn!("the hooks after a function did not run");
        }
    }
}
