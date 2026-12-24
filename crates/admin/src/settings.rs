//! Server functions (API 1) for settings of the whole server.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::settings::{Module, Op, Reply, Saved};
use serde_json::json;

pub const FUNCTIONS: &[(&str, Handler)] = &[("get_tweaksetting", get), ("set_tweaksetting", set)];

/// Of the part “several servers”.
pub const SAVED: &[(&str, Handler)] = &[
    ("panelkeel_take_settings", take),
    ("restore_config_from_file", |c| restore(c, Saved::File(c.params.required("path")?.into()))),
    // On the panel's port the file of a form comes here as a parameter.
    ("restore_config_from_upload", |c| restore(c, Saved::Text(c.params.required("file")?.into()))),
];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Settings(op))? {
        panelkeel_proto::Reply::Settings(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn module(c: &Ctx) -> Result<Module, Stop> {
    let name = c.params.text("module").unwrap_or("Main");
    Module::ALL
        .into_iter()
        .find(|m| m.name() == name)
        .ok_or_else(|| "“module” must be “Apache”, “Basic”, “Mail” or “Main”.".into())
}

fn get(c: &Ctx) -> Handled {
    let op = Op::Get { module: module(c)?, key: c.params.required("key")?.into() };
    let Reply::Setting(s) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "tweaksetting": { "key": s.key, "value": s.value } }))
}

fn set(c: &Ctx) -> Handled {
    // Documented: without a value, the setting becomes empty. Few settings allow that.
    let value = c.params.text("value").unwrap_or_default().to_owned();
    let op = Op::Set { module: module(c)?, key: c.params.required("key")?.into(), value };
    let Reply::Setting(_) = call(c, op)? else { return Err(unexpected()) };
    Ok(("OK".into(), None, None))
}

fn taken(c: &Ctx, op: Op) -> Result<(Vec<String>, Vec<String>), Stop> {
    match call(c, op)? {
        Reply::Restored { changed, unknown } => Ok((changed, unknown)),
        _ => Err(unexpected()),
    }
}

fn restore(c: &Ctx, from: Saved) -> Handled {
    c.params.required("module")?;
    let (changed, unknown) = taken(c, Op::Restore { module: module(c)?, from })?;
    let mut reason = match changed.len() {
        // Documented: a file that brings nothing new writes nothing.
        0 => "Nothing was changed, because the server has these settings already.".to_owned(),
        _ => format!("Changed: {}.", changed.join(", ")),
    };
    if !unknown.is_empty() {
        reason += &format!(" This server does not have, and left out: {}.", unknown.join(", "));
    }
    Ok((reason, None, None))
}

/// What another server of the group sends, with the login of an administrator.
fn take(c: &Ctx) -> Handled {
    let sent = serde_json::from_str(c.params.required("settings")?);
    let sent = sent.map_err(|_| "“settings” is not what another server with this panel sends.")?;
    let (changed, unknown) = taken(c, Op::Take(sent))?;
    data(json!({ "changed": changed, "unknown": unknown }))
}
