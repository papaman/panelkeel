//! Server functions (API 1) for hooks.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::hooks::{
    Changes, FUNCTIONS as API_FUNCTIONS, Hook, Kind, MOST_OUTPUT, Op, Output, Reply, SERVER_FUNCTIONS, ServerFunction,
};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] =
    &[("delete_hook", delete), ("edit_hook", edit), ("list_hooks", list), ("reorder_hooks", reorder)];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Hooks(op))? {
        panelkeel_proto::Reply::Hooks(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// Runs a function with its hooks around it, if it is an event of its own. `output` finds its data.
pub(crate) fn around<T>(
    c: &Ctx,
    function: &str,
    args: impl FnOnce() -> Vec<(String, String)>,
    work: impl FnOnce() -> Result<T, Stop>,
    output: impl FnOnce(&T) -> Option<Value>,
) -> Result<T, Stop> {
    if !SERVER_FUNCTIONS.iter().any(|(name, ..)| *name == function) {
        return work();
    }
    let begin = Op::BeforeServer(ServerFunction { function: function.into(), args: args() });
    let Reply::Begun { ticket } = call(c, begin)? else { return Err(unexpected()) };
    let done = work()?;
    if let Some(ticket) = ticket {
        let output = Output(output(&done).filter(|o| o.to_string().len() <= MOST_OUTPUT));
        // The function is done, so a problem with its hooks changes nothing for the caller.
        if call(c, Op::After { ticket, output }).is_err() {
            panelkeel_log::warn!("the hooks after a function did not run");
        }
    }
    Ok(done)
}

/// The documentation names the list of actions but not what is in it. These
/// are the settings of a hook under the names that registration uses.
fn action(h: &Hook) -> Value {
    json!({
        "id": h.id, "exectype": h.kind, "hook": h.hook, "check": h.check, "rollback": h.rollback,
        "blocking": h.blocking as u8, "escalateprivs": h.escalate as u8, "enabled": h.enabled as u8,
        "weight": h.weight, "notes": h.notes,
    })
}

/// Hooks as the documentation groups them: by category, event and stage.
pub fn grouped(hooks: &[Hook]) -> Value {
    let same = |key: fn(&Hook) -> &String| move |a: &Hook, b: &Hook| key(a) == key(b);
    let categories = hooks.chunk_by(same(|h| &h.category)).map(|of_category| {
        let events = of_category.chunk_by(same(|h| &h.event)).map(|of_event| {
            let stages = of_event.chunk_by(same(|h| &h.stage)).map(|of_stage| {
                let any = |is: fn(&Hook) -> bool| of_stage.iter().any(is) as u8;
                json!({
                    "stage": of_stage[0].stage,
                    // Undocumented where it comes from. Hooks have notes, but one stage can have many.
                    "description": "",
                    "attributes": { "blocking": any(|h| h.blocking), "escalateprivs": any(|h| h.escalate) },
                    "actions": of_stage.iter().map(action).collect::<Vec<_>>(),
                })
            });
            let stages: Vec<_> = stages.collect();
            let order: Vec<_> = stages.iter().map(|s| s["stage"].clone()).collect();
            json!({ "event": of_event[0].event, "stage_order": order, "stages": stages })
        });
        json!({ "category": of_category[0].category, "events": events.collect::<Vec<_>>() })
    });
    json!({ "categories": categories.collect::<Vec<_>>() })
}

/// The same as the list of `manage_hooks` as JSON. Undocumented, so it follows
/// the documented text: categories with events, and those with their hooks.
pub fn nested(hooks: &[Hook]) -> Value {
    let mut all = json!({});
    for hook in hooks {
        let events = &mut all[&hook.category][&hook.event];
        if events.is_null() {
            *events = json!([]);
        }
        let mut row = action(hook);
        row["stage"] = json!(hook.stage);
        if let Some(rows) = events.as_array_mut() {
            rows.push(row);
        }
    }
    all
}

fn list(c: &Ctx) -> Handled {
    let Reply::Hooks(hooks) = call(c, Op::List)? else { return Err(unexpected()) };
    data(grouped(&hooks))
}

fn delete(c: &Ctx) -> Handled {
    call(c, Op::Remove { id: c.params.required("id")?.into() })?;
    Ok(("OK".into(), None, None))
}

fn edit(c: &Ctx) -> Handled {
    let p = c.params;
    let text = |key: &str| p.get(key).map(str::to_owned);
    let kind = match p.text("exectype") {
        None => None,
        Some("script") => Some(Kind::Script),
        Some("module") => Some(Kind::Module),
        Some(_) => return Err("“exectype” must be “script” or “module”.".into()),
    };
    let weight = p.text("weight").map(str::parse).transpose();
    let changes = Changes {
        kind,
        hook: p.text("hook").map(Into::into),
        // Empty removes them.
        check: text("check"),
        rollback: text("rollback"),
        stage: p.text("stage").map(Into::into),
        escalate: p.flag("escalateprivs")?,
        enabled: p.flag("enabled")?,
        weight: weight.map_err(|_| "“weight” must be a whole number.".to_owned())?,
        notes: text("notes"),
    };
    let Reply::Changed(hook) = call(c, Op::Edit { id: p.required("id")?.into(), changes })? else {
        return Err(unexpected());
    };
    // Honest about a setting that is stored and changes nothing.
    let useless = hook.escalate && hook.category != API_FUNCTIONS && p.text("escalateprivs").is_some();
    let note =
        if useless { " (“escalateprivs” has no effect: this event runs its hooks as root anyway)" } else { "" };
    Ok((format!("OK{note}"), None, None))
}

fn reorder(c: &Ctx) -> Handled {
    let ids = c.params.required("ids")?.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
    let Reply::Ordered(order) = call(c, Op::Reorder { ids })? else { return Err(unexpected()) };
    let rows: Vec<_> = order.into_iter().map(|(id, weight)| json!({ "id": id, "weight": weight })).collect();
    data(json!({ "hook_order": rows }))
}
