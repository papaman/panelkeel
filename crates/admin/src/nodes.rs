//! Server functions (API 1) for other servers with this panel: those that work
//! for this one, and the group that gets the same settings.

use crate::{COMPATIBLE_WITH, Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::nodes::*;
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_configclusterserver", add_member),
    ("delete_configclusterserver", remove_member),
    ("force_dedistribution_from_node", take_back),
    ("get_linked_server_node", get),
    ("get_server_node_status", look),
    ("link_server_node_with_api_token", link),
    ("list_configclusterservers", members),
    ("list_linked_server_nodes", list),
    ("list_user_child_nodes", accounts),
    ("panelkeel_list_kept_accounts", kept),
    ("panelkeel_list_mail_nodes", distributed),
    ("panelkeel_node_ask", ask),
    ("panelkeel_node_drop", drop_account),
    ("panelkeel_node_keep", keep),
    ("panelkeel_node_receipt", receipt),
    ("panelkeel_node_status", describe),
    ("panelkeel_push_settings", push),
    ("unlink_server_node", unlink),
    ("update_configclusterserver", change_member),
    ("update_linked_server_node", change),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Nodes(op))? {
        panelkeel_proto::Reply::Nodes(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn text(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn maybe(c: &Ctx, name: &str) -> Option<String> {
    c.params.text(name).map(Into::into)
}

/// What a linked server can do for accounts here.
fn capabilities(mail: bool) -> Value {
    if mail { json!({ "Mail": {} }) } else { json!({}) }
}

/// The answers name the same things in three functions.
fn node(n: Node, with: &[&str]) -> Value {
    let mut all = Map::new();
    let row = json!({
        "enabled_services": n.services, "hostname": n.host, "last_check": n.last_check,
        "tls_verified": n.verified as u8, "username": n.user, "version": n.version,
        "worker_capabilities": capabilities(n.mail),
    });
    all.extend(row.as_object().cloned().unwrap_or_default());
    if with.contains(&"alias") {
        all.insert("alias".into(), json!(n.alias));
    }
    if with.contains(&"system_settings") {
        all.insert("system_settings".into(), json!(n.settings));
    }
    Value::Object(all)
}

/// The documentation has no place for it, and the last answer may be old.
fn silence(nodes: &[Node]) -> String {
    let silent: Vec<_> = nodes.iter().filter(|n| !n.problem.is_empty()).collect();
    if silent.is_empty() {
        return "OK".into();
    }
    let all: Vec<_> = silent.iter().map(|n| format!("“{}”: {}", n.alias, n.problem)).collect();
    format!("Not every server answered, so what is known of these is from their last check. {}", all.join(" "))
}

fn target(c: &Ctx) -> Result<Target, Stop> {
    Ok(Target {
        host: text(c, "hostname")?,
        user: text(c, "username")?,
        token: Secret(text(c, "api_token")?),
        any_certificate: c.params.flag("skip_tls_verification")?.unwrap_or(false),
    })
}

fn look(c: &Ctx) -> Handled {
    let Reply::Looked { about, verified } = call(c, Op::Look(target(c)?))? else { return Err(unexpected()) };
    let links: Vec<_> = about.links.into_iter().map(|n| node(n, &["alias"])).collect();
    data(json!({
        "enabled_services": about.services, "remote_node_linkages": links, "system_settings": about.settings,
        "tls_verified": verified as u8, "version": about.level,
    }))
}

fn link(c: &Ctx) -> Handled {
    done(c, Op::Link { alias: text(c, "alias")?, target: target(c)? })
}

fn change(c: &Ctx) -> Handled {
    let changes = Changes {
        host: maybe(c, "hostname"),
        user: maybe(c, "username"),
        token: maybe(c, "api_token").map(Secret),
        any_certificate: c.params.flag("skip_tls_verification")?,
    };
    done(c, Op::Change { alias: text(c, "alias")?, changes })
}

fn unlink(c: &Ctx) -> Handled {
    let expire = match c.params.text("handle_api_token") {
        None | Some("leave") => false,
        Some("expire_24h") => true,
        Some(_) => return Err("“handle_api_token” must be “leave” or “expire_24h”.".into()),
    };
    let Reply::Node(n) = call(c, Op::Unlink { alias: text(c, "alias")?, expire })? else { return Err(unexpected()) };
    let reason = if n.problem.is_empty() { "OK".into() } else { n.problem.clone() };
    Ok((reason, Some(node(*n, &["alias", "system_settings"])), None))
}

fn list(c: &Ctx) -> Handled {
    let Reply::Nodes(all) = call(c, Op::List)? else { return Err(unexpected()) };
    let reason = silence(&all);
    let rows: Vec<_> = all.into_iter().map(|n| node(n, &["alias"])).collect();
    Ok((reason, Some(json!({ "payload": rows })), None))
}

fn get(c: &Ctx) -> Handled {
    let Reply::Node(n) = call(c, Op::Get { alias: text(c, "alias")? })? else { return Err(unexpected()) };
    let reason = silence(std::slice::from_ref(&*n));
    Ok((reason, Some(node(*n, &["system_settings"])), None))
}

/// What another server asks with an administrator's login. Not for people: the documented
/// functions above show the same.
fn describe(c: &Ctx) -> Handled {
    let Reply::About(mut about) = call(c, Op::Describe)? else { return Err(unexpected()) };
    about.level = COMPATIBLE_WITH.into();
    data(json!({ "about": about }))
}

fn accounts(c: &Ctx) -> Handled {
    let rows = all_distributed(c)?.into_iter().filter(|d| !matches!(d.stage, Stage::Going | Stage::Failed));
    let rows: Vec<_> = rows.map(|d| json!({ "alias": d.alias, "type": "Mail", "user": d.account })).collect();
    data(json!({ "payload": rows }))
}

fn take_back(c: &Ctx) -> Handled {
    let (alias, accounts) = (text(c, "node_alias")?, c.params.list("user"));
    if accounts.is_empty() {
        return Err("The “user” parameter is required.".into());
    }
    call(c, Op::Abandon { alias: alias.clone(), accounts: accounts.clone() })?;
    let line = |kind: &str, contents: String| json!({ "contents": contents, "indent": 0, "type": kind });
    let mut log = Vec::new();
    for user in &accounts {
        log.push(line("success", format!("The mail of “{user}” is on this server again.")));
    }
    log.push(line("warn", format!("The messages that these accounts had on “{alias}” were not copied.")));
    let info: Vec<_> = accounts.iter().map(|user| json!({ "username": user })).collect();
    data(json!({ "log": log, "user_info": info }))
}

// ---- mail of accounts on a linked server ----

/// What ends a move that `createacct` or `modifyacct` began.
pub(crate) enum Moved {
    Done,
    /// It goes on after the answer.
    Working,
}

fn moved(c: &Ctx, op: Op) -> Result<Moved, Stop> {
    match call(c, op)? {
        Reply::Working => Ok(Moved::Working),
        _ => Ok(Moved::Done),
    }
}

/// Without an alias, where the mail of the account's reseller is.
pub(crate) fn send_mail(c: &Ctx, account: &str, alias: Option<String>) -> Result<Moved, Stop> {
    moved(c, Op::Distribute { account: account.into(), alias })
}

pub(crate) fn bring_mail_back(c: &Ctx, account: &str) -> Result<Moved, Stop> {
    moved(c, Op::Return { account: account.into() })
}

/// Before anything else is done that would have to be undone.
pub(crate) fn check_mail_node(c: &Ctx, alias: &str) -> Result<(), Stop> {
    let Reply::Node(n) = call(c, Op::Get { alias: alias.into() })? else { return Err(unexpected()) };
    if !n.problem.is_empty() {
        return Err(format!("“{alias}” does not answer: {}", n.problem).into());
    }
    if !n.mail {
        return Err(format!("“{alias}” does not keep mail.").into());
    }
    Ok(())
}

fn all_distributed(c: &Ctx) -> Result<Vec<Distributed>, Stop> {
    let Reply::Distributed(all) = call(c, Op::Distributed)? else { return Err(unexpected()) };
    Ok(all)
}

/// For the screen: also what is on its way, and what went wrong.
fn distributed(c: &Ctx) -> Handled {
    data(json!({ "accounts": all_distributed(c)? }))
}

fn kept(c: &Ctx) -> Handled {
    let Reply::Kept(all) = call(c, Op::Kept)? else { return Err(unexpected()) };
    data(json!({ "accounts": all }))
}

// What the server that has the accounts asks. Not for people.

fn parent(c: &Ctx) -> Result<Parent, Stop> {
    serde_json::from_str(c.params.required("from")?).map_err(|_| "“from” is not a server.".into())
}

fn keep(c: &Ctx) -> Handled {
    let new = c.params.flag("new")?.unwrap_or(false);
    done(c, Op::Keep { from: parent(c)?, record: Secret(text(c, "record")?), new })
}

fn drop_account(c: &Ctx) -> Handled {
    done(c, Op::Drop { from: parent(c)?, account: text(c, "account")? })
}

fn receipt(c: &Ctx) -> Handled {
    let Reply::Receipt(r) = call(c, Op::Receipt { from: parent(c)?, id: text(c, "id")? })? else {
        return Err(unexpected());
    };
    data(json!({ "receipt": r }))
}

fn ask(c: &Ctx) -> Handled {
    let op = serde_json::from_str(c.params.required("op")?).map_err(|_| "“op” is not known here.")?;
    let Reply::Mail(reply) = call(c, Op::Ask { from: parent(c)?, account: text(c, "account")?, op: Box::new(op) })?
    else {
        return Err(unexpected());
    };
    // As text, because its form is different for each question.
    let reply = serde_json::to_string(&reply).map_err(|_| unexpected())?;
    data(json!({ "reply": reply }))
}

// ---- the group ----

fn member(reply: Reply) -> Handled {
    let Reply::Member(m) = reply else { return Err(unexpected()) };
    data(json!({ "name": m.name, "user": m.user, "signature": m.signature }))
}

/// Our own parameter: the key of a server that no authority vouches for.
const FINGERPRINT: &str = "tls_fingerprint";

fn add_member(c: &Ctx) -> Handled {
    let (name, user, key) = (text(c, "name")?, text(c, "user")?, Secret(text(c, "key")?));
    member(call(c, Op::AddMember { name, user, key, fingerprint: maybe(c, FINGERPRINT) })?)
}

fn change_member(c: &Ctx) -> Handled {
    let (user, key) = (maybe(c, "user"), maybe(c, "key").map(Secret));
    member(call(c, Op::ChangeMember { name: text(c, "name")?, user, key, fingerprint: maybe(c, FINGERPRINT) })?)
}

fn remove_member(c: &Ctx) -> Handled {
    member(call(c, Op::RemoveMember { name: text(c, "name")? })?)
}

fn members(c: &Ctx) -> Handled {
    let Reply::Members(all) = call(c, Op::Members)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|m| (m.name, json!({ "user": m.user, "signature": m.signature })));
    data(panelkeel_api::object(rows))
}

fn push(c: &Ctx) -> Handled {
    let Reply::Pushed(all) = call(c, Op::Push { name: maybe(c, "name") })? else { return Err(unexpected()) };
    data(json!({ "servers": all }))
}

/// These are documented with their results beside the reason.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    if !matches!(function, "add_configclusterserver" | "delete_configclusterserver" | "update_configclusterserver") {
        return;
    }
    let Some(Value::Object(mut found)) = answer.as_object_mut().and_then(|a| a.remove("data")) else { return };
    if function == "delete_configclusterserver" {
        found.retain(|name, _| name == "name");
    }
    if let Some(metadata) = answer["metadata"].as_object_mut() {
        metadata.extend(found);
    }
}
