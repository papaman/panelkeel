//! Server functions (API 1) for links to other programs in the menu of
//! customers, and for applications that connect to this server.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::integration::{Group, Link, Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("create_integration_group", create_group),
    ("create_integration_link", create_link),
    ("fetch_connected_application", application),
    ("get_integration_link_user_config", link),
    ("list_connected_applications", applications),
    ("list_integration_groups", |c| names(c, |user| Op::Groups { user }, "group")),
    ("list_integration_links", |c| names(c, |user| Op::Links { user }, "app")),
    ("remove_connected_application", |c| done(c, Op::RemoveApplication { name: text(c, "name")? })),
    ("remove_integration_group", |c| some(c, Op::RemoveGroup { user: text(c, "user")?, id: text(c, "group_id")? })),
    ("remove_integration_link", |c| some(c, Op::RemoveLink { user: text(c, "user")?, app: text(c, "app")? })),
    ("save_connected_application", save),
    ("update_integration_link_token", |c| {
        let token = Secret(text(c, "token")?);
        some(c, Op::SetToken { user: text(c, "user")?, app: text(c, "app")?, token })
    }),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Integration(op))? {
        AnyReply::Integration(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    c.done(AnyOp::Integration(op), "OK")
}

/// Documented with data, but not what is in it.
fn some(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    data(json!({}))
}

fn text(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn order(c: &Ctx) -> Result<i64, Stop> {
    c.params.text("order").map_or(Ok(0), |o| o.parse().map_err(|_| "“order” must be a whole number.".into()))
}

fn create_group(c: &Ctx) -> Handled {
    c.params.required("order")?;
    let group = Group { label: text(c, "label")?, order: order(c)? };
    done(c, Op::SetGroup { user: text(c, "user")?, id: text(c, "group_id")?, group })
}

fn create_link(c: &Ctx) -> Handled {
    let given = |name: &str| c.params.text(name).map(str::to_owned);
    let link = Link {
        implements: text(c, "implements")?,
        label: text(c, "label")?,
        subscriber: text(c, "subscriber_unique_id")?,
        token: Secret(text(c, "token")?),
        sign_in_url: given("autologin_token_url"),
        url: given("url"),
        picture: given("base64_png_image"),
        group: given("group_id"),
        hidden: c.params.flag("hide")?.unwrap_or(false),
        order: order(c)?,
    };
    done(c, Op::SetLink { user: text(c, "user")?, app: text(c, "app")?, link: Box::new(link) })
}

fn link(c: &Ctx) -> Handled {
    let (user, app) = (text(c, "user")?, text(c, "app")?);
    let Reply::Link(l) = call(c, Op::Link { user: user.clone(), app: app.clone() })? else { return Err(unexpected()) };
    // Undocumented: what is not set. Always a text here. The token is not in the documented answer.
    data(json!({ "userconfig": {
        "app": app, "user": user, "implements": l.implements, "label": l.label, "subscriber_unique_id": l.subscriber,
        "autologin_token_url": l.sign_in_url.unwrap_or_default(), "url": l.url.unwrap_or_default(),
        "base64_png_image": l.picture.unwrap_or_default(),
    } }))
}

fn names(c: &Ctx, op: fn(String) -> Op, called: &str) -> Handled {
    let Reply::Names(all) = call(c, op(text(c, "user")?))? else { return Err(unexpected()) };
    // Documented as “links” for groups too.
    data(json!({ "links": all.into_iter().map(|n| json!({ called: n })).collect::<Vec<_>>() }))
}

fn save(c: &Ctx) -> Handled {
    done(c, Op::SaveApplication { name: text(c, "name")?, data: Secret(text(c, "data")?) })
}

/// What was saved, and the documented fields even if nobody saved them.
fn content(saved: &Secret) -> Result<Map<String, Value>, Stop> {
    let mut all: Map<String, Value> = serde_json::from_str(&saved.0).map_err(|_| unexpected())?;
    for name in ["private_key", "public_key", "token_name"] {
        all.entry(name).or_insert_with(|| json!(""));
    }
    all.entry("jwt").or_insert_with(|| json!({}));
    Ok(all)
}

fn application(c: &Ctx) -> Handled {
    let name = text(c, "name")?;
    let Reply::Application(saved) = call(c, Op::Application { name: name.clone() })? else { return Err(unexpected()) };
    let mut all = content(&saved)?;
    if !all.contains_key("privileges_granted") {
        // Undocumented where these come from. The token that the application uses has them.
        let AnyReply::Tokens(tokens) = c.call(AnyOp::ListTokens)? else { return Err(unexpected()) };
        let token = tokens.into_iter().find(|t| all["token_name"] == t.name);
        let granted: Vec<_> = token.into_iter().flat_map(|t| t.acls).collect();
        all.insert("privileges_granted".into(), json!(granted));
    }
    data(json!({ "name": name, "data": all }))
}

fn applications(c: &Ctx) -> Handled {
    let Reply::Applications(all) = call(c, Op::Applications)? else { return Err(unexpected()) };
    let mut rows = vec![];
    for (name, saved) in all {
        let mut row = content(&saved)?;
        row.insert("name".into(), json!(name));
        rows.push(row);
    }
    data(json!({ "list": rows }))
}
