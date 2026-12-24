//! Server functions (API 1) for plugins: the documented list of registered
//! applications, and functions of our own for the screen.

mod archive;

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::plugins::{Application, Item, Op, Reply};
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("get_appconfig_application_list", applications),
    ("panelkeel_list_plugins", list),
    ("panelkeel_make_plugin_file", archive::make),
    ("panelkeel_remove_plugin", remove),
    ("panelkeel_unregister_application", unregister),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Plugins(op))? {
        panelkeel_proto::Reply::Plugins(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// The settings that the application has, under their documented names.
pub fn settings(a: &Application) -> Value {
    let mut row = Map::from_iter([("name".to_owned(), json!(a.name))]);
    for (name, value) in [
        ("user", &a.user),
        ("phpConfig", &a.php_config),
        ("entryurl", &a.entry_url),
        ("displayname", &a.display_name),
        ("icon", &a.icon),
        ("target", &a.target),
    ] {
        row.extend(value.as_ref().map(|v| (name.to_owned(), json!(v))));
    }
    for (name, list) in [("acls", &a.acls), ("features", &a.features)] {
        if !list.is_empty() {
            row.insert(name.into(), json!(list));
        }
    }
    row.into()
}

fn applications(c: &Ctx) -> Handled {
    let Reply::Applications(all) = call(c, Op::Applications)? else { return Err(unexpected()) };
    let mut services = json!({ "cpanel": [], "webmail": [], "whostmgr": [] });
    for a in &all {
        for service in &a.services {
            let mut row = settings(a);
            // Documented as one text. Another address is not in this list.
            row["url"] = json!(a.urls.first());
            row["origin"] = json!(format!("/var/cpanel/apps/{}.conf", a.file));
            if let Some(rows) = services[service].as_array_mut() {
                rows.push(row);
            }
        }
    }
    data(services)
}

fn list(c: &Ctx) -> Handled {
    let Reply::Items(items) = call(c, Op::Items)? else { return Err(unexpected()) };
    let (mut groups, mut links) = (vec![], vec![]);
    for i in &items {
        match &i.item {
            Item::Group(g) => groups.push(json!({ "id": g.id, "theme": i.theme, "name": g.name })),
            Item::Link(l) => links.push(json!({
                "id": l.id, "theme": i.theme, "name": l.name, "group": l.group, "uri": l.uri, "feature": l.feature,
            })),
        }
    }
    data(json!({ "groups": groups, "links": links }))
}

fn done(reply: Reply) -> Handled {
    let Reply::Changed(notes) = reply else { return Err(unexpected()) };
    Ok((if notes.is_empty() { "OK".into() } else { format!("OK ({})", notes.join("; ")) }, None, None))
}

fn remove(c: &Ctx) -> Handled {
    let id = vec![c.params.required("id")?.to_owned()];
    let (groups, links) = match c.params.required("type")? {
        "group" => (id, vec![]),
        "link" => (vec![], id),
        _ => return Err("“type” must be “group” or “link”.".into()),
    };
    let theme = c.params.text("theme").unwrap_or("jupiter").into();
    done(call(c, Op::Uninstall { theme, groups, links })?)
}

fn unregister(c: &Ctx) -> Handled {
    done(call(c, Op::Unregister { name: c.params.required("name")?.into() })?)
}
