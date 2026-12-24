//! UAPI `CPDAVD`, `CCS` and `DAV`: calendars and address books, and who shares them.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::calendars::{CALENDAR, CONTACTS, Kind, Op, PLAIN_PORT, Properties, Reply, Share, TLS_PORT, User};
use panelkeel_proto::files::Reply as FilesReply;
use panelkeel_proto::files::dav::{Act, Collection, Reply as DavReply, When, Why};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, hash_map::RandomState};
use std::hash::{BuildHasher, Hasher};

pub const CPDAVD: &[(&str, Handler)] = &[
    ("add_delegate", |c| share(c, true, false).map(|()| json!({ "shared": 1 }))),
    ("list_delegates", |c| {
        let mut names: HashMap<String, Vec<Collection>> = HashMap::new();
        // In webmail nobody looks at what others have, so their calendars have only the id.
        let own = c.mailbox();
        let mut rows = vec![];
        for s in state(c)?.1 {
            // Those of all calendars at once have their own functions.
            let Some(calendar) = s.collection else { continue };
            let open = own.as_ref().is_none_or(|o| *o == s.from);
            if open && !names.contains_key(&s.from) {
                names.insert(s.from.clone(), collections(c, &s.from)?);
            }
            let known = names.get(&s.from).into_iter().flatten().find(|x| x.path == calendar);
            let name = known.map(|x| x.properties.name.clone());
            rows.push(json!({
                // Undocumented: a share of a calendar that a program has not made yet has only its id.
                "calname": name.unwrap_or_else(|| calendar.clone()), "calendar": calendar,
                "delegator": s.from, "delegatee": s.to, "readonly": s.read_only as u8,
            }));
        }
        Ok(rows.into())
    }),
    ("list_users", |c| {
        let mut rows = vec![];
        // In webmail, `CCS/list_users` names the others, and nobody sees what they have.
        let own = c.mailbox();
        for user in state(c)?.0.into_iter().filter(|u| own.as_ref().is_none_or(|o| *o == u.login)) {
            let row = |x: Collection| {
                let p = x.properties;
                let kind = match p.kind {
                    Kind::Calendar => "VCALENDAR",
                    Kind::Tasks => "VTODO",
                    Kind::Addressbook => "VADDRESSBOOK",
                };
                let protected = x.path == CALENDAR || x.path == CONTACTS;
                let mut row = json!({
                    "displayname": p.name, "description": p.description, "protected": protected as u8, "type": kind,
                });
                if p.kind != Kind::Addressbook {
                    row["calendar-color"] = json!(p.color);
                }
                (x.path, row)
            };
            let all: Map<_, _> = collections(c, &user.login)?.into_iter().map(row).collect();
            rows.push(json!({ user.login: all }));
        }
        Ok(rows.into())
    }),
    ("manage_collection", manage),
    ("remove_delegate", |c| unshare(c, true).map(|()| json!({ "shared": 0 }))),
    ("update_delegate", |c| share(c, true, true).map(|()| json!({ "shared": 1 }))),
];

/// All calendars and address books of a user at once.
pub const CCS: &[(&str, Handler)] = &[
    ("add_delegate", |c| share(c, false, false).map(|()| Value::Null)),
    ("list_delegates", |c| {
        let all = state(c)?.1.into_iter().filter(|s| s.collection.is_none());
        Ok(all.map(|s| json!({ "delegator": s.from, "delegatee": s.to, "read_only": s.read_only as u8 })).collect())
    }),
    ("list_users", |c| Ok(state(c)?.0.into_iter().map(|u| (u.login, json!(u.uuid))).collect::<Map<_, _>>().into())),
    ("remove_delegate", |c| unshare(c, false).map(|()| Value::Null)),
    ("update_delegate", |c| share(c, false, true).map(|()| Value::Null)),
];

pub const DAV: &[(&str, Handler)] = &[
    ("disable_shared_global_addressbook", |c| common(c, Some(false))),
    ("enable_shared_global_addressbook", |c| common(c, Some(true))),
    ("get_calendar_contacts_config", config),
    ("has_shared_global_addressbook", |c| common(c, None)),
    ("is_dav_service_enabled", |_| Ok(json!({ "enabled": 1 }))),
    ("is_horde_enabled", |_| Ok(json!({ "enabled": 0 }))),
];

fn ask(c: &Ctx, op: Op) -> Result<AnyReply, Stop> {
    c.call(AnyOp::Calendars(op))
}

fn state(c: &Ctx) -> Result<(Vec<User>, Vec<Share>, bool), Stop> {
    match ask(c, Op::Users { account: c.user.into() })? {
        AnyReply::Calendars(Reply::Users { users, shares, common }) => Ok((users, shares, common)),
        _ => Err(unexpected()),
    }
}

/// Without `one`, all collections.
fn share(c: &Ctx, one: bool, replace: bool) -> Result<(), Stop> {
    let p = c.params;
    let from = p.required("delegator")?.to_ascii_lowercase();
    let collection = if one { Some(p.required("calendar")?.to_owned()) } else { None };
    let to = p.required("delegatee")?.into();
    // Undocumented what it is without this parameter. The careful reading: only reading.
    let read_only = match p.flag("readonly")? {
        Some(read_only) => read_only,
        None => {
            c.warn("“readonly” is missing, so the other user can read and not change.");
            true
        }
    };
    if let Some(name) = &collection
        && !collections(c, &from)?.iter().any(|x| x.path == *name)
    {
        return Err(format!("“{from}” has no calendar “{}”.", name.escape_debug()).into());
    }
    let share = Share { from, collection, to, read_only };
    ask(c, Op::Share { account: c.user.into(), share, replace }).map(|_| ())
}

fn unshare(c: &Ctx, one: bool) -> Result<(), Stop> {
    let p = c.params;
    let op = Op::Unshare {
        account: c.user.into(),
        from: p.required("delegator")?.into(),
        collection: if one { Some(p.required("calendar")?.into()) } else { None },
        to: p.required("delegatee")?.into(),
    };
    ask(c, op).map(|_| ())
}

fn work(c: &Ctx, user: &str, act: Act) -> Result<DavReply, Stop> {
    match ask(c, Op::Work { account: c.user.into(), user: user.into(), act })? {
        AnyReply::Files(FilesReply::Dav(DavReply::Refused(why))) => Err(match why {
            Why::Missing => "There is no such collection.",
            Why::Exists => "There is already a collection with this path.",
            Why::Forbidden => {
                "This collection cannot be changed. The first calendar and the first address book always stay."
            }
            Why::Full => "There is no room left on the disk of the account.",
            _ => "The collection could not be changed.",
        }
        .into()),
        AnyReply::Files(FilesReply::Dav(reply)) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn collections(c: &Ctx, user: &str) -> Result<Vec<Collection>, Stop> {
    match work(c, user, Act::Collections)? {
        DavReply::Collections(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// A new name in the usual form. It must be new, not secret.
fn unique() -> String {
    let random = || RandomState::new().build_hasher().finish();
    let h = format!("{:016x}{:016x}", random(), random());
    format!("{}-{}-4{}-8{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..])
}

fn manage(c: &Ctx) -> Handled {
    let p = c.params;
    let user = p.required("account")?.to_ascii_lowercase();
    let kind = p.required("collection_type")?;
    let kind = Kind::from_name(kind).ok_or("“collection_type” must be calendar, tasks or addressbook.")?;
    let action = p.required("action")?;
    if kind == Kind::Addressbook && p.text("calendar-color").is_some() {
        c.warn("“calendar-color” had no effect: an address book has no color.");
    }
    // `/calendars/user@domain/name`, or only the last part of it.
    let path = match p.text("path") {
        Some(path) => {
            let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
            let side = if kind == Kind::Addressbook { "addressbooks" } else { "calendars" };
            match parts.as_slice() {
                [name] => Some(name.to_string()),
                [first, of, name] if *first == side && of.eq_ignore_ascii_case(&user) => Some(name.to_string()),
                _ => return Err(format!("“path” must look like /{side}/{user}/name.").into()),
            }
        }
        None if action == "create" => None,
        None => return Err("The “path” parameter is missing.".into()),
    };
    let text = |name: &str| p.get(name).map(str::to_owned);
    let find = |path: &str| {
        let found = collections(c, &user)?.into_iter().find(|x| x.path == path && x.properties.kind == kind);
        found.ok_or_else(|| Stop::from("There is no such collection."))
    };
    match action {
        "create" => {
            let name = p.required("name")?.to_owned();
            // Documented: the kind and a unique id.
            let path = path.unwrap_or_else(|| format!("{}-{}", kind.name(), unique()));
            let properties = Properties {
                kind,
                name,
                description: text("description").unwrap_or_default(),
                color: text("calendar-color").filter(|_| kind != Kind::Addressbook).unwrap_or_default(),
                others: BTreeMap::new(),
            };
            work(c, &user, Act::Collection { path, properties, new: true })?;
        }
        "update" => {
            let found = find(&path.unwrap_or_default())?;
            let old = found.properties;
            let properties = Properties {
                name: text("name").filter(|n| !n.is_empty()).unwrap_or(old.name),
                description: text("description").unwrap_or(old.description),
                color: text("calendar-color").filter(|_| kind != Kind::Addressbook).unwrap_or(old.color),
                ..old
            };
            work(c, &user, Act::Collection { path: found.path, properties, new: false })?;
        }
        "delete" => {
            let found = find(&path.unwrap_or_default())?;
            work(c, &user, Act::Delete { path: found.path, when: When::default() })?;
        }
        _ => return Err("“action” must be create, update or delete.".into()),
    }
    // Undocumented what this says here. Nothing is shared by it.
    Ok(json!({ "shared": 0 }))
}

fn common(c: &Ctx, on: Option<bool>) -> Handled {
    // It belongs to the account. The name of a mailbox only says who asks.
    let (users, _, shared) = state(c)?;
    if let Some(name) = c.params.text("name")
        && !users.iter().any(|u| u.login == name.to_ascii_lowercase())
    {
        return Err(format!("The account has no user “{}” with calendars.", name.escape_debug()).into());
    }
    if let Some(on) = on {
        ask(c, Op::SetCommon { account: c.user.into(), on })?;
    }
    Ok(json!({ "shared": on.unwrap_or(shared) as u8 }))
}

fn config(c: &Ctx) -> Handled {
    let AnyReply::ServerInfo { hostname, .. } = c.call(AnyOp::ServerInfo)? else { return Err(unexpected()) };
    let user = c.params.text("user").unwrap_or(c.user).to_ascii_lowercase();
    let all = collections(c, &user)?;
    let side = |scheme: &str, port: u16| {
        let server = format!("{scheme}://{hostname}:{port}");
        let list = |contacts: bool| -> Vec<Value> {
            let place = if contacts { "addressbooks" } else { "calendars" };
            let mine = all.iter().filter(|x| (x.properties.kind == Kind::Addressbook) == contacts);
            let row = |x: &Collection| {
                let path = format!("/{place}/{user}/{}/", x.path);
                json!({
                    "name": x.properties.name, "description": x.properties.description,
                    "url": format!("{server}{path}"), "path": path,
                })
            };
            mine.map(row).collect()
        };
        json!({
            "server": hostname, "port": port, "full_server": server, "calendars": list(false), "contacts": list(true),
            // This server has no address that tells only when somebody is busy.
            "free_busy": "",
        })
    };
    let mut ssl = side("https", TLS_PORT);
    // The certificate of the panel is not known here, and no answer is better than a wrong one.
    ssl["is_self_signed"] = Value::Null;
    Ok(json!({
        "user": user, "ssl": ssl,
        // This port only sends programs to the encrypted one.
        "no_ssl": side("http", PLAIN_PORT),
        "activesync": { "enabled": 0, "port": 0, "server": "", "user": user },
    }))
}
