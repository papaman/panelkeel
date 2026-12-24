//! `DirectoryPrivacy` and `DirectoryIndexes`: what the `.htaccess` of a folder
//! asks of visitors and shows them.

use crate::{Ctx, Handled, Handler, Stop, api2, fileman, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::files::{Reply as FilesReply, Work as FilesWork, folders::*};
use serde_json::{Value, json};

pub const PRIVACY: &[(&str, Handler)] = &[
    ("add_user", |c| {
        let password = Secret(c.params.required("password")?.into());
        done(work(c, Work::AddUser { dir: dir(c)?, user: c.params.required("user")?.into(), password })?)
    }),
    ("configure_directory_protection", |c| {
        let on = c.params.flag("enabled")?.ok_or("The “enabled” parameter is missing.")?;
        // Documented: only used to turn it on.
        let name = if on { Some(c.params.required("authname")?.to_owned()) } else { None };
        Ok(privacy(&folder(c, Work::Protect { dir: dir(c)?, name })?))
    }),
    ("delete_user", |c| done(work(c, Work::DeleteUser { dir: dir(c)?, user: c.params.required("user")?.into() })?)),
    ("is_directory_protected", |c| Ok(privacy(&folder(c, Work::Look { dir: dir(c)? })?))),
    ("list_directories", |c| around(c, privacy)),
    ("list_users", |c| Ok(json!(users(c)?))),
];
pub const INDEXES: &[(&str, Handler)] = &[
    ("get_indexing", |c| Ok(json!(index_name(folder(c, Work::Look { dir: dir(c)? })?.index)))),
    ("list_directories", |c| around(c, |f| json!({ "index_type": index_name(f.index) }))),
    ("set_indexing", |c| {
        let name = c.params.required("type")?;
        let all = [Index::Inherit, Index::Off, Index::Plain, Index::Detailed];
        let index = all.into_iter().find(|i| index_name(*i) == name);
        let index = index.ok_or("“type” must be inherit, disabled, standard or fancy.")?;
        Ok(json!(index_name(folder(c, Work::List { dir: dir(c)?, index })?.index)))
    }),
];
pub(crate) const API2: &[(&str, api2::Handler)] = &[("listuser", rows), ("listusers", rows)];

fn work(c: &Ctx, work: Work) -> Result<Reply, Stop> {
    match fileman::work(c, FilesWork::Folder(work))? {
        FilesReply::Folder(reply) => Ok(*reply),
        _ => Err(unexpected()),
    }
}

fn dir(c: &Ctx) -> Result<String, String> {
    c.params.required("dir").map(str::to_owned)
}

fn folder(c: &Ctx, what: Work) -> Result<Folder, Stop> {
    match work(c, what)? {
        Reply::Folder(folder) => Ok(folder),
        _ => Err(unexpected()),
    }
}

fn users(c: &Ctx) -> Result<Vec<String>, Stop> {
    match work(c, Work::Users { dir: dir(c)? })? {
        Reply::Users(users) => Ok(users),
        _ => Err(unexpected()),
    }
}

fn rows(c: &Ctx) -> api2::Rows {
    Ok(users(c)?.into_iter().map(|user| json!({ "user": user })).collect())
}

/// The documentation says that there is an object, and nothing of what is in it.
fn done(_: Reply) -> Handled {
    Ok(json!({}))
}

fn privacy(f: &Folder) -> Value {
    json!({
        "auth_name": f.name, "auth_type": if f.protected { "Basic" } else { "None" },
        "passwd_file": f.users_file, "protected": f.protected as u8,
    })
}

fn index_name(index: Index) -> &'static str {
    match index {
        Index::Inherit => "inherit",
        Index::Off => "disabled",
        Index::Plain => "standard",
        Index::Detailed => "fancy",
    }
}

pub(crate) fn around(c: &Ctx, state: impl Fn(&Folder) -> Value) -> Handled {
    let Reply::Around { home, parent, current, children } = work(c, Work::LookAround { dir: dir(c)? })? else {
        return Err(unexpected());
    };
    let row = |f: &Folder| json!({ "path": f.path, "state": state(f) });
    Ok(json!({
        "home": row(&home), "parent": row(&parent), "current": row(&current),
        "children": children.iter().map(row).collect::<Vec<_>>(),
    }))
}
