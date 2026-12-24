//! UAPI `Mysql`: databases and database users of one account.

use crate::{Ctx, Handled, Handler, Stop};
use panelkeel_proto::{Op, Reply, Secret, db};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_host", add_host),
    ("add_host_note", add_host_note),
    ("check_database", check_database),
    ("create_database", create_database),
    ("create_user", create_user),
    ("delete_database", delete_database),
    ("delete_host", delete_host),
    ("delete_user", delete_user),
    ("dump_database_schema", dump_database_schema),
    ("get_host_notes", get_host_notes),
    ("get_privileges_on_database", get_privileges),
    ("get_restrictions", get_restrictions),
    ("get_server_information", get_server_information),
    ("list_databases", list_databases),
    ("list_routines", list_routines),
    ("list_users", list_users),
    ("locate_server", locate_server),
    ("rename_database", rename_database),
    ("rename_user", rename_user),
    ("repair_database", repair_database),
    ("revoke_access_to_database", revoke_access),
    ("set_password", set_password),
    ("set_privileges_on_database", set_privileges),
    ("setup_db_and_user", setup_db_and_user),
    ("update_privileges", update_privileges),
];

fn call(c: &Ctx, op: db::Op) -> Result<db::Reply, Stop> {
    match c.call(Op::Db(op))? {
        Reply::Db(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn unexpected() -> Stop {
    "The server's account service sent an unexpected answer.".into()
}

/// The `data` of functions that only do something is documented as null.
fn done(c: &Ctx, op: db::Op) -> Handled {
    call(c, op).map(|_| Value::Null)
}

fn account(c: &Ctx) -> String {
    c.user.into()
}

fn required(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn prefix_size(c: &Ctx) -> Result<u8, Stop> {
    match c.params.text("prefix-size") {
        None | Some("16") => Ok(16),
        Some("8") => Ok(8),
        Some(_) => Err("The “prefix-size” parameter must be 8 or 16.".into()),
    }
}

fn restrictions(c: &Ctx) -> Result<db::Reply, Stop> {
    call(c, db::Op::Restrictions { account: account(c) })
}

fn add_host(c: &Ctx) -> Handled {
    match call(c, db::Op::AddHost { account: account(c), host: required(c, "host")? })? {
        db::Reply::HostAdded { open: true } => {}
        db::Reply::HostAdded { open: false } => c.warn(
            "The host was added, but the database server accepts no connections from other computers yet. \
             The server's administrator can change that.",
        ),
        _ => return Err(unexpected()),
    }
    Ok(Value::Null)
}

fn add_host_note(c: &Ctx) -> Handled {
    // An empty note removes the old one, so it is not the same as a missing one.
    let note = c.params.get("note").ok_or("The “note” parameter is required.")?.into();
    done(c, db::Op::SetHostNote { account: account(c), host: required(c, "host")?, note })
}

fn delete_host(c: &Ctx) -> Handled {
    match call(c, db::Op::RemoveHost { account: account(c), host: required(c, "host")? })? {
        db::Reply::HostRemoved { broken: 0 } => {}
        db::Reply::HostRemoved { broken } => c.warn(format!(
            "{broken} views, routines, triggers or events were made from this host and stop working. Make them again."
        )),
        _ => return Err(unexpected()),
    }
    Ok(Value::Null)
}

fn get_host_notes(c: &Ctx) -> Handled {
    match call(c, db::Op::Hosts { account: account(c) })? {
        db::Reply::Hosts(all) => Ok(json!(all)),
        _ => Err(unexpected()),
    }
}

fn create_database(c: &Ctx) -> Handled {
    done(c, db::Op::CreateDatabase { account: account(c), name: required(c, "name")?, prefix_size: prefix_size(c)? })
}

fn create_user(c: &Ctx) -> Handled {
    done(
        c,
        db::Op::CreateUser {
            account: account(c),
            name: required(c, "name")?,
            password: Secret(required(c, "password")?),
            prefix_size: prefix_size(c)?,
        },
    )
}

fn delete_database(c: &Ctx) -> Handled {
    done(c, db::Op::DeleteDatabase { account: account(c), name: required(c, "name")? })
}

fn delete_user(c: &Ctx) -> Handled {
    done(c, db::Op::DeleteUser { account: account(c), name: required(c, "name")? })
}

fn rename_database(c: &Ctx) -> Handled {
    let (from, to) = (required(c, "oldname")?, required(c, "newname")?);
    done(c, db::Op::RenameDatabase { account: Some(account(c)), from, to })
}

fn rename_user(c: &Ctx) -> Handled {
    let (from, to) = (required(c, "oldname")?, required(c, "newname")?);
    done(c, db::Op::RenameUser { account: Some(account(c)), from, to })
}

fn set_password(c: &Ctx) -> Handled {
    let password = Secret(required(c, "password")?);
    call(c, db::Op::SetPassword { account: Some(account(c)), name: required(c, "user")?, password })?;
    Ok(json!({ "failures": [] }))
}

fn set_privileges(c: &Ctx) -> Handled {
    // Documented as optional, but not what happens without it. Undocumented: refused.
    let privileges = required(c, "privileges")?.split(',').map(str::to_owned).collect();
    done(
        c,
        db::Op::SetPrivileges {
            account: account(c),
            database: required(c, "database")?,
            user: required(c, "user")?,
            privileges,
        },
    )
}

fn revoke_access(c: &Ctx) -> Handled {
    let (database, user) = (required(c, "database")?, required(c, "user")?);
    done(c, db::Op::SetPrivileges { account: account(c), database, user, privileges: vec![] })
}

fn update_privileges(c: &Ctx) -> Handled {
    done(c, db::Op::Reapply { account: account(c) })
}

fn get_privileges(c: &Ctx) -> Handled {
    let (database, user) = (required(c, "database")?, required(c, "user")?);
    names(call(c, db::Op::Privileges { account: account(c), database, user })?)
}

fn list_routines(c: &Ctx) -> Handled {
    let user = c.params.text("database_user").map(Into::into);
    names(call(c, db::Op::Routines { account: account(c), user })?)
}

fn names(reply: db::Reply) -> Handled {
    if let db::Reply::Names(all) = reply { Ok(json!(all)) } else { Err(unexpected()) }
}

fn get_restrictions(c: &Ctx) -> Handled {
    let db::Reply::Restrictions { prefix, database_length, user_length } = restrictions(c)? else {
        return Err(unexpected());
    };
    Ok(json!({
        "prefix": prefix, "max_database_name_length": database_length, "max_username_length": user_length,
    }))
}

/// Version, host, and whether it is another machine.
fn server(c: &Ctx) -> Result<(String, String, bool), Stop> {
    match call(c, db::Op::Server { account: Some(account(c)) })? {
        db::Reply::Server { version, host, remote } => Ok((version, host, remote)),
        _ => Err(unexpected()),
    }
}

pub(crate) fn server_version(c: &Ctx) -> Result<String, Stop> {
    Ok(server(c)?.0)
}

fn get_server_information(c: &Ctx) -> Handled {
    let (version, host, remote) = server(c)?;
    Ok(json!({ "host": host, "is_remote": u8::from(remote), "version": version }))
}

fn locate_server(c: &Ctx) -> Handled {
    let (_, host, remote) = server(c)?;
    // Undocumented for a local server: the name that programs connect to.
    Ok(json!({ "is_remote": u8::from(remote), "remote_host": host }))
}

fn list_databases(c: &Ctx) -> Handled {
    let db::Reply::Databases(all) = call(c, db::Op::Databases { account: account(c) })? else {
        return Err(unexpected());
    };
    let row = |d: db::Database| json!({ "database": d.name, "disk_usage": d.bytes.unwrap_or(0), "users": d.users });
    Ok(all.into_iter().map(row).collect())
}

fn list_users(c: &Ctx) -> Handled {
    let db::Reply::Users(all) = call(c, db::Op::Users { account: account(c) })? else { return Err(unexpected()) };
    let row = |u: db::DatabaseUser| {
        // The part after the prefix, which has no underscore of its own.
        let short = u.name.strip_prefix(&format!("{}_", c.user)).or(u.name.split_once('_').map(|(_, s)| s));
        json!({ "user": u.name, "shortuser": short.unwrap_or(&u.name), "databases": u.databases })
    };
    Ok(all.into_iter().map(row).collect())
}

fn check(c: &Ctx, repair: bool) -> Handled {
    let op = db::Op::Check { account: account(c), name: required(c, "name")?, repair };
    let db::Reply::Tables(rows) = call(c, op)? else { return Err(unexpected()) };
    Ok(rows.into_iter().map(|m| json!({ "table": m.table, "msg_type": m.kind, "msg_text": m.text })).collect())
}

fn check_database(c: &Ctx) -> Handled {
    check(c, false)
}

fn repair_database(c: &Ctx) -> Handled {
    check(c, true)
}

fn dump_database_schema(c: &Ctx) -> Handled {
    match call(c, db::Op::DumpSchema { account: account(c), name: required(c, "dbname")? })? {
        db::Reply::Text(sql) => Ok(json!(sql)),
        _ => Err(unexpected()),
    }
}

fn setup_db_and_user(c: &Ctx) -> Handled {
    let prefix = c.params.text("prefix").unwrap_or_default().into();
    let db::Reply::Setup { database, user, password, port } = call(c, db::Op::Setup { account: account(c), prefix })?
    else {
        return Err(unexpected());
    };
    Ok(json!({
        "database": database, "database_user": user, "database_user_password": password.0,
        "hostname": "localhost", "port": port.to_string(),
    }))
}
