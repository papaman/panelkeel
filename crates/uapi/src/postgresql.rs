//! UAPI `Postgresql`: PostgreSQL databases and users of one account.

use crate::{Ctx, Handled, Handler, Stop};
use panelkeel_proto::{Op, Reply, Secret, pg};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("create_database", create_database),
    ("create_user", create_user),
    ("delete_database", delete_database),
    ("delete_user", delete_user),
    ("get_restrictions", get_restrictions),
    ("grant_all_privileges", |c| access(c, true)),
    ("list_databases", list_databases),
    ("list_users", list_users),
    ("rename_database", rename_database),
    ("rename_user", rename_user),
    ("rename_user_no_password", rename_user_no_password),
    ("revoke_all_privileges", |c| access(c, false)),
    ("set_password", set_password),
    ("update_privileges", update_privileges),
];

fn call(c: &Ctx, op: pg::Op) -> Result<pg::Reply, Stop> {
    match c.call(Op::Pg(op))? {
        Reply::Pg(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn unexpected() -> Stop {
    "The server's account service sent an unexpected answer.".into()
}

/// The `data` of functions that only do something is documented as null.
fn done(c: &Ctx, op: pg::Op) -> Handled {
    call(c, op).map(|_| Value::Null)
}

fn account(c: &Ctx) -> String {
    c.user.into()
}

fn required(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn create_database(c: &Ctx) -> Handled {
    done(c, pg::Op::CreateDatabase { account: account(c), name: required(c, "name")? })
}

fn create_user(c: &Ctx) -> Handled {
    let password = Secret(required(c, "password")?);
    done(c, pg::Op::CreateUser { account: account(c), name: required(c, "name")?, password })
}

fn delete_database(c: &Ctx) -> Handled {
    done(c, pg::Op::DeleteDatabase { account: account(c), name: required(c, "name")? })
}

fn delete_user(c: &Ctx) -> Handled {
    done(c, pg::Op::DeleteUser { account: account(c), name: required(c, "name")? })
}

fn access(c: &Ctx, allowed: bool) -> Handled {
    let (database, user) = (required(c, "database")?, required(c, "user")?);
    done(c, pg::Op::Access { account: account(c), database, user, allowed })
}

fn rename_database(c: &Ctx) -> Handled {
    let (from, to) = (required(c, "oldname")?, required(c, "newname")?);
    done(c, pg::Op::RenameDatabase { account: Some(account(c)), from, to })
}

fn rename(c: &Ctx, password: Option<Secret>) -> Handled {
    let (from, to) = (required(c, "oldname")?, required(c, "newname")?);
    done(c, pg::Op::RenameUser { account: Some(account(c)), from, to, password })
}

fn rename_user(c: &Ctx) -> Handled {
    rename(c, Some(Secret(required(c, "password")?)))
}

fn rename_user_no_password(c: &Ctx) -> Handled {
    rename(c, None)
}

fn set_password(c: &Ctx) -> Handled {
    let password = Secret(required(c, "password")?);
    done(c, pg::Op::SetPassword { account: Some(account(c)), name: required(c, "user")?, password })
}

fn update_privileges(c: &Ctx) -> Handled {
    done(c, pg::Op::Reapply { account: account(c) })
}

fn get_restrictions(c: &Ctx) -> Handled {
    match call(c, pg::Op::Restrictions { account: account(c) })? {
        pg::Reply::Restrictions { prefix, length } => Ok(json!({
            "prefix": prefix, "max_database_name_length": length, "max_username_length": length,
        })),
        _ => Err(unexpected()),
    }
}

fn list_databases(c: &Ctx) -> Handled {
    let pg::Reply::Databases(all) = call(c, pg::Op::Databases { account: account(c) })? else {
        return Err(unexpected());
    };
    let row = |d: pg::Database| json!({ "database": d.name, "disk_usage": d.bytes.unwrap_or(0), "users": d.users });
    Ok(all.into_iter().map(row).collect())
}

fn list_users(c: &Ctx) -> Handled {
    let pg::Reply::Users(all) = call(c, pg::Op::Users { account: account(c) })? else { return Err(unexpected()) };
    Ok(all.into_iter().map(|u| json!(u.name)).collect())
}
