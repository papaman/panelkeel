//! API 2 `MysqlFE`, `Postgres` and `DBmap`.

use super::{Handler, Rows, all, one, uapi};
use crate::{Ctx, Stop};
use serde_json::{Map, Value, json};

pub const MYSQL: &[(&str, Handler)] = &[
    ("authorizehost", |c| one(uapi(c, "Mysql", "add_host", &[]))),
    ("changedbuserpassword", |c| change(c, "set_password", &[("user", "dbuser")])),
    ("createdb", |c| change(c, "create_database", &[("name", "db")])),
    ("createdbuser", |c| change(c, "create_user", &[("name", "dbuser")])),
    ("dbuserexists", |c| {
        let name = c.params.required("dbuser")?;
        Ok(vec![json!(users(c, "Mysql")?.iter().any(|(user, _)| user == name) as u8)])
    }),
    ("deauthorizehost", |c| one(uapi(c, "Mysql", "delete_host", &[]))),
    ("deletedb", |c| change(c, "delete_database", &[("name", "db")])),
    ("deletedbuser", |c| change(c, "delete_user", &[("name", "dbuser")])),
    ("getalldbsinfo", |c| {
        let row = |d: Database| json!({ "db": d.name, "dbusers": d.users, "size": d.bytes });
        Ok(databases(c, "Mysql")?.into_iter().map(row).collect())
    }),
    ("getalldbusersanddbs", |c| {
        Ok(users(c, "Mysql")?.into_iter().map(|(user, dbs)| json!({ "dbuser": user, "dbs": dbs })).collect())
    }),
    ("getdbuserprivileges", |c| all(privileges(c))),
    ("has_mycnf_for_cpuser", |c| all(uapi(c, "Passwd", "has_user_config_file", &[]))),
    ("getdbusers", |c| match c.params.text("db") {
        Some(name) => Ok(database(c, name)?.users.into_iter().map(Value::from).collect()),
        None => Ok(users(c, "Mysql")?.into_iter().map(|(user, _)| json!(user)).collect()),
    }),
    ("gethosts", |c| Ok(hosts(c)?.into_iter().map(Value::from).collect())),
    ("getmysqlprivileges", |c| known(c, |name, _| json!(name))),
    ("getmysqlserverprivileges", |c| known(c, |name, what| json!({ "privilege": name, "description": what }))),
    ("listdbs", |c| list_databases(c, "Mysql")),
    ("listdbsbackup", |c| Ok(databases(c, "Mysql")?.into_iter().map(|d| json!({ "db": d.name })).collect())),
    ("listhosts", |c| {
        // “%” stands for any part of a name, and is the only letter here that an address does not take.
        Ok(hosts(c)?.into_iter().map(|h| json!({ "uri_host": h.replace('%', "%25"), "host": h })).collect())
    }),
    ("listusers", |c| {
        let row =
            |u: &Value| json!({ "user": u["user"], "shortuser": u["shortuser"], "dblist": pairs(u, "databases") });
        Ok(all(uapi(c, "Mysql", "list_users", &[]))?.iter().map(row).collect())
    }),
    ("listusersindb", |c| Ok(database(c, c.params.required("db")?)?.pairs())),
    ("revokedbuserprivileges", |c| change(c, "revoke_access_to_database", BOTH)),
    ("setdbuserprivileges", |c| change(c, "set_privileges_on_database", BOTH)),
    ("userdbprivs", |c| {
        let has = all(privileges(c))?;
        // Undocumented for those that the user does not have. The example leaves them out.
        let row: Map<_, _> = has.iter().filter_map(|p| Some((p.as_str()?.to_owned(), json!(1)))).collect();
        Ok(vec![Value::Object(row)])
    }),
];

pub const POSTGRES: &[(&str, Handler)] = &[
    ("listdbs", |c| list_databases(c, "Postgresql")),
    ("listusers", |c| {
        let row = |(user, dbs): (String, Vec<String>)| {
            let list: Vec<_> = dbs.iter().map(|db| json!({ "db": db, "user": user })).collect();
            json!({ "user": user, "dblist": list })
        };
        Ok(users(c, "Postgresql")?.into_iter().map(row).collect())
    }),
    ("listusersindb", |c| {
        let wanted = c.params.text("db");
        let found = databases(c, "Postgresql")?.into_iter().filter(|d| wanted.is_none_or(|w| w == d.name));
        Ok(found.flat_map(|d| d.pairs()).collect())
    }),
    ("userexists", |c| {
        let name = c.params.required("user")?;
        Ok(vec![json!({ "userexists": users(c, "Postgresql")?.iter().any(|(user, _)| user == name) as u8 })])
    }),
];

pub const DB_MAP: &[(&str, Handler)] = &[
    ("status", |c| {
        let prefix = &uapi(c, "Mysql", "get_restrictions", &[])?["prefix"];
        Ok(vec![json!({ "prefix": prefix.as_str().is_some_and(|p| !p.is_empty()) as u8 })])
    }),
    ("version", |c| {
        let row = uapi(c, "StatsBar", "get_stats", &[("display", "cpanelversion")])?;
        Ok(vec![json!({ "version": row[0]["value"] })])
    }),
];

const BOTH: &[(&str, &str)] = &[("database", "db"), ("user", "dbuser")];

/// UAPI's name of each parameter, and the name here.
fn change(c: &Ctx, function: &str, names: &[(&'static str, &str)]) -> Rows {
    let mut more = vec![];
    for (newer, older) in names {
        more.push((*newer, c.params.required(older)?));
    }
    one(uapi(c, "Mysql", function, &more))
}

struct Database {
    name: String,
    bytes: u64,
    users: Vec<String>,
}

impl Database {
    fn pairs(&self) -> Vec<Value> {
        self.users.iter().map(|user| json!({ "db": self.name, "user": user })).collect()
    }
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|v| Some(v.as_str()?.to_owned())).collect()
}

fn databases(c: &Ctx, module: &str) -> Result<Vec<Database>, Stop> {
    let row = |d: Value| Database {
        name: d["database"].as_str().unwrap_or_default().into(),
        bytes: d["disk_usage"].as_u64().unwrap_or_default(),
        users: texts(&d["users"]),
    };
    Ok(all(uapi(c, module, "list_databases", &[]))?.into_iter().map(row).collect())
}

fn database(c: &Ctx, name: &str) -> Result<Database, Stop> {
    let found = databases(c, "Mysql")?.into_iter().find(|d| d.name == name);
    found.ok_or_else(|| format!("There is no database “{}”.", name.escape_debug()).into())
}

/// Every user with its databases.
fn users(c: &Ctx, module: &str) -> Result<Vec<(String, Vec<String>)>, Stop> {
    let mut out = vec![];
    let all_databases = databases(c, module)?;
    for user in all(uapi(c, module, "list_users", &[]))? {
        // One module lists names and the other one objects.
        let Some(name) = user.as_str().or(user["user"].as_str()) else { continue };
        let has = all_databases.iter().filter(|d| d.users.iter().any(|u| u == name));
        out.push((name.to_owned(), has.map(|d| d.name.clone()).collect()));
    }
    Ok(out)
}

fn pairs(user: &Value, list: &str) -> Vec<Value> {
    texts(&user[list]).iter().map(|db| json!({ "db": db, "user": user["user"] })).collect()
}

fn list_databases(c: &Ctx, module: &str) -> Rows {
    let pattern = match c.params.text("regex") {
        Some(text) => Some(regex::Regex::new(text).map_err(|_| "“regex” is not a valid regular expression.")?),
        None => None,
    };
    let mut found = databases(c, module)?;
    found.retain(|d| pattern.as_ref().is_none_or(|p| p.is_match(&d.name)));
    let row = |d: Database| {
        json!({
            "db": d.name, "size": d.bytes, "sizemeg": format!("{:.2}", d.bytes as f64 / 1048576.0),
            "usercount": d.users.len(), "userlist": d.pairs(),
        })
    };
    Ok(found.into_iter().map(row).collect())
}

fn privileges(c: &Ctx) -> crate::Handled {
    let which = [("database", c.params.required("db")?), ("user", c.params.required("dbuser")?)];
    uapi(c, "Mysql", "get_privileges_on_database", &which)
}

fn hosts(c: &Ctx) -> Result<Vec<String>, Stop> {
    let notes = uapi(c, "Mysql", "get_host_notes", &[])?;
    Ok(notes.as_object().into_iter().flat_map(|n| n.keys().cloned()).collect())
}

/// The privileges that a customer can give, which are the same for every account.
fn known(c: &Ctx, row: fn(&str, &str) -> Value) -> Rows {
    // Asks the server, so that only accounts with databases get an answer.
    uapi(c, "Mysql", "get_restrictions", &[])?;
    Ok(PRIVILEGES.iter().map(|(name, what)| row(name, what)).collect())
}

const PRIVILEGES: &[(&str, &str)] = &[
    ("ALTER", "Change the structure of tables"),
    ("ALTER ROUTINE", "Change and remove procedures and functions"),
    ("CREATE", "Make tables"),
    ("CREATE ROUTINE", "Make procedures and functions"),
    ("CREATE TEMPORARY TABLES", "Make tables that last for one connection"),
    ("CREATE VIEW", "Make views"),
    ("DELETE", "Remove rows"),
    ("DROP", "Remove tables and views"),
    ("EVENT", "Make events that run at a set time"),
    ("EXECUTE", "Run procedures and functions"),
    ("INDEX", "Make and remove indexes"),
    ("INSERT", "Add rows"),
    ("LOCK TABLES", "Lock tables against other connections"),
    ("REFERENCES", "Make foreign keys"),
    ("SELECT", "Read rows"),
    ("SHOW VIEW", "See how views were made"),
    ("TRIGGER", "Make and remove triggers"),
    ("UPDATE", "Change rows"),
];
