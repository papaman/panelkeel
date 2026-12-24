//! Talks to PostgreSQL on this machine through its own client program.
//!
//! The client runs as the server's own system user, which the server knows by
//! its socket. SQL goes in on standard input, never in an argument. Names are
//! quoted, and the client's own commands do not work inside quotes.

use super::{Roles, System};
use crate::db::{Conversation, Fault, converse};
use crate::record;
use crate::system::Linux;
use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const CLIENT: &str = "/usr/bin/psql";
/// Where the panel's own statements run. Customers cannot connect to it.
const HOME: &str = "postgres";
/// One customer's program must not use up every connection.
const CONNECTIONS: u8 = 30;
/// Passwords never reach the server's log, and a customer's objects never replace the server's own.
const OPTIONS: &str = "-c log_statement=none -c log_min_duration_statement=-1 -c log_min_error_statement=panic \
-c standard_conforming_strings=on -c password_encryption=scram-sha-256 -c search_path=pg_catalog \
-c lock_timeout=10s -c statement_timeout=60s -c client_min_messages=warning";

/// A quoted string.
fn text(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// A quoted name.
fn name(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn list(values: &[&str]) -> String {
    values.iter().map(|v| text(v)).collect::<Vec<_>>().join(", ")
}

/// Runs statements in one database, in order, until one fails. Returns the rows of all of them.
fn sql(database: &str, statements: &str) -> Result<Vec<Vec<String>>, Fault> {
    if !Path::new(CLIENT).exists() {
        return Fault::say("This server has no PostgreSQL.");
    }
    let Some(server) = crate::session::entry("/etc/passwd", "postgres")? else {
        return Fault::say("This server has no PostgreSQL.");
    };
    let id = |at: usize| server.get(at).and_then(|v| v.parse::<u32>().ok()).filter(|id| *id != 0);
    let (Some(uid), Some(gid)) = (id(2), id(3)) else { return Fault::say("The user “postgres” is not usable.") };
    let args = ["--no-psqlrc", "--no-password", "--quiet", "--tuples-only", "--no-align", "--field-separator=\t"];
    let args = [&args[..], &["--set=ON_ERROR_STOP=1", "--set=VERBOSITY=sqlstate"]].concat();
    let note = record::Command::new(CLIENT, &args);
    let mut command = Command::new("/usr/bin/timeout");
    command.args(["--kill-after=5", "75", CLIENT]).args(&args).env_clear();
    let from = |key, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
    command
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .env("PGHOST", from("PANELKEEL_PG_SOCKET", "/run/postgresql"))
        .env("PGPORT", from("PANELKEEL_PG_PORT", "5432"))
        .env("PGUSER", "postgres")
        // Not as an argument, where some names would be read as connection settings.
        .env("PGDATABASE", database)
        .env("PGCLIENTENCODING", "UTF8")
        .env("PGOPTIONS", OPTIONS)
        .uid(uid)
        .gid(gid);
    let Conversation { status, out, errors } = converse(note, &mut command, statements)?;
    if status.success() {
        return Ok(out.lines().map(|l| l.split('\t').map(str::to_owned).collect()).collect());
    }
    // Only the number of an error, because its text can quote the statement.
    let state = errors.lines().find_map(|l| l.split_once("ERROR:  ")).map_or("", |(_, s)| s.trim());
    match (status.code(), state) {
        (Some(124), _) | (_, "55006" | "55P03" | "57014") => Fault::say("The database is busy. Try again later."),
        (Some(2), _) => {
            panelkeel_log::warn!("PostgreSQL: {}", errors.lines().next().unwrap_or_default());
            Fault::say("PostgreSQL is not running, or did not answer.")
        }
        (_, "42P04" | "42710") => {
            Fault::say("This name already exists on the server, but the panel did not create it.")
        }
        _ => Err(Fault::Sql(0, format!("PostgreSQL reported {state}"))),
    }
}

fn column(rows: Vec<Vec<String>>) -> Vec<String> {
    rows.into_iter().filter_map(|r| r.into_iter().next()).collect()
}

/// Ends connections and waits until they are gone. `which` compares names in pg_stat_activity.
fn disconnect(which: &str) -> Result<(), Fault> {
    let end = format!("SELECT pid FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND ({which});");
    let kill = end.replacen("SELECT pid", "SELECT pg_terminate_backend(pid)", 1);
    for _ in 0..50 {
        sql(HOME, &kill)?;
        if sql(HOME, &end)?.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Fault::say("A connection to the database could not be ended. Try again later.")
}

/// Removes a role, and first everything that ties it to a database: what it
/// owns, and privileges that anybody gave it.
fn drop_role(role: &str, all: &Roles) -> Result<(), Fault> {
    let tied = format!(
        "SELECT DISTINCT d.datname FROM pg_shdepend s JOIN pg_database d ON d.oid = s.dbid \
         JOIN pg_roles r ON r.oid = s.refobjid WHERE s.refclassid = 'pg_authid'::regclass AND r.rolname = {};",
        text(role)
    );
    for database in column(sql(HOME, &tied)?) {
        // A database that the panel does not know belongs to an administrator.
        let heir = all.get(&database).map_or("postgres", String::as_str);
        sql(&database, &clean(role, heir))?;
    }
    sql(HOME, &format!("DROP ROLE IF EXISTS {};", name(role))).map(|_| ())
}

fn clean(role: &str, heir: &str) -> String {
    format!("REASSIGN OWNED BY {r} TO {}; DROP OWNED BY {r};", name(heir), r = name(role))
}

fn role_exists(role: &str) -> Result<bool, Fault> {
    Ok(!sql(HOME, &format!("SELECT 1 FROM pg_roles WHERE rolname = {};", text(role)))?.is_empty())
}

fn create_user(user: &str, how: &str) -> Result<(), Fault> {
    // The databases of the server itself are open to everybody at first.
    let statements = format!(
        "REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC;\n\
         CREATE ROLE {} CONNECTION LIMIT {CONNECTIONS} {how};",
        name(user)
    );
    sql(HOME, &statements).map(|_| ())
}

impl System for Linux {
    fn pg_create(&mut self, database: &str, role: &str) -> Result<(), Fault> {
        let (d, r) = (name(database), name(role));
        // The database itself stays with the server's own user, so that customers cannot
        // drop it or change its settings. C.UTF-8 exists everywhere and never changes its order.
        sql(
            HOME,
            &format!(
                "CREATE DATABASE {d} TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';\n\
                 REVOKE ALL ON DATABASE {d} FROM PUBLIC;"
            ),
        )?;
        let rest =
            sql(HOME, &format!("CREATE ROLE {r} NOLOGIN; GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {d} TO {r};"))
                .and_then(|_| {
                    sql(
                        database,
                        &format!("ALTER SCHEMA public OWNER TO {r}; REVOKE ALL ON SCHEMA public FROM PUBLIC;"),
                    )
                });
        if let Err(e) = rest {
            crate::db::undo("the new database", self.pg_drop(database, role, &Roles::new()));
            return Err(e);
        }
        Ok(())
    }

    fn pg_drop(&mut self, database: &str, role: &str, others: &Roles) -> Result<(), Fault> {
        sql(HOME, &format!("DROP DATABASE IF EXISTS {} WITH (FORCE);", name(database)))?;
        if role_exists(role)? { drop_role(role, others) } else { Ok(()) }
    }

    fn pg_rename(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        let closed = |database: &str, limit: i8| {
            sql(HOME, &format!("ALTER DATABASE {} CONNECTION LIMIT {limit};", name(database))).map(|_| ())
        };
        closed(from, 0)?;
        let done = disconnect(&format!("datname = {}", text(from)))
            .and_then(|()| sql(HOME, &format!("ALTER DATABASE {} RENAME TO {};", name(from), name(to))).map(|_| ()));
        let opened = closed(if done.is_ok() { to } else { from }, -1);
        done.and(opened)
    }

    fn pg_rename_again(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        let there = sql(HOME, &format!("SELECT 1 FROM pg_database WHERE datname = {};", text(from)))?;
        if !there.is_empty() {
            return self.pg_rename(from, to);
        }
        // It could have stopped before the database was opened again.
        sql(HOME, &format!("ALTER DATABASE {} CONNECTION LIMIT -1;", name(to))).map(|_| ())
    }

    fn pg_user_there(&self, user: &str) -> Result<bool, Fault> {
        Ok(!sql(HOME, &format!("SELECT 1 FROM pg_roles WHERE rolname = {};", text(user)))?.is_empty())
    }

    fn pg_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault> {
        let query =
            format!("SELECT datname, pg_database_size(oid) FROM pg_database WHERE datname IN ({});", list(names));
        let rows = sql(HOME, &query)?.into_iter().filter_map(|r| <[String; 2]>::try_from(r).ok());
        Ok(rows.filter_map(|[n, size]| Some((n, size.parse().ok()?))).collect())
    }

    fn pg_user_create(&mut self, user: &str, password: &str, locked: bool) -> Result<(), Fault> {
        let login = if locked { "NOLOGIN" } else { "LOGIN" };
        create_user(user, &format!("{login} PASSWORD {}", text(password)))
    }

    /// Without a password, only the server's rule for its socket (“peer”) lets anyone in.
    fn pg_login_create(&mut self, user: &str) -> Result<(), Fault> {
        create_user(user, "LOGIN PASSWORD NULL")
    }

    fn pg_user_drop(&mut self, user: &str, all: &Roles) -> Result<(), Fault> {
        if !role_exists(user)? {
            return Ok(());
        }
        self.pg_users_lock(&[user], true)?;
        drop_role(user, all)
    }

    fn pg_user_rename(&mut self, from: &str, to: &str) -> Result<(), Fault> {
        sql(HOME, &format!("ALTER ROLE {} RENAME TO {};", name(from), name(to))).map(|_| ())
    }

    fn pg_user_hash(&self, user: &str) -> Result<Option<String>, Fault> {
        let rows = sql(HOME, &format!("SELECT rolpassword FROM pg_authid WHERE rolname = {};", text(user)))?;
        Ok(column(rows).into_iter().next().filter(|h| super::copy::is_hash(h)))
    }

    fn pg_user_password(&mut self, user: &str, password: &str) -> Result<(), Fault> {
        sql(HOME, &format!("ALTER ROLE {} PASSWORD {};", name(user), text(password))).map(|_| ())
    }

    fn pg_users_lock(&mut self, users: &[&str], locked: bool) -> Result<(), Fault> {
        if users.is_empty() {
            return Ok(());
        }
        let login = if locked { "NOLOGIN" } else { "LOGIN" };
        let statements: String = users.iter().map(|u| format!("ALTER ROLE {} {login};\n", name(u))).collect();
        sql(HOME, &statements)?;
        if locked { disconnect(&format!("usename IN ({})", list(users))) } else { Ok(()) }
    }

    fn pg_access(&mut self, database: &str, role: &str, user: &str, allowed: bool) -> Result<(), Fault> {
        let (d, r, u) = (name(database), name(role), name(user));
        if allowed {
            // The setting makes everything the user creates belong to the shared role from the start.
            return sql(HOME, &format!("GRANT {r} TO {u}; ALTER ROLE {u} IN DATABASE {d} SET role TO {};", text(role)))
                .map(|_| ());
        }
        sql(HOME, &format!("REVOKE {r} FROM {u}; ALTER ROLE {u} IN DATABASE {d} RESET ALL;"))?;
        disconnect(&format!("usename = {} AND datname = {}", text(user), text(database)))?;
        // What the user made with the setting switched off.
        sql(database, &clean(user, role)).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_cannot_be_left() {
        assert_eq!(text("a'b\\"), "'a''b\\'");
        assert_eq!(name("a\"b"), "\"a\"\"b\"");
        assert_eq!(list(&["a", "b'"]), "'a', 'b'''");
    }
}
