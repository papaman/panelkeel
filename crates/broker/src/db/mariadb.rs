//! Talks to MariaDB through its own client program.
//!
//! On this machine the client signs in as root over the Unix socket. Another
//! server is reached over the way that `far` makes. SQL goes in on standard
//! input, never in an argument. `--binary-mode` switches off the client's own
//! commands, so text from a customer's table name cannot run a program.

use super::far::{self, Far, Remote};
use super::{Fault, PRIVILEGES, Privileges, System};
use crate::record;
use crate::system::Linux;
use panelkeel_proto::db::{Process, TableMessage, Tool};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const CLIENT: &str = "/usr/bin/mariadb";
const DUMP: &str = "/usr/bin/mariadb-dump";
/// The broker serves one request at a time, so nothing may take long.
const SECONDS: &str = "75";
/// An answer must fit into one message to the web service.
const MAX_OUTPUT: u64 = 8 << 20;

/// Known values for everything that changes how the statements below are read.
/// NO_AUTO_CREATE_USER: a GRANT must never create a user without a password.
const SESSION: &str = "SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION', \
lock_wait_timeout = 10, max_statement_time = 60;\n";

pub(super) fn socket() -> String {
    std::env::var("PANELKEEL_DB_SOCKET").unwrap_or_else(|_| panelkeel_places::here().mariadb_socket.into())
}

/// A quoted string.
fn text(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "''"))
}

/// A quoted name of a database or table.
fn name(value: &str) -> String {
    format!("`{}`", value.replace('`', "``"))
}

/// GRANT and REVOKE read a database name as a pattern, so its wildcards are escaped.
pub(super) fn pattern(value: &str) -> String {
    value.replace('\\', "\\\\").replace('_', "\\_").replace('%', "\\%")
}

/// Whether such a pattern covers the database.
pub(super) fn covers(pattern: &str, database: &str) -> bool {
    fn go(p: &[u8], d: &[u8]) -> bool {
        match (p, d) {
            ([], _) => d.is_empty(),
            ([b'%', rest @ ..], _) => (0..=d.len()).any(|n| go(rest, &d[n..])),
            ([b'\\', c, p @ ..], [first, d @ ..]) => c == first && go(p, d),
            ([c, p @ ..], [first, d @ ..]) => (*c == b'_' || c == first) && go(p, d),
            (_, []) => false,
        }
    }
    // The server allows no longer names. Many wildcards would take long.
    pattern.len() > 200 || pattern.matches('%').count() > 4 || go(pattern.as_bytes(), database.as_bytes())
}

fn user(value: &str) -> String {
    at(value, &home())
}

const LOCAL: &str = "localhost";

/// Where programs on this machine come from, as the server sees it. Every other
/// entry of a user is a copy of the one for this host.
fn home() -> String {
    far::current().map_or_else(|| LOCAL.into(), |r| r.seen_as)
}

fn at(value: &str, host: &str) -> String {
    format!("{}@{}", text(value), text(host))
}

/// The hosts from which the server lets this user in, without this machine.
fn hosts(who: &str) -> Result<Vec<String>, Fault> {
    let home = home();
    let who = text(who);
    let query = format!("SELECT Host FROM mysql.global_priv WHERE User = {who} AND BINARY User = {who};");
    Ok(column(sql(&query)?).into_iter().filter(|h| *h != home).collect())
}

/// Gives the user's entries for other hosts the password, lock and privileges
/// of the one for this machine. MariaDB treats each as a user of its own.
fn follow(who: &str) -> Result<(), Fault> {
    let hosts = hosts(who)?;
    if hosts.is_empty() {
        return Ok(());
    }
    let name = text(who);
    // The hash is all that is known of the password. The server writes it with letters, digits and an asterisk.
    let found = sql(&format!(
        "SELECT JSON_VALUE(Priv, '$.plugin'), JSON_VALUE(Priv, '$.authentication_string'), \
         COALESCE(JSON_VALUE(Priv, '$.account_locked'), 0) FROM mysql.global_priv \
         WHERE User = {name} AND BINARY User = {name} AND Host = {};",
        text(&home())
    ))?;
    let Some([plugin, hash, locked]) = found.into_iter().next().and_then(|r| <[String; 3]>::try_from(r).ok()) else {
        return Fault::say("The database user no longer exists on the server.");
    };
    let plain = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_alphanumeric() || b"_*".contains(&c));
    if !plain(&plugin) || !plain(&hash) {
        return Fault::say("The password of this database user is of a kind that cannot be used from other computers.");
    }
    let lock = if ["1", "true"].contains(&locked.as_str()) { "LOCK" } else { "UNLOCK" };
    let grants = all_privileges(who, &home())?;
    for host in &hosts {
        // Locked until the privileges are right too.
        let entry = at(who, host);
        secret_sql(&format!("ALTER USER {entry} IDENTIFIED VIA {plugin} USING {} ACCOUNT LOCK;", text(&hash)))?;
        let there = all_privileges(who, host)?;
        let databases: std::collections::BTreeSet<&String> = grants.keys().chain(there.keys()).collect();
        let none = Privileges::new();
        let mut statements = String::new();
        for d in databases {
            let (new, old) = (grants.get(d).unwrap_or(&none), there.get(d).unwrap_or(&none));
            statements += &difference(d, &entry, old, new);
        }
        sql(&format!("{statements}ALTER USER {entry} ACCOUNT {lock};"))?;
    }
    Ok(())
}

/// Matches one database in information_schema. The first test lets the server
/// open only that database, the second one is exact about upper and lower case.
fn only(column: &str, database: &str) -> String {
    let database = text(database);
    format!("{column} = {database} AND BINARY {column} = {database}")
}

/// Undoes the escapes of the client's batch output.
fn plain(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\\' => match chars.next() {
                Some('n') => '\n',
                Some('t') => '\t',
                Some('0') => '\0',
                Some(other) => other,
                None => '\\',
            },
            other => other,
        });
    }
    out
}

/// Runs a client program and returns its output, or an explained failure.
fn client(at: Option<&Remote>, program: &str, args: &[&str], input: &str) -> Result<String, Fault> {
    if !Path::new(program).exists() {
        return Fault::say("This server has no database server, or not one that is supported (MariaDB).");
    }
    if at.is_none() && super::upgrade::is_busy() {
        return Fault::say("The database server is being upgraded. Try again in some minutes.");
    }
    let server = far::options(at)?;
    // The statements stay out, because they may hold a password.
    let note = record::Command::new(program, args);
    let mut command = Command::new("/usr/bin/timeout");
    command
        .args(["--kill-after=5", SECONDS, program])
        .args(server)
        .arg("--default-character-set=utf8mb4")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C");
    let Conversation { status, out, errors } = converse(note, &mut command, input)?;
    if status.success() {
        return Ok(out);
    }
    if status.code() == Some(124) {
        return Fault::say("The database server took too long to answer.");
    }
    // The client repeats the whole statement before the error; that may hold a password.
    let line = errors.lines().find(|l| l.starts_with("ERROR ") || l.contains("Got error: ")).unwrap_or_default();
    let code = line.split([' ', ':', '(']).find_map(|w| w.parse().ok()).unwrap_or(0);
    match (code, at) {
        (2002 | 2003 | 2006 | 2013, Some(r)) => Err(Fault::Say(far::silence(r))),
        (1045 | 1698 | 2059, Some(r)) => {
            Err(Fault::Say(format!("The database server {} does not accept the user or the password.", r.host)))
        }
        (1130, Some(r)) => {
            Err(Fault::Say(format!("The database server {} does not let this machine connect.", r.host)))
        }
        (2002 | 2003 | 2006 | 2013, _) => Fault::say("The database server is not running, or did not answer."),
        (1205 | 1969 | 3024, _) => Fault::say("The database is busy. Try again later."),
        _ => Err(Fault::Sql(code, line.into())),
    }
}

/// What a client program answered.
pub(crate) struct Conversation {
    pub status: ExitStatus,
    pub out: String,
    pub errors: String,
}

/// Runs a client program with statements on its standard input.
pub(crate) fn converse(note: record::Command, command: &mut Command, input: &str) -> Result<Conversation, Fault> {
    let mut child =
        command.current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let mut out = Vec::new();
    let mut errors = Vec::new();
    // All three at once, because a full pipe would stop the client.
    let read = std::thread::scope(|s| {
        s.spawn(|| stdin.map(|mut p| p.write_all(input.as_bytes())));
        s.spawn(|| stderr.map(|p| p.take(1 << 16).read_to_end(&mut errors)));
        let read = stdout.map_or(Ok(0), |p| p.take(MAX_OUTPUT + 1).read_to_end(&mut out));
        if out.len() as u64 > MAX_OUTPUT {
            let _ = child.kill();
        }
        read
    });
    let status = child.wait()?;
    note.tool(status.success(), "");
    read?;
    if out.len() as u64 > MAX_OUTPUT {
        return Fault::say("The answer of the database server is too large.");
    }
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    Ok(Conversation { status, out: text(&out), errors: text(&errors) })
}

/// Runs statements in order until one fails. Returns the rows of all of them.
fn sql(statements: &str) -> Result<Vec<Vec<String>>, Fault> {
    sql_at(far::current().as_ref(), &format!("{SESSION}{statements}"))
}

/// The same at a given server, without the session's settings, which others than MariaDB do not know.
pub(super) fn sql_at(server: Option<&Remote>, statements: &str) -> Result<Vec<Vec<String>>, Fault> {
    let args = ["--batch", "--skip-column-names", "--binary-mode"];
    let out = client(server, CLIENT, &args, statements)?;
    Ok(out.lines().map(|l| l.split('\t').map(plain).collect()).collect())
}

/// For statements that hold a password: an error text may quote a part of the statement.
fn secret_sql(statement: &str) -> Result<Vec<Vec<String>>, Fault> {
    hidden(sql(statement))
}

fn hidden<T>(answer: Result<T, Fault>) -> Result<T, Fault> {
    match answer {
        Ok(rows) => Ok(rows),
        Err(Fault::Sql(1819, _)) => Fault::say("The database server refused this password. Choose a stronger one."),
        Err(Fault::Sql(code, _)) => Err(Fault::Sql(code, "text left out, because it could show a password".into())),
        Err(other) => Err(other),
    }
}

/// One value per row.
fn column(rows: Vec<Vec<String>>) -> Vec<String> {
    rows.into_iter().filter_map(|r| r.into_iter().next()).collect()
}

/// Ends the users' connections, because an open one keeps the access it had.
fn disconnect(users: &[&str]) -> Result<(), Fault> {
    if users.is_empty() {
        return Ok(());
    }
    let kill: String = users.iter().map(|u| format!("KILL CONNECTION USER {};\n", text(u))).collect();
    let list = users.iter().map(|u| text(u)).collect::<Vec<_>>().join(", ");
    let query = format!("SELECT ID FROM information_schema.PROCESSLIST WHERE USER IN ({list});");
    sql(&kill)?;
    let end = Instant::now() + Duration::from_secs(5);
    while !sql(&query)?.is_empty() {
        if Instant::now() > end {
            return Fault::say("A connection to the database could not be ended. Try again later.");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn tables(database: &str) -> Result<Vec<String>, Fault> {
    let test = only("TABLE_SCHEMA", database);
    let query = format!("SELECT TABLE_NAME FROM information_schema.TABLES WHERE {test} AND TABLE_TYPE <> 'VIEW';");
    sql(&query).map(column)
}

fn there(database: &str) -> Result<bool, Fault> {
    let test = only("SCHEMA_NAME", database);
    Ok(!sql(&format!("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE {test};"))?.is_empty())
}

/// Views, triggers, routines and events: code that RENAME TABLE cannot move.
/// `definer` limits the count to one user's, `host` to those made from one host.
fn code_objects(databases: &[&str], definer: Option<&str>, host: Option<&str>) -> Result<u64, Fault> {
    let mut definer =
        definer.map_or(String::new(), |u| format!(" AND BINARY SUBSTRING_INDEX(DEFINER, '@', 1) = {}", text(u)));
    if let Some(host) = host {
        definer += &format!(" AND SUBSTRING_INDEX(DEFINER, '@', -1) = {}", text(host));
    }
    let mut query = String::new();
    for d in databases {
        for (table, column) in [
            ("VIEWS", "TABLE_SCHEMA"),
            ("TRIGGERS", "TRIGGER_SCHEMA"),
            ("ROUTINES", "ROUTINE_SCHEMA"),
            ("EVENTS", "EVENT_SCHEMA"),
        ] {
            query += &format!("SELECT COUNT(*) FROM information_schema.{table} WHERE {}{definer};\n", only(column, d));
        }
    }
    let counts = column(sql(&query)?);
    counts.iter().map(|c| c.parse::<u64>().map_err(|e| Fault::Io(io::Error::other(e)))).sum()
}

fn move_tables(from: &str, to: &str) -> Result<(), Fault> {
    let all = tables(from)?;
    if all.is_empty() {
        return Ok(());
    }
    let moves: Vec<String> =
        all.iter().map(|t| format!("{}.{} TO {}.{}", name(from), name(t), name(to), name(t))).collect();
    // One statement: the server takes back its first part if a later one fails.
    sql(&format!("RENAME TABLE {};", moves.join(", "))).map(|_| ())
}

/// The user's privileges for one host, by the pattern that each was given for.
fn all_privileges(who: &str, host: &str) -> Result<BTreeMap<String, Privileges>, Fault> {
    let query = format!(
        "SELECT TABLE_SCHEMA, PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES \
         WHERE GRANTEE = {who} AND BINARY GRANTEE = {who} AND PRIVILEGE_TYPE <> 'USAGE';",
        who = text(&format!("'{who}'@'{host}'"))
    );
    let mut all = BTreeMap::<String, Privileges>::new();
    for [database, privilege] in sql(&query)?.into_iter().filter_map(|r| <[String; 2]>::try_from(r).ok()) {
        all.entry(database).or_default().insert(privilege);
    }
    Ok(all)
}

fn read_privileges(database: &str, who: &str) -> Result<Privileges, Fault> {
    Ok(all_privileges(who, &home())?.remove(&pattern(database)).unwrap_or_default())
}

fn list<'a>(privileges: impl IntoIterator<Item = &'a String>) -> String {
    privileges.into_iter().map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// Gives first and takes away second, so that a user who keeps a privilege never lacks it.
fn difference(pattern: &str, entry: &str, before: &Privileges, wanted: &Privileges) -> String {
    let on = format!("ON {}.*", name(pattern));
    let mut statements = String::new();
    // The rules allow only these; this is the last place to be sure.
    let wanted: Privileges = wanted.iter().filter(|p| PRIVILEGES.contains(&p.as_str())).cloned().collect();
    if !wanted.is_subset(before) {
        statements += &format!("GRANT {} {on} TO {entry};\n", list(&wanted));
    }
    // Includes anything that was given by hand. The names come from the server.
    let extra: Vec<&String> = before.difference(&wanted).collect();
    if !extra.is_empty() {
        statements += &format!("REVOKE {} {on} FROM {entry};\n", list(extra.iter().copied()));
    }
    statements
}

/// Returns whether something was taken away.
fn change_privileges(database: &str, who: &str, wanted: &Privileges) -> Result<bool, Fault> {
    let before = read_privileges(database, who)?;
    let statements = difference(&pattern(database), &user(who), &before, wanted);
    if !statements.is_empty() {
        sql(&statements)?;
    }
    // Also without a change here, so that a copy that was left behind is put right.
    follow(who)?;
    Ok(!before.is_subset(wanted))
}

/// How an account's own user for the web tools signs in. Another server cannot know the system user.
fn login(password: Option<&str>) -> String {
    password.map_or_else(|| "IDENTIFIED VIA unix_socket".into(), |p| format!("IDENTIFIED BY {}", text(p)))
}

/// Belongs to the server or to other programs, so no account can get it.
const SYSTEM_DATABASES: &[&str] =
    &["information_schema", "performance_schema", "mysql", "sys", "phpmyadmin", "roundcube", "test"];

impl System for Linux {
    fn db_connect(&mut self, server: Option<&Remote>) {
        far::set_current(server.cloned());
    }

    fn db_far(&self) -> std::sync::Arc<dyn Far> {
        std::sync::Arc::new(far::Real)
    }

    fn db_client(&self, server: Option<&Remote>) -> io::Result<Vec<String>> {
        far::options(server)
    }

    fn db_processes(&self) -> Result<Vec<Process>, Fault> {
        let rows = sql("SELECT ID, USER, HOST, COALESCE(DB, ''), COMMAND, COALESCE(TIME, 0), COALESCE(STATE, ''), \
             COALESCE(LEFT(INFO, 2000), '') FROM information_schema.PROCESSLIST \
             WHERE ID <> CONNECTION_ID() ORDER BY TIME DESC LIMIT 1000;")?;
        let some = |t: String| (!t.is_empty()).then_some(t);
        let row = |r: Vec<String>| {
            let [id, user, host, database, command, seconds, state, statement] = <[String; 8]>::try_from(r).ok()?;
            Some(Process {
                id: id.parse().ok()?,
                user,
                host,
                database: some(database),
                command,
                seconds: seconds.parse().unwrap_or(0),
                state: some(state),
                statement: some(statement),
            })
        };
        Ok(rows.into_iter().filter_map(row).collect())
    }

    fn db_all(&self) -> Result<(Vec<String>, Vec<String>), Fault> {
        let databases = column(sql("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA;")?);
        let databases = databases.into_iter().filter(|d| !SYSTEM_DATABASES.contains(&d.to_ascii_lowercase().as_str()));
        // Only plain ones: a password that can be moved, and rights on whole databases only. Whoever gets a user
        // could otherwise reach what belongs to others.
        let query = format!(
            "SELECT User, JSON_VALUE(Priv, '$.authentication_string') FROM mysql.global_priv g \
             WHERE Host = {} AND COALESCE(JSON_VALUE(Priv, '$.access'), 0) = 0 \
             AND JSON_VALUE(Priv, '$.plugin') = 'mysql_native_password' AND NOT JSON_EXISTS(Priv, '$.auth_or') \
             AND NOT EXISTS (SELECT 1 FROM mysql.tables_priv t WHERE t.User = g.User) \
             AND NOT EXISTS (SELECT 1 FROM mysql.columns_priv t WHERE t.User = g.User) \
             AND NOT EXISTS (SELECT 1 FROM mysql.procs_priv t WHERE t.User = g.User) \
             AND NOT EXISTS (SELECT 1 FROM mysql.proxies_priv t WHERE t.User = g.User) \
             AND NOT EXISTS (SELECT 1 FROM mysql.roles_mapping t WHERE t.User = g.User) \
             AND NOT EXISTS (SELECT 1 FROM mysql.db t WHERE t.User = g.User AND t.Grant_priv = 'Y');",
            text(&home())
        );
        let users = secret_sql(&query)?.into_iter().filter(|r| r.get(1).is_some_and(|h| super::copy::is_hash(h)));
        Ok((databases.collect(), column(users.collect())))
    }

    fn db_grants(&self, who: &str) -> Result<BTreeMap<String, Privileges>, Fault> {
        all_privileges(who, &home())
    }

    fn db_ungrant(&mut self, pattern: &str, who: &str) -> Result<(), Fault> {
        let before = all_privileges(who, &home())?.remove(pattern).unwrap_or_default();
        let statements = difference(pattern, &user(who), &before, &Privileges::new());
        if !statements.is_empty() {
            sql(&statements)?;
            disconnect(&[who])?;
        }
        Ok(())
    }

    fn db_server(&self) -> Result<(String, u16), Fault> {
        let rows = sql("SELECT VERSION(), @@port;")?;
        let [version, port] = rows.into_iter().next().and_then(|r| <[String; 2]>::try_from(r).ok()).unwrap_or_default();
        if !version.contains("MariaDB") {
            return Fault::say("The database server is not MariaDB, the only one that is supported.");
        }
        let number = version.split('-').next().unwrap_or_default().to_owned();
        Ok((number, port.parse().unwrap_or(0)))
    }

    fn db_create(&mut self, database: &str) -> Result<(), Fault> {
        match sql(&format!("CREATE DATABASE {};", name(database))) {
            Err(Fault::Sql(1007, _)) => Fault::say("A database with this name already exists on the server."),
            result => result.map(|_| ()),
        }
    }

    fn db_drop(&mut self, database: &str) -> Result<(), Fault> {
        sql(&format!("DROP DATABASE IF EXISTS {};", name(database))).map(|_| ())
    }

    /// The server cannot rename a database. Moving the tables is safe and
    /// quick; views, triggers, routines and events cannot be moved, only
    /// written anew, so a database that has any is refused.
    fn db_rename(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault> {
        const CODE: &str = "The database has views, triggers, routines or events. Renaming those is not supported yet. \
                            Nothing was changed.";
        let test = only("SCHEMA_NAME", from);
        let found = sql(&format!(
            "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE {test};"
        ))?;
        let Some([charset, collation]) = found.into_iter().next().and_then(|r| <[String; 2]>::try_from(r).ok()) else {
            return Fault::say("The database no longer exists on the server.");
        };
        if code_objects(&[from], None, None)? > 0 {
            return Fault::say(CODE);
        }
        let new = format!("CREATE DATABASE {} CHARACTER SET {charset} COLLATE {collation};", name(to));
        match sql(&new) {
            Err(Fault::Sql(1007, _)) => return Fault::say("A database with this name already exists on the server."),
            result => result?,
        };
        let none = Privileges::new();
        let users: Vec<&str> = grants.keys().map(String::as_str).collect();
        let moved = (|| {
            // Without access and connections, nobody adds a table halfway through.
            for u in &users {
                change_privileges(from, u, &none)?;
            }
            disconnect(&users)?;
            move_tables(from, to)?;
            if !tables(from)?.is_empty() || code_objects(&[from], None, None)? > 0 {
                return Fault::say("The database changed while it was being renamed. Nothing was changed.");
            }
            grants.iter().try_for_each(|(u, g)| change_privileges(to, u, g).map(|_| ()))
        })();
        if let Err(first) = moved {
            let undone = (|| {
                for u in &users {
                    change_privileges(to, u, &none)?;
                }
                move_tables(to, from)?;
                for (u, g) in grants {
                    change_privileges(from, u, g)?;
                }
                // The new database is dropped only when nothing is left in it.
                if tables(to)?.is_empty() {
                    self.db_drop(to)
                } else {
                    Fault::say("tables are left in the new database")
                }
            })();
            if let Err(second) = undone {
                panelkeel_log::error!("renaming {from} to {to}: {}", first.into_io());
                let why = second.into_io();
                panelkeel_log::error!("could not undo the renaming: {why}");
                return Err(Fault::Say(format!(
                    "Renaming failed, and could not be undone completely. Tables may be in “{from}” or “{to}”. \
                     The panel's log has the details."
                )));
            }
            return Err(first);
        }
        if let Err(e) = self.db_drop(from) {
            // Documented: this counts as success. The empty database has no owner any more.
            panelkeel_log::error!("the empty database {from} was left behind: {}", e.into_io());
        }
        Ok(())
    }

    fn db_sizes(&self, names: &[&str]) -> Result<BTreeMap<String, u64>, Fault> {
        let mut query = String::from("SELECT 1 FROM DUAL WHERE FALSE;\n");
        for n in names {
            query += &format!(
                "SELECT {}, COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.TABLES WHERE {};\n",
                text(n),
                only("TABLE_SCHEMA", n)
            );
        }
        let rows = sql(&query)?.into_iter().filter_map(|r| <[String; 2]>::try_from(r).ok());
        Ok(rows.map(|[n, size]| (n, size.parse().unwrap_or(0))).collect())
    }

    fn db_user_create(&mut self, who: &str, password: &str, locked: bool) -> Result<(), Fault> {
        let lock = if locked { " ACCOUNT LOCK" } else { "" };
        match secret_sql(&format!("CREATE USER {} IDENTIFIED BY {}{lock};", user(who), text(password))) {
            Err(Fault::Sql(1396, _)) => Fault::say("A database user with this name already exists on the server."),
            result => result.map(|_| ()),
        }
    }

    fn db_login_create(&mut self, who: &str, password: Option<&str>) -> Result<(), Fault> {
        let how = login(password);
        match secret_sql(&format!("CREATE USER {} {how};", user(who))) {
            // It could belong to the server, so the panel never takes one over.
            Err(Fault::Sql(1396, _)) => Fault::say(
                "The database server has a user with the account's name already, so the web tool cannot open.",
            ),
            result => result.map(|_| ()),
        }
    }

    fn db_tool(&mut self, account: &str, tool: Tool, password: Option<&str>) -> Result<String, Fault> {
        if tool == Tool::PhpMyAdmin {
            // A customer can give their own user another password, which ends the sign-in.
            secret_sql(&format!("ALTER USER {} {};", user(account), login(password)))?;
        }
        super::tools::start(account, tool, &socket(), far::current().as_ref().zip(password))
    }

    fn db_tools_remove(&mut self, account: &str) -> io::Result<()> {
        super::tools::remove(account)
    }

    fn db_user_drop(&mut self, who: &str) -> Result<(), Fault> {
        let entries: Vec<String> = hosts(who)?.iter().map(|h| at(who, h)).chain([user(who)]).collect();
        sql(&format!("DROP USER IF EXISTS {};", entries.join(", ")))?;
        disconnect(&[who])
    }

    fn db_rename_again(&mut self, from: &str, to: &str, grants: &BTreeMap<String, Privileges>) -> Result<(), Fault> {
        if !there(to)? {
            return self.db_rename(from, to, grants);
        }
        let old = there(from)?;
        if old {
            let none = Privileges::new();
            for u in grants.keys() {
                change_privileges(from, u, &none)?;
            }
            disconnect(&grants.keys().map(String::as_str).collect::<Vec<_>>())?;
            move_tables(from, to)?;
        }
        grants.iter().try_for_each(|(u, g)| change_privileges(to, u, g).map(|_| ()))?;
        if old { self.db_drop(from) } else { Ok(()) }
    }

    fn db_has_code(&self, name: &str) -> Result<bool, Fault> {
        Ok(code_objects(&[name], None, None)? > 0)
    }

    fn db_user_there(&self, name: &str) -> Result<bool, Fault> {
        let who = text(name);
        let host = text(&home());
        let query = format!("SELECT COUNT(*) FROM mysql.global_priv WHERE BINARY User = {who} AND Host = {host};");
        Ok(column(sql(&query)?).iter().any(|n| n != "0"))
    }

    fn db_user_rename(&mut self, from: &str, to: &str, databases: &[&str]) -> Result<(), Fault> {
        if code_objects(databases, Some(from), None)? > 0 {
            return Fault::say(
                "Views, triggers, routines or events run as this database user and would stop working. \
                 Nothing was changed.",
            );
        }
        let entries = hosts(from)?.into_iter().chain([home()]);
        let moves: Vec<String> = entries.map(|h| format!("{} TO {}", at(from, &h), at(to, &h))).collect();
        match sql(&format!("RENAME USER {};", moves.join(", "))) {
            Err(Fault::Sql(1396, _)) => Fault::say("The server has no such user, or the new name is in use."),
            result => result.map(|_| ()),
        }
    }

    fn db_user_password(&mut self, who: &str, password: &str) -> Result<(), Fault> {
        secret_sql(&format!("ALTER USER {} IDENTIFIED BY {};", user(who), text(password)))?;
        follow(who)
    }

    fn db_users_lock(&mut self, names: &[&str], locked: bool) -> Result<(), Fault> {
        if names.is_empty() {
            return Ok(());
        }
        let mut users = vec![];
        for n in names {
            users.push(user(n));
            users.extend(hosts(n)?.iter().map(|h| at(n, h)));
        }
        let users = users.join(", ");
        let state = if locked { "LOCK" } else { "UNLOCK" };
        sql(&format!("ALTER USER IF EXISTS {users} ACCOUNT {state};"))?;
        if locked { disconnect(names) } else { Ok(()) }
    }

    fn db_privileges(&self, database: &str, who: &str) -> Result<Privileges, Fault> {
        read_privileges(database, who)
    }

    fn db_grant(&mut self, database: &str, who: &str, privileges: &Privileges) -> Result<(), Fault> {
        if change_privileges(database, who, privileges)? { disconnect(&[who]) } else { Ok(()) }
    }

    fn db_open_to_network(&self) -> Result<bool, Fault> {
        let rows = sql("SELECT @@skip_networking, COALESCE(@@bind_address, '*');")?;
        let [off, address] = rows.into_iter().next().and_then(|r| <[String; 2]>::try_from(r).ok()).unwrap_or_default();
        let local = |a: &str| a == LOCAL || a.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
        Ok(off == "0" && address.split(',').any(|a| !local(a.trim())))
    }

    fn db_user_hosts(&mut self, users: &[&str], wanted: &[String]) -> Result<(), Fault> {
        for who in users {
            let there = hosts(who)?;
            let gone: Vec<String> = there.iter().filter(|h| !wanted.contains(h)).map(|h| at(who, h)).collect();
            if !gone.is_empty() {
                sql(&format!("DROP USER IF EXISTS {};", gone.join(", ")))?;
                disconnect(&[who])?;
            }
            let new: Vec<String> = wanted
                .iter()
                .filter(|h| !there.contains(h))
                // Never open, not even for a moment: there is no password yet.
                .map(|h| format!("{} IDENTIFIED VIA mysql_native_password USING 'invalid' ACCOUNT LOCK", at(who, h)))
                .collect();
            for one in new {
                sql(&format!("CREATE USER {one};"))?;
            }
            follow(who)?;
        }
        Ok(())
    }

    fn db_code_from(&self, databases: &[&str], host: &str) -> Result<u64, Fault> {
        code_objects(databases, None, Some(host))
    }

    fn db_settings(&mut self, settings: &BTreeMap<String, String>) -> Result<bool, Fault> {
        super::options::write(settings, || sql("SELECT 1;").map(|_| ()))
    }

    fn db_root_password(&mut self, password: &str) -> Result<(), Fault> {
        // The socket stays the first way in: the panel uses it, and it needs no password.
        // Always this machine's server, also while another one is in use.
        let change = format!(
            "{SESSION}ALTER USER 'root'@'{LOCAL}' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD({});",
            text(password)
        );
        hidden(sql_at(None, &change)).map(|_| ())
    }

    fn db_status(&self) -> Result<BTreeMap<String, String>, Fault> {
        let rows = sql("SELECT LOWER(VARIABLE_NAME), VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS;\n\
             SELECT LOWER(VARIABLE_NAME), VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES;\n\
             SELECT 'data', COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.TABLES \
             WHERE ENGINE = 'InnoDB';")?;
        let rows = rows.into_iter().filter_map(|r| <[String; 2]>::try_from(r).ok());
        let mut all: BTreeMap<String, String> = rows.map(|[n, v]| (n, v)).collect();
        let memory = std::fs::read_to_string("/proc/meminfo")?;
        let kilobytes =
            memory.lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok());
        all.insert("memory".into(), (kilobytes.unwrap_or(0u64) * 1024).to_string());
        Ok(all)
    }

    fn db_check(&mut self, database: &str, repair: bool) -> Result<Vec<TableMessage>, Fault> {
        let verb = if repair { "REPAIR" } else { "CHECK" };
        let all = tables(database)?;
        if all.is_empty() {
            return Ok(vec![]);
        }
        let statements: String =
            all.iter().map(|t| format!("{verb} TABLE {}.{};\n", name(database), name(t))).collect();
        let start = format!("{database}.");
        Ok(sql(&statements)?
            .into_iter()
            .filter_map(|r| <[String; 4]>::try_from(r).ok())
            .map(|[table, _, kind, text]| {
                let kind = kind.to_ascii_lowercase();
                let known = ["status", "error", "info", "note", "warning"].contains(&kind.as_str());
                TableMessage {
                    table: table.strip_prefix(&start).unwrap_or(&table).into(),
                    kind: if known { kind } else { "info".into() },
                    text,
                }
            })
            .collect())
    }

    fn db_routines(&self, databases: &[&str]) -> Result<Vec<(String, String, String)>, Fault> {
        let mut query = String::from("SELECT 1 FROM DUAL WHERE FALSE;\n");
        for d in databases {
            query += &format!(
                "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, DEFINER FROM information_schema.ROUTINES WHERE {};\n",
                only("ROUTINE_SCHEMA", d)
            );
        }
        let rows = sql(&query)?.into_iter().filter_map(|r| <[String; 3]>::try_from(r).ok());
        Ok(rows.map(|[d, n, by]| (d, n, by)).collect())
    }

    fn db_charset(&self, database: &str) -> Result<(String, String), Fault> {
        let test = only("SCHEMA_NAME", database);
        let found = sql(&format!(
            "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE {test};"
        ))?;
        match found.into_iter().next().and_then(|r| <[String; 2]>::try_from(r).ok()) {
            Some([charset, collation]) => Ok((charset, collation)),
            None => Err(Fault::Say(format!("The database “{database}” no longer exists on the server."))),
        }
    }

    fn db_create_as(&mut self, database: &str, charset: &str, collation: &str) -> Result<(), Fault> {
        let new =
            format!("CREATE DATABASE {} CHARACTER SET {} COLLATE {};", name(database), name(charset), name(collation));
        match sql(&new) {
            Err(Fault::Sql(1007, _)) => Fault::say("A database with this name already exists on the server."),
            // From another version of the server.
            Err(Fault::Sql(1115 | 1273 | 1253, _)) => self.db_create(database),
            result => result.map(|_| ()),
        }
    }

    fn db_user_hash(&self, who: &str) -> Result<Option<String>, Fault> {
        // With two passwords, the first is the user's own. See `db_user_hash_set`.
        let query = format!(
            "SELECT COALESCE(NULLIF(JSON_VALUE(Priv, '$.auth_or[0].authentication_string'), ''), \
             JSON_VALUE(Priv, '$.authentication_string')) FROM mysql.global_priv \
             WHERE BINARY User = {} AND Host = {};",
            text(who),
            text(&home())
        );
        let found = column(secret_sql(&query)?).into_iter().next();
        Ok(found.filter(|h| super::copy::is_hash(h)))
    }

    fn db_user_create_hash(&mut self, who: &str, hash: &str, locked: bool) -> Result<(), Fault> {
        let lock = if locked { " ACCOUNT LOCK" } else { "" };
        let how = format!("IDENTIFIED VIA mysql_native_password USING {}", text(hash));
        match secret_sql(&format!("CREATE USER {} {how}{lock};", user(who))) {
            Err(Fault::Sql(1396, _)) => Fault::say("A database user with this name already exists on the server."),
            result => result.map(|_| ()),
        }
    }

    fn db_user_hash_set(&mut self, who: &str, hash: &str, second: Option<&str>) -> Result<(), Fault> {
        let mut how = format!("IDENTIFIED VIA mysql_native_password USING {}", text(hash));
        if let Some(password) = second {
            how += &format!(" OR mysql_native_password USING PASSWORD({})", text(password));
        }
        secret_sql(&format!("ALTER USER {} {how};", user(who)))?;
        // The second one is for a moment and for this machine only.
        if second.is_none() { follow(who) } else { Ok(()) }
    }

    fn db_dump(&self, database: &str) -> Result<String, Fault> {
        let args = ["--no-data", "--routines", "--events", "--skip-lock-tables", "--databases", "--", database];
        match client(far::current().as_ref(), DUMP, &args, "") {
            Err(Fault::Sql(1049, _)) => Fault::say("The database no longer exists on the server."),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_cover_names_as_on_the_server() {
        for (pattern, name) in
            [("a_b", "a_b"), ("a_b", "axb"), ("a\\_b", "a_b"), ("a%", "a"), ("%b", "aab"), ("%", "x")]
        {
            assert!(covers(pattern, name), "{pattern} {name}");
        }
        for (pattern, name) in [("a\\_b", "axb"), ("a_b", "ab"), ("a%c", "ab"), ("", "a"), ("a", ""), ("A", "a")] {
            assert!(!covers(pattern, name), "{pattern} {name}");
        }
    }

    #[test]
    fn values_cannot_leave_their_quotes() {
        assert_eq!(text(r"a'b\c"), r"'a''b\\c'");
        assert_eq!(text(r"\'; DROP DATABASE x; -- "), r"'\\''; DROP DATABASE x; -- '");
        assert_eq!(name("a`; DROP DATABASE x; -- "), "`a``; DROP DATABASE x; -- `");
        assert_eq!(pattern("bob_100%"), r"bob\_100\%");
    }

    #[test]
    fn batch_output_is_read_back() {
        assert_eq!(plain(r"a\tb\nc\\nd\0"), "a\tb\nc\\nd\0");
    }
}
