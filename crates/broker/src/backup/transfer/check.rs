//! Compares a moved account with the archive that it came from: its settings,
//! every file, and every row of its databases.
//!
//! The archive is what the other server sent, so this finds what went wrong
//! here. That the archive itself is complete is known from its hash.

use super::super::archive::{self, Entry, Kind, Reader, Top};
use super::super::jobs::Work;
use super::super::pack::{self, Record};
use super::super::restore::{self, Content};
use super::super::tools::{self, WithoutDefiner};
use super::super::{Move, Notes, problem};
use crate::{cron, db, dns, lists, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::{Options, Outcome, Skip};
use panelkeel_proto::transfer::Account;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::path::Path;

/// Differences of one part that are named one by one.
const MOST_NAMED: usize = 20;

/// Notes each difference as a failure, or as a change where the restore itself
/// said before that it had to change something.
struct Differences<'a> {
    notes: &'a mut Notes,
    changed: BTreeSet<String>,
    found: usize,
}

impl Differences<'_> {
    fn add(&mut self, module: &str, text: String) {
        self.found += 1;
        let result = if self.changed.contains(module) { Outcome::Altered } else { Outcome::Failed };
        self.notes.add(module, result, text);
    }

    fn list(&mut self, module: &str, what: &str, names: &[String]) {
        if !names.is_empty() {
            let more = names.len().saturating_sub(MOST_NAMED);
            let more = if more > 0 { format!(" and {more} more") } else { String::new() };
            let names: Vec<String> = names.iter().take(MOST_NAMED).map(|n| n.escape_debug().to_string()).collect();
            self.add(module, format!("{what}: {}{more}.", names.join(", ")));
        }
    }
}

pub(super) fn check<S: system::System>(
    work: &mut Work<S>,
    file: &File,
    a: &Account,
    options: &Options,
    notes: &mut Notes,
    checked: &mut Vec<String>,
) -> Result<(), Failure> {
    let Content { record: old, dumps, postgresql, home } =
        restore::read(work, file, options.databases).map_err(problem("read the archive"))?;
    let (mut new, owner, to) = {
        let mut p = work.panel.lock();
        let here = p.account(&a.local)?;
        let to = Move {
            old_user: old.user.clone(),
            user: a.local.clone(),
            old_home: old.home.clone(),
            home: here.home.clone(),
            old_ip: old.ip.clone(),
            ip: here.ip.clone(),
            old_ipv6: old.ipv6,
            ipv6: crate::ipv6::of(&p.store.state, &a.local),
            options: options.clone(),
        };
        (pack::record(&mut p, &a.local, &Skip::default())?, p.mail_owner(&a.local)?, to)
    };
    let lists = if options.mail { lists::copy::export(work.panel, &a.local) } else { Ok(None) };
    new.lists = lists.unwrap_or_else(|why| {
        notes.add("MailingLists", Outcome::Failed, format!("Not checked: {why}."));
        None
    });
    let changed = notes.0.iter().filter(|f| !matches!(f.result, Outcome::Restored | Outcome::Failed));
    let changed = changed.map(|f| f.module.clone()).collect();
    let mut found = Differences { notes, changed, found: 0 };
    settings(&old, &new, &to, options, &mut found);
    checked.push(verdict("The settings, domains, DNS records, certificates and mail", &found, 0));

    if home {
        let before = found.found;
        let count = files(work, file, &owner, &mut found)?;
        checked.push(verdict(&format!("{count} files and folders"), &found, before));
    }
    if options.databases {
        let before = found.found;
        let mut tables = 0;
        for (name, dump) in &dumps {
            let theirs = File::open(dump).and_then(summary).map_err(problem("read the archive"))?;
            let here = db::copy::renamed(name, &to);
            let Some(known) = new.databases.as_ref().and_then(|d| d.databases.get(&here)) else {
                found.add("Mysql", format!("The database {} is not here.", here.escape_debug()));
                continue;
            };
            let mine = pack::dump(work, &*work.tools.clone(), &known.server, &here);
            let mine = mine.and_then(|path| {
                let read = File::open(&path).and_then(summary);
                std::fs::remove_file(&path)?;
                read
            });
            let mine = mine.map_err(problem("read the new database"))?;
            tables += compare("Mysql", &here, &theirs, &mine, &mut found);
        }
        for (name, dump) in &postgresql {
            const MODULE: &str = "Postgres";
            let theirs = File::open(dump).and_then(postgresql_summary).map_err(problem("read the archive"))?;
            let here = db::copy::renamed(name, &to);
            if new.postgresql.as_ref().is_none_or(|d| !d.databases.contains_key(&here)) {
                found.add(MODULE, format!("The database {} is not here.", here.escape_debug()));
                continue;
            }
            let path = pack::dump_postgresql(work, &*work.tools.clone(), &owner, &here).map_err(Failure::Rejected)?;
            let mine = File::open(&path).and_then(postgresql_summary);
            let _ = std::fs::remove_file(&path);
            tables += compare(MODULE, &here, &theirs, &mine.map_err(problem("read the new database"))?, &mut found);
        }
        let count = dumps.len() + postgresql.len();
        if count > 0 {
            checked.push(verdict(&format!("{count} databases with {tables} tables"), &found, before));
        }
    }
    Ok(())
}

fn verdict(what: &str, found: &Differences, before: usize) -> String {
    match found.found - before {
        0 => format!("Checked: {what} are as they were."),
        n => format!("Checked: {what}. {n} differences."),
    }
}

// ---- settings ----

/// A text of the archive, as it should be here.
fn here(text: &str, to: &Move) -> String {
    if text == to.old_user {
        return to.user.clone();
    }
    if let Some(rest) = text.strip_prefix(&to.old_home).filter(|r| r.is_empty() || r.starts_with('/')) {
        return format!("{}{rest}", to.home);
    }
    db::copy::renamed(text, to)
}

/// Where two values differ. Only names, never the values: some are secret.
fn differ(old: &Value, new: &Value, to: &Move, at: &str, out: &mut Vec<String>) {
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let a: BTreeMap<String, &Value> = a.iter().map(|(k, v)| (here(k, to), v)).collect();
            for (k, v) in &a {
                let name = if at.is_empty() { k.clone() } else { format!("{at}/{k}") };
                match b.get(k) {
                    Some(w) => differ(v, w, to, &name, out),
                    // An empty value and none are the same.
                    None if v.is_null() => {}
                    None => out.push(name),
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            let text = |v: &Value| v.to_string();
            let mut b: Vec<String> = b.iter().map(text).collect();
            for v in a {
                let wanted = translated(v, to).to_string();
                match b.iter().position(|w| *w == wanted) {
                    Some(n) => drop(b.swap_remove(n)),
                    None => return out.push(at.into()),
                }
            }
        }
        (a, b) if translated(a, to) == *b => {}
        _ => out.push(at.into()),
    }
}

fn translated(v: &Value, to: &Move) -> Value {
    match v {
        Value::String(s) => here(s, to).into(),
        Value::Array(a) => a.iter().map(|v| translated(v, to)).collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (here(k, to), translated(v, to))).collect(),
        other => other.clone(),
    }
}

fn settings(old: &Record, new: &Record, to: &Move, options: &Options, found: &mut Differences) {
    if old.password.as_ref().map(|p| &p.0) != new.password.as_ref().map(|p| &p.0) {
        found.add("Password", "The account does not have its password.".into());
    }
    if !old.domain.eq_ignore_ascii_case(&new.domain) || old.contact_email != new.contact_email {
        found.add("Account", "The main domain or the contact address differs.".into());
    }
    if old.suspension.is_some() != new.suspension.is_some() {
        found.add("Account", "The account is not suspended, or not free, as it was.".into());
    }
    let mut parts = vec![("Domains", json(&old.domains), json(&new.domains))];
    if options.mail {
        parts.push(("Mail", json(&old.mail), json(&new.mail)));
    }
    parts.push(("Ftp", json(&old.ftp), json(&new.ftp)));
    parts.push(("Security", json(&old.security), json(&new.security)));
    parts.push(("Logs", json(&old.logs), json(&new.logs)));
    if !options.restricted {
        // An untrusted server may not choose the limits of PHP, and the restore says so.
        parts.push(("PHP", json(&old.web), json(&new.web)));
        parts.push(("Package", json(&old.limits), json(&new.limits)));
        parts.push(("Package", json(&old.features), json(&new.features)));
    }
    if options.databases {
        parts.push(("Mysql", json(&old.databases), json(&new.databases)));
        parts.push(("Postgres", json(&old.postgresql), json(&new.postgresql)));
    }
    for (module, a, b) in parts {
        let mut names = Vec::new();
        if !a.is_null() {
            differ(&a, &b, to, "", &mut names);
        }
        found.list(module, "These settings are not as they were", &names);
    }
    // Members are strangers: their names are never changed, even if one begins like the account's.
    let mut names = Vec::new();
    if options.mail && old.lists.is_some() {
        let kept = |r: &Record| json(&r.lists.as_ref().map(lists::copy::kept));
        differ(&kept(old), &kept(new), &Move::default(), "", &mut names);
    }
    found.list("MailingLists", "These are not as they were", &names);
    if let Some(theirs) = &old.cron {
        let theirs = cron::copy::in_new_home(&theirs.0, to).0;
        if new.cron.as_ref().is_none_or(|mine| mine.0.trim_end() != theirs.trim_end()) {
            found.add("Cron", "The cron jobs are not as they were.".into());
        }
    }
    let listed = |r: &Record, to: &Move| r.apps.as_ref().map(|a| a.listed(to)).unwrap_or_default();
    let (theirs, mine) = (listed(old, to), listed(new, &Move::default()));
    let lost: Vec<String> = theirs.into_iter().filter(|(k, v)| mine.get(k) != Some(v)).map(|(k, _)| k).collect();
    found.list("Apps", "These are not in the panel as they were", &lost);
    // Certificates by website, because their order and names can change.
    let sites = |r: &Record| -> BTreeMap<String, String> {
        r.ssl.iter().flat_map(crate::ssl::copy::combined).map(|(site, text)| (site, text.0)).collect()
    };
    let (theirs, mine) = (sites(old), sites(new));
    let lost: Vec<String> = theirs.iter().filter(|(s, t)| mine.get(*s) != Some(t)).map(|(s, _)| s.clone()).collect();
    found.list("SSL", "These websites do not have their certificate", &lost);

    for (name, text) in old.dns.iter().flatten() {
        let theirs = dns::copy::records(name, text, to);
        let mine =
            new.dns.as_ref().and_then(|d| d.get(name)).map(|text| dns::copy::records(name, text, &Move::default()));
        match (theirs, mine) {
            (Ok(theirs), Some(Ok(mine))) => {
                let lost: Vec<String> = theirs.difference(&mine).map(|(n, kind, _)| format!("{n} {kind}")).collect();
                found.list("ZoneFile", "These DNS records are not here as they were", &lost);
            }
            _ => found.add("ZoneFile", format!("The zone {} is not here.", name.escape_debug())),
        }
    }
}

fn json(part: &impl serde::Serialize) -> Value {
    serde_json::to_value(part).unwrap_or_default()
}

// ---- files ----

/// The beginning of a hash is enough to compare, and millions of them fit in memory.
type Short = [u8; 16];

fn short(hash: Sha256) -> Short {
    let mut out = [0; 16];
    out.copy_from_slice(&hash.finalize()[..16]);
    out
}

fn of_path(path: &Path) -> Short {
    let mut h = Sha256::new();
    h.update(path.as_os_str().as_encoded_bytes());
    short(h)
}

fn of_entry(e: &Entry, content: &mut impl Read) -> io::Result<Short> {
    let mut h = Sha256::new();
    match e.kind {
        Kind::File => {
            h.update(format!("file {:o} {}\n", e.mode, e.size));
            let mut piece = [0; 1 << 14];
            loop {
                match content.read(&mut piece)? {
                    0 => break,
                    n => h.update(&piece[..n]),
                }
            }
        }
        // The panel makes some of the folders itself, with rights of its own.
        Kind::Folder => h.update("folder"),
        Kind::Link => {
            h.update("link ");
            h.update(e.target.as_os_str().as_encoded_bytes());
        }
        Kind::HardLink | Kind::Other => h.update("other"),
    }
    Ok(short(h))
}

fn files<S: system::System>(
    work: &mut Work<S>,
    file: &File,
    owner: &crate::mail::Owner,
    found: &mut Differences,
) -> Result<u64, Failure> {
    let mut here: HashMap<Short, Short> = HashMap::new();
    let tools = work.tools.clone();
    let read = tools::read_home(&*tools, owner, work.seconds_left()?, Path::new(""), &[], |e, content| {
        let value = of_entry(&e, content)?;
        here.insert(of_path(&e.path), value);
        Ok(())
    });
    read.map_err(problem("read the new home directory"))?;

    let (mut top, mut count) = (Top::default(), 0);
    let (mut missing, mut different) = (Vec::new(), Vec::new());
    let mut from = restore::source(work, file).map_err(problem("read the archive"))?;
    let mut next = |from: &mut Reader<_>| -> io::Result<bool> {
        let Some(entry) = from.next_entry()? else { return Ok(false) };
        let path = top.strip(&entry.path)?;
        let Ok(inside) = path.strip_prefix("homedir") else { return Ok(true) };
        if inside.as_os_str().is_empty() || entry.kind == archive::Kind::HardLink {
            return Ok(true);
        }
        // What the restore leaves out as dangerous is no loss.
        let Ok(entry) = (Entry { path: inside.into(), ..entry }).for_home() else { return Ok(true) };
        count += 1;
        match here.get(&of_path(&entry.path)) {
            None => missing.push(entry.path.display().to_string()),
            Some(value) if *value != of_entry(&entry, from)? => different.push(entry.path.display().to_string()),
            Some(_) => {}
        }
        // Their number is what matters after that.
        missing.truncate(100_000);
        different.truncate(100_000);
        Ok(true)
    };
    while next(&mut from).map_err(problem("read the archive"))? {}
    found.list("Homedir", "These files are missing", &missing);
    found.list("Homedir", "These files are not as they were", &different);
    Ok(count)
}

// ---- databases ----

/// What a dump holds: a hash of the rows of each table, and the names of everything else.
#[derive(Debug, Default, PartialEq)]
struct Dump {
    tables: BTreeMap<String, Short>,
    programs: BTreeSet<String>,
}

/// The first name in backticks.
fn name_in(text: &str) -> Option<&str> {
    let from = text.find('`')? + 1;
    Some(&text[from..from + text[from..].find('`')?])
}

/// Reads a dump. How rows are spread over statements and lines depends on the version of the
/// program that wrote it, so only the rows themselves count.
fn summary(from: impl Read) -> io::Result<Dump> {
    let mut from = io::BufReader::with_capacity(1 << 16, WithoutDefiner::new(io::BufReader::new(from)));
    let mut out = Dump::default();
    let mut rows: BTreeMap<String, Sha256> = BTreeMap::new();
    let mut table: Option<String> = None;
    let mut piece = Vec::new();
    let mut starts = true;
    // A semicolon at the end of a piece, which may be the end of the statement.
    let mut open = false;
    loop {
        piece.clear();
        // Lines can have many megabytes. No row has a line break of its own: the program writes it as two characters.
        if from.by_ref().take(1 << 16).read_until(b'\n', &mut piece)? == 0 {
            break;
        }
        let ends = piece.last() == Some(&b'\n');
        let mut part = &piece[..piece.len() - usize::from(ends)];
        if starts && table.is_none() {
            let text = String::from_utf8_lossy(&part[..part.len().min(400)]).into_owned();
            if let Some(name) = text.strip_prefix("INSERT INTO ").and_then(name_in) {
                table = Some(name.into());
                let head = b" VALUES";
                let at = part.windows(head.len()).position(|w| w == head).map_or(0, |n| n + head.len());
                part = part[at..].strip_prefix(b" ").unwrap_or(&part[at..]);
            } else if text.starts_with("CREATE TABLE ") {
                out.tables.extend(name_in(&text).map(|n| (n.to_owned(), [0; 16])));
            } else if text.starts_with("CREATE ") || text.starts_with("/*!5") {
                for kind in ["VIEW", "TRIGGER", "PROCEDURE", "FUNCTION", "EVENT"] {
                    let found = text.split_once(&format!("{kind} ")).and_then(|(_, rest)| name_in(rest));
                    if let Some(name) = found.filter(|_| text.contains("CREATE") || text.contains("VIEW `")) {
                        out.programs.insert(format!("{} {name}", kind.to_lowercase()));
                        break;
                    }
                }
            }
        }
        if let Some(name) = &table {
            let hash = rows.entry(name.clone()).or_default();
            if open && !part.is_empty() {
                hash.update(b";");
                open = false;
            }
            if let Some(before) = part.strip_suffix(b";") {
                (part, open) = (before, true);
            }
            hash.update(part);
            if ends && std::mem::take(&mut open) {
                // As if the next statement went on in this one.
                hash.update(b",");
                table = None;
            }
        }
        starts = ends;
    }
    for (name, hash) in rows {
        out.tables.insert(name, short(hash));
    }
    Ok(out)
}

/// The same for PostgreSQL. Its archive has the rows of each table in a file of its own, whose
/// number means nothing, and at the end a script that says which table each one is of.
fn postgresql_summary(from: impl Read) -> io::Result<Dump> {
    let mut from = Reader::new(io::BufReader::new(from));
    let (mut rows, mut out) = (HashMap::new(), Dump::default());
    while let Some(e) = from.next_entry()? {
        let name = e.path.display().to_string();
        if name == "restore.sql" {
            let mut lines = io::BufReader::new(&mut from);
            let mut line = Vec::new();
            while lines.by_ref().take(1 << 20).read_until(b'\n', &mut line)? > 0 {
                let text = String::from_utf8_lossy(&line);
                if let Some((table, file)) = text.strip_prefix("COPY ").and_then(|t| t.split_once(" FROM '$$PATH$$/")) {
                    let hash = file.split('\'').next().and_then(|f| rows.get(f)).copied();
                    out.tables.insert(table.into(), hash.unwrap_or_default());
                } else if let Some(rest) = text.strip_prefix("CREATE ") {
                    // Up to what depends on the version: “VIEW public.v”, “UNIQUE INDEX i”.
                    let words = rest.split([' ', '(', '\n']).filter(|w| !w.is_empty());
                    out.programs.insert(words.take(3).collect::<Vec<_>>().join(" "));
                }
                line.clear();
            }
        } else if name.ends_with(".dat") && name != "toc.dat" {
            let mut h = Sha256::new();
            let mut piece = [0; 1 << 14];
            loop {
                match from.read(&mut piece)? {
                    0 => break,
                    n => h.update(&piece[..n]),
                }
            }
            rows.insert(name, short(h));
        }
    }
    Ok(out)
}

/// Returns the number of tables.
fn compare(module: &str, name: &str, theirs: &Dump, mine: &Dump, found: &mut Differences) -> usize {
    let what = |text: &str| format!("{text} of the database {}", name.escape_debug());
    let lost: Vec<String> = theirs.tables.keys().filter(|t| !mine.tables.contains_key(*t)).cloned().collect();
    found.list(module, &what("These tables are missing"), &lost);
    let changed = theirs.tables.iter().filter(|(t, h)| mine.tables.get(*t).is_some_and(|m| m != *h));
    let changed: Vec<String> = changed.map(|(t, _)| t.clone()).collect();
    found.list(module, &what("The rows of these tables are not as they were"), &changed);
    let lost: Vec<String> = theirs.programs.difference(&mine.programs).cloned().collect();
    found.list(module, &what("These are missing"), &lost);
    theirs.tables.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Dump {
        summary(text.as_bytes()).unwrap()
    }

    #[test]
    fn rows_count_and_not_how_they_are_written() {
        let one = read("CREATE TABLE `a` (\n  `x` int\n);\nINSERT INTO `a` VALUES (1,'x;'),(2,'y\\n');\n");
        let lines = read("CREATE TABLE `a` (\n  `x` int\n);\nINSERT INTO `a` VALUES\n(1,'x;'),\n(2,'y\\n');\n");
        let split = read(
            "CREATE TABLE `a` (\n  `x` int\n);\nINSERT INTO `a` VALUES (1,'x;');\nINSERT INTO `a` VALUES (2,'y\\n');\n",
        );
        assert_eq!(one, lines);
        assert_eq!(one, split);
        assert_ne!(one, read("CREATE TABLE `a` (\n);\nINSERT INTO `a` VALUES (1,'x;'),(2,'z');\n"));
        // Also when only the last row is missing, or all of them.
        assert_ne!(one, read("CREATE TABLE `a` (\n);\nINSERT INTO `a` VALUES (1,'x;');\n"));
        assert_ne!(one, read("CREATE TABLE `a` (\n);\n"));
    }

    #[test]
    fn long_rows_are_read_in_pieces() {
        let long = "x".repeat(300_000);
        let a = read(&format!("CREATE TABLE `t` (\n);\nINSERT INTO `t` VALUES ('{long}'),('b');\n"));
        let b = read(&format!("CREATE TABLE `t` (\n);\nINSERT INTO `t` VALUES\n('{long}'),\n('b');\n"));
        assert_eq!(a, b);
        assert_ne!(a, read(&format!("CREATE TABLE `t` (\n);\nINSERT INTO `t` VALUES ('{long}y'),('b');\n")));
    }

    #[test]
    fn a_semicolon_between_two_pieces_ends_the_statement() {
        for size in 65_480..65_540 {
            let row = "x".repeat(size);
            let text =
                format!("CREATE TABLE `t` (\n);\nINSERT INTO `t` VALUES ('{row}');\nINSERT INTO `u` VALUES (1);\n");
            assert!(read(&text).tables.contains_key("u"), "{size}");
        }
    }

    #[test]
    fn programs_are_known_by_name() {
        let d = read(
            "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50001 VIEW `v` AS select 1 */;\n\
             /*!50003 CREATE*/ /*!50017 DEFINER=`a`@`b`*/ /*!50003 TRIGGER `t` BEFORE INSERT ON `x`\n\
             CREATE DEFINER=`a`@`b` PROCEDURE `p`()\nCREATE FUNCTION `f`() RETURNS int\n",
        );
        let names: Vec<&str> = d.programs.iter().map(String::as_str).collect();
        assert_eq!(names, ["function f", "procedure p", "trigger t", "view v"]);
    }

    #[test]
    fn differences_name_places_and_no_values() {
        let to = Move {
            old_user: "bob".into(),
            user: "rob".into(),
            old_home: "/home/bob".into(),
            home: "/home/rob".into(),
            ..Move::default()
        };
        let old =
            serde_json::json!({ "bob_web": "secret", "folder": "/home/bob/x", "list": [2, 1], "gone": 1, "no": null });
        let new = serde_json::json!({ "rob_web": "other", "folder": "/home/rob/x", "list": [1, 2, 3], "extra": 1 });
        let mut out = vec![];
        differ(&old, &new, &to, "", &mut out);
        out.sort();
        assert_eq!(out, ["gone", "rob_web"]);
    }
}
