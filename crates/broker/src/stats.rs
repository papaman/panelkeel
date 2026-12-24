//! Counts the visits and the traffic of websites from the web server's logs,
//! stops websites whose traffic is used up, and shows customers their logs.
//! The counts hold no addresses of visitors.

pub(crate) mod copy;
pub(crate) mod leech;

use crate::settings::{Key, KeyKind, Values};
use crate::sites::Website;
use crate::web::open_own;
use crate::{Caller, FakeSystem, Inner, Panel, domains, internal, now, quota, random_text, reject, store, system, web};
use chrono::{DateTime, Datelike, Local, NaiveDate};
use panelkeel_proto::{Failure, stats::*, web::Choice};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The category of the events around deleted logs.
const RETENTION: &str = "Log::Retention";
/// How much of a log is read at once.
const CHUNK: u64 = 8 << 20;
/// How much of the end of a log is searched for its newest lines.
const TAIL: u64 = 2 << 20;
const MOST_LINES: usize = 5000;

/// How long saved logs can stay, if they do not stay for ever.
const MOST_DAYS: u32 = 3650;
const HOURS_KEPT: i64 = 31 * 86_400;
const DAYS_KEPT: i64 = 731;
const MONTHS_KEPT: usize = 3;
/// A visit ends after this many seconds without a page.
const VISIT: i64 = 30 * 60;
/// Visitors of one day that are told apart, for all websites of an account.
const MOST_VISITORS: usize = 100_000;
/// Strangers choose paths and referring addresses, so only the most frequent ones stay.
const MOST_KEYS: usize = 1000;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Accounts whose websites wait for the next month.
    pub over_limit: BTreeSet<String>,
    /// Accounts whose traffic does not count until this day is over.
    forgiven: BTreeMap<String, String>,
    archives: BTreeMap<String, Archive>,
    /// Websites whose visits the customer does not want counted, by account.
    uncounted: BTreeMap<String, BTreeSet<String>>,
    /// Folders that notice a password that many people use, by account and place in the home.
    leech: BTreeMap<String, BTreeMap<String, leech::Watched>>,
}

/// How far a log has been read. The number stays the same when logrotate renames the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

/// The end of a file of the customer.
#[derive(Debug, Clone, Default)]
pub struct Tail {
    pub size: u64,
    pub changed: i64,
    pub lines: Vec<String>,
    /// There are more lines before these.
    pub partial: bool,
}

/// Adds to a compressed file in a home directory. A function without the
/// system, because it runs while others use the panel.
pub type Archiver = fn(home: &str, uid: u32, gid: u32, file: &str, lines: &[u8]) -> io::Result<()>;

/// What this part does to the operating system.
pub trait System {
    /// Complete lines after a position in a website's log, and the new position.
    fn new_lines(&self, log: &str, from: Position) -> io::Result<(Vec<u8>, Position)>;
    /// The newest lines of a log of the web server.
    fn newest_lines(&self, log: &str, most: usize) -> io::Result<Vec<String>>;
    /// The end of a file in a home directory, or nothing if it is missing.
    fn own_tail(&self, home: &str, uid: u32, path: &str, most: usize) -> io::Result<Option<Tail>>;
    /// Names and times of the last change.
    fn archives(&self, home: &str, uid: u32) -> io::Result<Vec<(String, i64)>>;
    fn delete_archive(&mut self, home: &str, uid: u32, gid: u32, file: &str) -> io::Result<()>;
    fn archiver(&self) -> Archiver;
}

fn read_at(file: &mut File, from: u64, most: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(from))?;
    file.take(most).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The last lines, and whether there are more before them.
fn tail(file: &mut File, most: usize) -> io::Result<(Vec<String>, bool)> {
    let size = file.metadata()?.len();
    let from = size.saturating_sub(TAIL);
    let bytes = read_at(file, from, TAIL)?;
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if from > 0 && lines.len() > 1 {
        // Probably not a complete one.
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(most);
    let text = |l: &&[u8]| String::from_utf8_lossy(l).into_owned();
    Ok((lines[skip..].iter().map(text).collect(), from > 0 || skip > 0))
}

fn or_none<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

/// Where logrotate moves a log first.
pub(crate) fn older(path: &str) -> String {
    let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
    format!("{folder}/old/{name}.1")
}

fn new_lines(path: &str, from: Position) -> io::Result<(Vec<u8>, Position)> {
    let current = or_none(File::open(path))?;
    let inode = |f: &File| f.metadata().map(|m| m.ino());
    let mut start = from;
    if let Some(file) = &current
        && inode(file)? == from.inode
    {
        // Somebody emptied it.
        if file.metadata()?.len() < from.offset {
            start.offset = 0;
        }
    } else if from.inode != 0
        && let Some(mut file) = or_none(File::open(older(path)))?
        && inode(&file)? == from.inode
        && let (lines, position) = complete(&mut file, from)?
        && !lines.is_empty()
    {
        return Ok((lines, position));
    } else {
        start = Position { inode: current.as_ref().map(inode).transpose()?.unwrap_or(0), offset: 0 };
    }
    match current {
        Some(mut file) => complete(&mut file, start),
        None => Ok((Vec::new(), from)),
    }
}

/// Without the last line if Apache still writes it.
fn complete(file: &mut File, from: Position) -> io::Result<(Vec<u8>, Position)> {
    let mut bytes = read_at(file, from.offset, CHUNK)?;
    let full = bytes.len() as u64 == CHUNK;
    let end = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    // A line as long as a whole chunk is damage, and must not stop the counting for ever.
    let end = if end == 0 && full { bytes.len() } else { end };
    bytes.truncate(end);
    Ok((bytes, Position { offset: from.offset + end as u64, ..from }))
}

fn archive(home: &str, uid: u32, gid: u32, file: &str, lines: &[u8]) -> io::Result<()> {
    if uid < system::MIN_UID || gid < system::MIN_UID {
        return Err(io::Error::other("not an account's user"));
    }
    let path = format!("logs/{file}");
    web::make_log_folder_for(home, uid, gid)?;
    // Both run as the account's user, so links lead only where the customer may go anyway.
    let program = |name: &str| {
        let mut c = Command::new(name);
        c.env_clear().env("PATH", "/usr/bin:/bin").current_dir(home).uid(uid).gid(gid).stderr(Stdio::null());
        c
    };
    let mut gzip = program("gzip").arg("-c").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let compressed = gzip.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    // The customer could put a pipe there that nobody reads.
    let write = program("timeout")
        .args(["20", "dd", &format!("of={path}"), "oflag=append", "conv=notrunc", "status=none"])
        .stdin(compressed)
        .stdout(Stdio::null())
        .spawn();
    let sent = gzip.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?.write_all(lines);
    let compressed = gzip.wait()?;
    let written = write?.wait()?;
    if sent.is_ok() && compressed.success() && written.success() {
        return Ok(());
    }
    Err(io::Error::other("the account's user could not write the archive"))
}

impl System for system::Linux {
    fn new_lines(&self, log: &str, from: Position) -> io::Result<(Vec<u8>, Position)> {
        new_lines(&crate::sites::log_path(log), from)
    }
    fn newest_lines(&self, log: &str, most: usize) -> io::Result<Vec<String>> {
        let path = crate::sites::log_path(log);
        let mut lines = Vec::new();
        for path in [path.clone(), older(&path)] {
            if let Some(mut file) = or_none(File::open(path))?
                && lines.len() < most
            {
                let mut before = tail(&mut file, most - lines.len())?.0;
                before.append(&mut lines);
                lines = before;
            }
        }
        Ok(lines)
    }
    fn own_tail(&self, home: &str, uid: u32, path: &str, most: usize) -> io::Result<Option<Tail>> {
        let Some(mut file) = or_none(open_own(home, uid, path))? else { return Ok(None) };
        let found = file.metadata()?;
        if !found.is_file() {
            return Err(io::Error::other("it is not a file"));
        }
        let (lines, partial) = if most == 0 { Default::default() } else { tail(&mut file, most)? };
        Ok(Some(Tail { size: found.len(), changed: found.mtime(), lines, partial }))
    }
    fn archives(&self, home: &str, uid: u32) -> io::Result<Vec<(String, i64)>> {
        use rustix::fs::{AtFlags, Dir, FileType, statat};
        let Some(folder) = or_none(open_own(home, uid, "logs"))? else { return Ok(Vec::new()) };
        let mut files = Vec::new();
        for entry in Dir::read_from(&folder)?.take(10_000) {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else { continue };
            if name.ends_with(".gz")
                && let Ok(found) = statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(found.st_mode) == FileType::RegularFile
            {
                files.push((name.to_owned(), found.st_mtime));
            }
        }
        files.sort();
        Ok(files)
    }
    fn delete_archive(&mut self, home: &str, uid: u32, gid: u32, file: &str) -> io::Result<()> {
        match domains::as_user(home, uid, gid, "rm", &["-f", "--", &format!("logs/{file}")])? {
            true => Ok(()),
            false => Err(io::Error::other("the account's user could not delete the archive")),
        }
    }
    fn archiver(&self) -> Archiver {
        archive
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// By name, without the folder.
    pub logs: BTreeMap<String, String>,
    /// By complete path.
    pub files: BTreeMap<String, String>,
    pub archives: Vec<(String, i64)>,
}

impl System for FakeSystem {
    fn new_lines(&self, log: &str, from: Position) -> io::Result<(Vec<u8>, Position)> {
        let text = self.stats.logs.get(log).map(String::as_str).unwrap_or_default();
        let new = text.get(from.offset as usize..).unwrap_or_default();
        Ok((new.into(), Position { inode: 1, offset: text.len() as u64 }))
    }
    fn newest_lines(&self, log: &str, most: usize) -> io::Result<Vec<String>> {
        let lines: Vec<&str> = self.stats.logs.get(log).map(|t| t.lines().collect()).unwrap_or_default();
        Ok(lines[lines.len().saturating_sub(most)..].iter().map(|l| l.to_string()).collect())
    }
    fn own_tail(&self, home: &str, _: u32, path: &str, most: usize) -> io::Result<Option<Tail>> {
        Ok(self.stats.files.get(&format!("{home}/{path}")).map(|text| {
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            let skip = lines.len().saturating_sub(most);
            Tail { size: text.len() as u64, changed: now(), partial: skip > 0, lines: lines[skip..].to_vec() }
        }))
    }
    fn archives(&self, _: &str, _: u32) -> io::Result<Vec<(String, i64)>> {
        Ok(self.stats.archives.clone())
    }
    fn delete_archive(&mut self, _: &str, _: u32, _: u32, file: &str) -> io::Result<()> {
        self.stats.archives.retain(|(name, _)| name != file);
        Ok(())
    }
    fn archiver(&self) -> Archiver {
        |_, _, _, _, _| Ok(())
    }
}

// ---- lines of the log ----

/// Whether someone wrote `\` before the byte at this place, and it is not itself written that way.
fn escaped(text: &str, at: usize) -> bool {
    text.as_bytes()[..at].iter().rev().take_while(|b| **b == b'\\').count() % 2 == 1
}

/// The text up to the closing quote, and what follows it.
fn quoted(text: &str) -> Option<(String, &str)> {
    let end = text.match_indices('"').map(|(i, _)| i).find(|i| !escaped(text, *i))?;
    let mut bytes = Vec::new();
    let mut rest = &text.as_bytes()[..end];
    while let [first, more @ ..] = rest {
        rest = more;
        if *first != b'\\' {
            bytes.push(*first);
            continue;
        }
        let hex = more.get(1..3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match (more.first(), hex) {
            (Some(b'"' | b'\\'), _) => {
                bytes.push(more[0]);
                rest = &more[1..];
            }
            // Letters outside ASCII. Control characters stay as Apache wrote them.
            (Some(b'x'), Some(byte)) if byte >= 0x80 => {
                bytes.push(byte);
                rest = &more[3..];
            }
            _ => bytes.push(b'\\'),
        }
    }
    Some((String::from_utf8_lossy(&bytes).into_owned(), &text[end + 1..]))
}

/// One line of a visitor log, and its day in the server's time zone. Visitors
/// decide about most of it, so everything here can be anything.
fn parse(line: &str) -> Option<(Visitor, NaiveDate)> {
    parse_signed_in(line).map(|(visitor, day, _)| (visitor, day))
}

/// The same with the name that a visitor signed in with.
fn parse_signed_in(line: &str) -> Option<(Visitor, NaiveDate, Option<&str>)> {
    // A user name before the date can have spaces, and quotes only with "\".
    let open = line.match_indices(" \"").map(|(i, _)| i).find(|i| !escaped(line, i + 1))?;
    let (before, rest) = (&line[..open], &line[open + 2..]);
    let date = before.get(before.len().checked_sub(28)?..)?.strip_prefix('[')?.strip_suffix(']')?;
    let at = DateTime::parse_from_str(date, "%d/%b/%Y:%H:%M:%S %z").ok()?;
    let (request, rest) = quoted(rest)?;
    let (numbers, rest) = rest.split_once(" \"")?;
    let (code, bytes) = numbers.trim().split_once(' ')?;
    let (referrer, rest) = quoted(rest)?;
    let (agent, _) = quoted(rest.strip_prefix(" \"")?)?;
    let (method, rest) = request.split_once(' ').unwrap_or(("", &request));
    let (path, version) = rest.rsplit_once(' ').unwrap_or((rest, ""));
    let known = |text: String| if text == "-" { String::new() } else { text };
    let visitor = Visitor {
        ip: before.split(' ').next()?.to_owned(),
        at: at.timestamp(),
        method: method.to_owned(),
        path: path.to_owned(),
        version: version.to_owned(),
        code: code.parse().ok()?,
        bytes: bytes.parse().unwrap_or(0),
        referrer: known(referrer),
        agent: known(agent),
        secure: false,
    };
    let name = before.get(..before.len() - 28)?.trim_end().splitn(3, ' ').nth(2).filter(|n| *n != "-");
    Some((visitor, at.date_naive(), name))
}

fn robot(agent: &str) -> bool {
    let agent = agent.to_ascii_lowercase();
    let words = ["bot", "crawl", "spider", "slurp", "curl/", "wget", "python", "monitor", "http-client", "go-http"];
    agent.is_empty() || words.iter().any(|w| agent.contains(w))
}

/// Whether it is something that a person looks at by itself.
fn page(path: &str) -> bool {
    const PARTS: &[&str] = &[
        "css",
        "js",
        "mjs",
        "map",
        "json",
        "xml",
        "txt",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "avif",
        "svg",
        "ico",
        "bmp",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "mp3",
        "mp4",
        "webm",
        "ogg",
        "zip",
        "gz",
        "webmanifest",
    ];
    let name = path.rsplit('/').next().unwrap_or(path);
    !name.rsplit_once('.').is_some_and(|(_, e)| PARTS.contains(&e.to_ascii_lowercase().as_str()))
}

// ---- counts ----

/// The visitors of a day, so that a visit is counted once. They are kept as
/// numbers that nobody can turn back, and only until the next day.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Today {
    day: String,
    salt: String,
    /// And the time of the last page.
    seen: BTreeMap<String, i64>,
}

/// The counts of one account, in a file of its own.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Counts {
    /// By log.
    counted: BTreeMap<String, Position>,
    /// When that was.
    #[serde(default)]
    counted_at: i64,
    archived: BTreeMap<String, Position>,
    archived_on: String,
    traffic: Traffic,
    visits: BTreeMap<String, Visits>,
    today: BTreeMap<String, Today>,
    /// Websites that are gone, but whose traffic still belongs to the account.
    gone: BTreeSet<String>,
    sign_ins: leech::SignIns,
}

fn file<S: system::System>(p: &Inner<S>, user: &str) -> PathBuf {
    p.store.folder().join("statistics").join(format!("{user}.json"))
}

/// Gives the counts of an account to its new names. Repeatable.
pub(crate) fn rename<S: system::System>(
    p: &Inner<S>,
    from: &str,
    to: &str,
    websites: &BTreeMap<String, String>,
) -> io::Result<()> {
    let old = file(p, from);
    let Some(bytes) = or_none(fs::read(&old))? else { return Ok(()) };
    // The websites are keys in several tables, also as names of logs.
    fn walk(v: &mut serde_json::Value, websites: &BTreeMap<String, String>) {
        let new = |name: &str| match name.strip_suffix("-ssl_log") {
            Some(site) => websites.get(site).map(|n| format!("{n}-ssl_log")),
            None => websites.get(name).cloned(),
        };
        match v {
            serde_json::Value::Object(all) => {
                all.values_mut().for_each(|v| walk(v, websites));
                *all = std::mem::take(all).into_iter().map(|(k, v)| (new(&k).unwrap_or(k), v)).collect();
            }
            serde_json::Value::Array(all) => all.iter_mut().for_each(|v| walk(v, websites)),
            serde_json::Value::String(s) => *s = new(s).unwrap_or_else(|| s.clone()),
            _ => {}
        }
    }
    let mut counts = serde_json::from_slice(&bytes)?;
    walk(&mut counts, websites);
    store::replace(&file(p, to), &serde_json::to_vec(&counts)?)?;
    if from == to { Ok(()) } else { or_none(fs::remove_file(old)).map(drop) }
}

impl Counts {
    fn load<S: system::System>(p: &Inner<S>, user: &str) -> io::Result<Self> {
        match or_none(fs::read(file(p, user)))? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Self::default()),
        }
    }

    fn save<S: system::System>(&self, p: &Inner<S>, user: &str) -> io::Result<()> {
        let path = file(p, user);
        if let Some(folder) = path.parent() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
        }
        store::replace(&path, &serde_json::to_vec(self)?)
    }

    /// Bytes of a month, given as year-month.
    fn month(&self, month: &str) -> u64 {
        self.traffic.month(month).map(|(_, bytes)| bytes).sum()
    }

    fn add(&mut self, site: &str, text: &[u8], watched: &[leech::Place], visits: bool) {
        for line in String::from_utf8_lossy(text).lines() {
            if let Some((visitor, day, name)) = parse_signed_in(line) {
                self.add_traffic(site, &visitor, day);
                if visits {
                    self.add_visit(site, &visitor, day);
                }
                if let Some(name) = name {
                    self.sign_ins.add(watched, name, &visitor);
                }
            }
        }
    }

    fn add_traffic(&mut self, site: &str, v: &Visitor, date: NaiveDate) {
        *self.traffic.hours.entry(site.into()).or_default().entry(v.at - v.at.rem_euclid(3600)).or_default() += v.bytes;
        *self.traffic.days.entry(site.into()).or_default().entry(date.to_string()).or_default() += v.bytes;
    }

    fn add_visit(&mut self, site: &str, v: &Visitor, date: NaiveDate) {
        let (day, month) = (date.to_string(), format!("{:04}-{:02}", date.year(), date.month()));
        let robot = robot(&v.agent);
        let path = v.path.split(['?', '#']).next().unwrap_or_default();
        let shown = matches!(v.code, 200..=299 | 304) && matches!(v.method.as_str(), "GET" | "POST");
        let is_page = shown && !robot && page(path);
        let new_visit = is_page && self.new_visit(site, v, &day);

        let visits = self.visits.entry(site.into()).or_default();
        let d = visits.days.entry(day).or_default();
        d.hits += 1;
        d.bytes += v.bytes;
        d.pages += is_page as u64;
        d.visits += new_visit as u64;
        let m = visits.months.entry(month).or_default();
        *m.codes.entry(v.code).or_default() += 1;
        m.robots += robot as u64;
        if is_page {
            count(&mut m.paths, path);
            if let Some(host) = v.referrer.split_once("://").and_then(|(_, r)| r.split(['/', '?', '#']).next()) {
                let host = host.to_ascii_lowercase();
                let host = host.strip_prefix("www.").unwrap_or(&host);
                if !host.is_empty() && host != site {
                    count(&mut m.referrers, host);
                }
            }
        }
    }

    fn new_visit(&mut self, site: &str, v: &Visitor, day: &str) -> bool {
        let known: usize = self.today.values().map(|t| t.seen.len()).sum();
        let today = self.today.entry(site.into()).or_default();
        // A request that began before midnight can be logged after it.
        if today.day.as_str() < day {
            let letters: Vec<u8> = (b'a'..=b'z').collect();
            let Ok(salt) = random_text(32, &letters) else { return false };
            *today = Today { day: day.into(), salt, seen: BTreeMap::new() };
        }
        let mixed = Sha256::digest(format!("{}|{}|{}", today.salt, v.ip, v.agent));
        let key = mixed[..8].iter().fold(String::new(), |t, b| t + &format!("{b:02x}"));
        if let Some(last) = today.seen.get_mut(&key) {
            let new = v.at - *last > VISIT;
            *last = v.at.max(*last);
            return new;
        }
        if known >= MOST_VISITORS {
            return false;
        }
        today.seen.insert(key, v.at);
        true
    }

    /// Drops what is too old, and what belongs to websites that are gone.
    fn tidy(&mut self, websites: &[String]) {
        let has = |name: &String| websites.contains(name);
        self.gone.extend(self.traffic.days.keys().filter(|n| !has(n)).cloned());
        self.gone.retain(|n| !has(n));
        self.visits.retain(|n, _| has(n));
        self.today.retain(|n, _| has(n));
        let has_log = |log: &String| has(log) || log.strip_suffix("-ssl_log").is_some_and(|n| has(&n.to_owned()));
        self.counted.retain(|log, _| has_log(log));
        self.archived.retain(|log, _| has_log(log));

        let first_hour = now() - HOURS_KEPT;
        let first_day = (Local::now().date_naive() - chrono::Duration::days(DAYS_KEPT)).to_string();
        self.traffic.hours.values_mut().for_each(|h| h.retain(|at, _| *at >= first_hour));
        self.traffic.days.values_mut().for_each(|d| d.retain(|day, _| *day >= first_day));
        self.traffic.hours.retain(|_, h| !h.is_empty());
        self.traffic.days.retain(|_, d| !d.is_empty());
        for v in self.visits.values_mut() {
            v.days.retain(|day, _| *day >= first_day);
            while v.months.len() > MONTHS_KEPT {
                v.months.pop_first();
            }
        }
        let today = today();
        self.today.retain(|_, t| t.day >= today);
        let days = &self.traffic.days;
        self.gone.retain(|n| days.contains_key(n));
    }
}

fn count(counts: &mut BTreeMap<String, u64>, key: &str) {
    let end = key.char_indices().nth(200).map_or(key.len(), |(i, _)| i);
    *counts.entry(key[..end].to_owned()).or_default() += 1;
    if counts.len() > 2 * MOST_KEYS {
        let mut all: Vec<u64> = counts.values().copied().collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        let (least, mut room) = (all[MOST_KEYS], MOST_KEYS);
        counts.retain(|_, n| {
            let keep = *n > least || *n == least && room > 0;
            room = room.saturating_sub(keep as usize);
            keep
        });
    }
}

/// In the server's time zone, like the logs.
fn today() -> String {
    Local::now().date_naive().to_string()
}

/// Year and month of a day.
fn month_of(day: &str) -> &str {
    &day[..7]
}

// ---- counting ----

impl<S: system::System> Panel<S> {
    /// Reads what is new in the logs. Runs every few minutes.
    pub fn count_visits(&self) {
        let users = self.lock().store.state.whole_accounts();
        // Documented without data.
        let hooked = self.event("Stats", "RunAll", None, |_| json!({}));
        let _ = self.begin_stage(&hooked, "pre");
        for user in users {
            let hooked = self.event("Stats", "RunUser", Some(&user), |p| described(p, &user));
            let _ = self.begin_stage(&hooked, "pre");
            if let Err(e) = self.count_account(&user) {
                panelkeel_log::error!("the visits of {user} could not be counted: {e}");
            }
            self.end_stage(hooked, "post", None);
        }
        self.end_stage(hooked, "post", None);
    }

    fn count_account(&self, user: &str) -> io::Result<()> {
        let names = |p: &Inner<S>| -> Vec<String> { domains::websites(p, user).into_iter().map(|w| w.name).collect() };
        let (account, mut counts, websites, watched, uncounted) = {
            let p = self.lock();
            // Removed in the meantime.
            let Ok(a) = p.account(user) else { return Ok(()) };
            let uncounted = p.store.state.stats.uncounted.get(user).cloned().unwrap_or_default();
            (a.clone(), Counts::load(&p, user)?, names(&p), leech::places(&p, user), uncounted)
        };
        // Others can use the panel while this reads long logs.
        for site in &websites {
            let watched = watched.get(site).map_or(&[][..], |w| w);
            for log in logs(site) {
                let from = counts.counted.get(&log).copied().unwrap_or_default();
                let mut at = from;
                loop {
                    let (lines, next) = self.lock().system.new_lines(&log, at)?;
                    let end = lines.is_empty();
                    counts.add(site, &lines, watched, !uncounted.contains(site));
                    at = next;
                    if end {
                        break;
                    }
                }
                if at != from {
                    counts.counted.insert(log, at);
                }
            }
        }
        let choice = archive_choice(&self.lock().store.state, user);
        // Once a day, and soon after somebody turns it on.
        let archived = format!("{} {}", today(), choice.on);
        if counts.archived_on != archived {
            counts.archived_on = archived;
            if let Err(e) = self.archive_account(user, &account, &choice, &websites, &mut counts) {
                panelkeel_log::warn!("the logs of {user} could not be archived, and wait for tomorrow: {e}");
            }
        }
        self.act_on_leeches(user, &mut counts.sign_ins);
        let mut p = self.lock();
        // Counts of an account that was removed since then must not come back.
        let same =
            |a: &store::Account| (a.uid, a.created_at, &a.domain) == (account.uid, account.created_at, &account.domain);
        if p.account(user).is_ok_and(same) {
            counts.tidy(&names(&p));
            counts.counted_at = now();
            counts.save(&p, user)?;
            apply(&mut p, user, &counts)?;
            let today = today();
            let month = month_of(&today);
            if let Err(e) = p.watch_limits(user, month, counts.month(month)) {
                panelkeel_log::error!("the limits of {user} could not be watched: {e:?}");
            }
        }
        drop(p);
        self.tell_disk_levels();
        self.deliver();
        Ok(())
    }

    fn archive_account(
        &self,
        user: &str,
        account: &store::Account,
        choice: &Archive,
        websites: &[String],
        counts: &mut Counts,
    ) -> io::Result<()> {
        let (write, gid, mask, keep) = {
            let p = self.lock();
            let state = &p.store.state;
            (p.system.archiver(), p.system.group_id(user)?, state.settings.flag(&MASK), server_days(state))
        };
        if choice.on {
            let month = Local::now().format("%b-%Y");
            for log in websites.iter().flat_map(|w| logs(w)) {
                let file = format!("{}-{month}.gz", log.replace('*', "_wildcard_"));
                loop {
                    let from = counts.archived.get(&log).copied().unwrap_or_default();
                    let (lines, next) = self.lock().system.new_lines(&log, from)?;
                    if lines.is_empty() {
                        break;
                    }
                    let lines = if mask { masked(&lines) } else { lines };
                    write(&account.home, account.uid, gid, &file, &lines)?;
                    counts.archived.insert(log.clone(), next);
                }
            }
        } else {
            // Turned on again later, it begins with the logs of that time.
            counts.archived.clear();
        }
        let days = i64::from(choice.days.unwrap_or(keep));
        let first = Local::now().date_naive().with_day(1).unwrap_or_default();
        let mut doomed = vec![];
        for (file, changed) in self.lock().system.archives(&account.home, account.uid)? {
            let Some(month) = websites.iter().flat_map(|w| logs(w)).find_map(|log| archive_month(&file, &log)) else {
                // Not one of ours.
                continue;
            };
            let old = days > 0 && changed < now() - days * 86_400;
            if old || choice.only_this_month && month < first {
                doomed.push(file);
            }
        }
        if doomed.is_empty() {
            return Ok(());
        }
        let folder = format!("{}/logs", account.home);
        let facts = json!({ "log_type": "web", "user": user, "base_path": folder, "retention_days": days });
        let mut hooked = self.event(RETENTION, "pre_deletion", None, |_| facts.clone());
        let paths: Vec<String> = doomed.iter().map(|f| format!("{folder}/{f}")).collect();
        hooked.add_data(&json!({ "files_to_delete": paths }));
        let _ = self.begin_stage(&hooked, "pre");
        let mut deleted = 0;
        let done = doomed.iter().try_for_each(|file| {
            deleted += 1;
            self.lock().system.delete_archive(&account.home, account.uid, gid, file)
        });
        let mut hooked = self.event(RETENTION, "post_deletion", None, |_| facts);
        hooked.add_data(&json!({ "deleted_count": deleted - done.is_err() as usize }));
        self.end_stage(hooked, "post", None);
        done
    }
}

/// What is documented for the hooks around the counting of one account.
fn described<S: system::System>(p: &Inner<S>, user: &str) -> Value {
    let Ok(a) = p.account(user) else { return json!({ "user": user }) };
    let sites = domains::websites(p, user);
    let logs = sites.iter().flat_map(|w| logs(&w.name).map(|log| (w.name.clone(), log)));
    let logs = logs
        .map(|(domain, file)| json!({ "domain": domain, "logfile": crate::sites::log_path(&file), "filename": file }));
    json!({
        "lastruntime": Counts::load(p, user).map_or(0, |c| c.counted_at), "user": user, "homedir": a.home,
        // Which programs analyse each website. The panel counts by itself.
        "rLOG_CONF": {},
        "maindomain": a.domain, "rALLDOMAINS": sites.iter().map(|w| &w.name).collect::<Vec<_>>(),
        "logfiledesc": logs.collect::<Vec<_>>(),
    })
}

/// The names of a website's logs.
pub(crate) fn logs(site: &str) -> [String; 2] {
    [site.to_owned(), format!("{site}-ssl_log")]
}

/// The first day of the month that an archive of this log is for.
fn archive_month(file: &str, log: &str) -> Option<NaiveDate> {
    let month = file.strip_suffix(".gz")?.strip_prefix(&log.replace('*', "_wildcard_"))?.strip_prefix('-')?;
    NaiveDate::parse_from_str(&format!("1-{month}"), "%d-%b-%Y").ok()
}

/// Stops or starts the account's websites if its traffic says so.
fn apply<S: system::System>(p: &mut Inner<S>, user: &str, counts: &Counts) -> io::Result<()> {
    let Ok(account) = p.account(user) else { return Ok(()) };
    let suspended = account.suspension.is_some();
    let limit = account.limits.bandwidth_mb.map(|mb| mb.saturating_mul(1 << 20));
    let today = today();
    let forgiven = p.store.state.stats.forgiven.get(user) == Some(&today);
    let over = !forgiven
        && limits_traffic(&p.store.state.settings)
        && limit.is_some_and(|l| counts.month(month_of(&today)) >= l);
    if over == p.store.state.stats.over_limit.contains(user) {
        return Ok(());
    }
    let change = |p: &mut Inner<S>, over: bool| {
        p.store.update(|s| {
            if over {
                s.stats.over_limit.insert(user.into())
            } else {
                s.stats.over_limit.remove(user)
            };
        })
    };
    change(p, over)?;
    let done = match p.site(user, suspended) {
        Ok(site) if over => {
            crate::accounts::notices::write(p, &site.owner).and_then(|()| p.system.publish_site(&site).map(|_| ()))
        }
        Ok(site) => p.system.publish_site(&site).map(|_| ()),
        Err(e) => Err(io::Error::other(format!("{e:?}"))),
    };
    if done.is_err() {
        // So that the next count tries again.
        change(p, !over)?;
    } else {
        panelkeel_log::info!(
            "the websites of {user} {}",
            if over { "used up their traffic" } else { "have traffic left" }
        );
    }
    done
}

/// Opens the websites until the day ends. Documented: until the next check, which other systems do once a day.
pub(crate) fn reopen<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| {
        s.stats.forgiven.retain(|_, day| *day == today());
        s.stats.forgiven.insert(user.into(), today())
    })?;
    apply_limit(p, user)
}

const NO_TRAFFIC_LIMIT: Key = Key::main("skipbwlimitcheck", KeyKind::Flag, "0", "traffic");
const ARCHIVES: Key = Key::main("default_archive-logs", KeyKind::Flag, "1", "visitor logs");
const ONLY_THIS_MONTH: Key = Key::main("default_remove-old-archived-logs", KeyKind::Flag, "1", "visitor logs");
const KEEP: Key = Key::main("web_log_retention_days", KeyKind::Text(days_to_keep), "0", "visitor logs");
const MASK: Key = Key::main("anonymize_ips_in_rotated_logs", KeyKind::Flag, "0", "visitor logs");
pub const SETTINGS: &[Key] = &[NO_TRAFFIC_LIMIT, ARCHIVES, ONLY_THIS_MONTH, KEEP, MASK];

fn days_to_keep(text: &str) -> Result<String, String> {
    match text.parse::<u32>() {
        Ok(n) if n == 0 || (3..=999).contains(&n) => Ok(n.to_string()),
        _ => Err("The days must be a whole number from 3 to 999, or 0 to keep the logs.".into()),
    }
}

/// Documented: without this check every account has unlimited traffic.
pub(crate) fn limits_traffic(v: &Values) -> bool {
    !v.flag(&NO_TRAFFIC_LIMIT)
}

/// How long archives stay for accounts without a choice. 0: for ever.
pub(crate) fn server_days(state: &store::State) -> u32 {
    state.settings.text(&KEEP).parse().unwrap_or(0)
}

/// What the account chose, or what counts for accounts that chose nothing.
fn archive_choice(state: &store::State, user: &str) -> Archive {
    let server = || Archive {
        on: state.settings.flag(&ARCHIVES),
        only_this_month: state.settings.flag(&ONLY_THIS_MONTH),
        days: None,
    };
    state.stats.archives.get(user).cloned().unwrap_or_else(server)
}

/// Every line begins with an address. Documented: an IPv4 address loses its last number, an IPv6 address
/// all but its first 48 bits, and an IPv4 address inside of one counts as such.
fn masked(lines: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines.split_inclusive(|b| *b == b'\n') {
        let end = line.iter().position(|b| *b == b' ').unwrap_or(0);
        let address = std::str::from_utf8(&line[..end]).ok().and_then(|a| a.parse::<IpAddr>().ok());
        let Some(address) = address else {
            out.extend_from_slice(line);
            continue;
        };
        let hidden: IpAddr = match address.to_canonical() {
            IpAddr::V4(a) => Ipv4Addr::from_bits(a.to_bits() & !0xff).into(),
            IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() & (u128::MAX << 80)).into(),
        };
        out.extend_from_slice(hidden.to_string().as_bytes());
        out.extend_from_slice(&line[end..]);
    }
    out
}

/// The account's own choice how long its archives stay.
pub(crate) fn archive_days(state: &store::State, user: &str) -> Option<u32> {
    state.stats.archives.get(user).and_then(|a| a.days)
}

pub(crate) fn apply_limit<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let counts = Counts::load(p, user)?;
    apply(p, user, &counts)
}

/// Forgets the visits of websites that are gone. Their traffic still counts for the month.
/// Bytes that the websites of these accounts sent in this month.
pub(crate) fn used_this_month<S: system::System>(p: &Inner<S>, users: impl Iterator<Item = String>) -> io::Result<u64> {
    let today = today();
    let month = month_of(&today);
    users.map(|u| Counts::load(p, &u).map(|c| c.month(month))).sum()
}

pub(crate) fn websites_gone<S: system::System>(p: &mut Inner<S>, user: &str, gone: &[String]) {
    if gone.is_empty() {
        return;
    }
    let forget = |p: &mut Inner<S>| -> io::Result<()> {
        let mut counts = Counts::load(p, user)?;
        let left: Vec<String> = domains::websites(p, user).into_iter().map(|w| w.name).collect();
        counts.tidy(&left);
        counts.save(p, user)?;
        // A website of the same name that is made later is counted again.
        p.store.update(|s| {
            if let Some(u) = s.stats.uncounted.get_mut(user) {
                u.retain(|n| left.contains(n));
            }
        })
    };
    if let Err(e) = forget(p) {
        panelkeel_log::error!("the visits of removed websites of {user} are left over: {e}");
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    or_none(fs::remove_file(file(p, user)))?;
    p.store.update(|s| {
        s.stats.over_limit.remove(user);
        s.stats.archives.remove(user);
        s.stats.uncounted.remove(user);
        s.stats.forgiven.remove(user);
        s.stats.leech.remove(user);
    })
}

// ---- operations ----

/// The website that a domain of the account shows.
pub(crate) fn website<S: system::System>(p: &Inner<S>, account: &str, domain: &str) -> Result<Website, Failure> {
    let wanted = domains::name(domain)?;
    let found = domains::websites(p, account).into_iter().find(|w| w.name == wanted || w.aliases.contains(&wanted));
    match found {
        Some(w) => Ok(w),
        None => reject(format!("The account has no domain “{wanted}”.")),
    }
}

fn error_file<S: system::System>(
    p: &Inner<S>,
    account: &store::Account,
    user: &str,
    domain: &str,
    which: ErrorFile,
) -> Result<String, Failure> {
    let w = website(p, user, domain)?;
    Ok(match which {
        ErrorFile::Panel => web::error_log(&account.domain),
        ErrorFile::Home => "error_log".into(),
        ErrorFile::Docroot => {
            let folder = w.docroot.strip_prefix(&account.home).unwrap_or_default().trim_start_matches('/');
            format!("{folder}/error_log")
        }
    })
}

fn look<S: system::System>(
    p: &Inner<S>,
    user: &str,
    domain: &str,
    which: ErrorFile,
    most: usize,
) -> Result<(LogFile, Tail), Failure> {
    let a = p.account(user)?;
    let path = error_file(p, a, user, domain, which)?;
    let found = p.system.own_tail(&a.home, a.uid, &path, most);
    let (tail, result) = match found {
        Ok(Some(t)) => (t.clone(), Ok((t.size, t.changed))),
        Ok(None) => (Tail::default(), Err("There is no such file yet.".to_owned())),
        Err(_) => (
            Tail::default(),
            Err("The file could not be read. Is it a link, or does it belong to someone else?".to_owned()),
        ),
    };
    Ok((LogFile { which, path: format!("{}/{path}", a.home), found: result }, tail))
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let own = |p: &Inner<S>, user: &str| {
        caller.may_use(user)?;
        p.account(user).cloned()
    };
    let read = |p: &Inner<S>, user: &str| Counts::load(p, user).map_err(internal("read the statistics"));
    match op {
        Op::Traffic { account } => {
            let limit_mb = own(p, &account)?.limits.bandwidth_mb;
            Ok(Reply::Traffic { traffic: read(p, &account)?.traffic, today: today(), limit_mb })
        }
        Op::TrafficOfAll { year, month } => {
            let month = format!("{year:04}-{month:02}");
            let mut all = Vec::new();
            for (user, a) in p.scope(caller, &None, "show-bandwidth")? {
                let counts = read(p, &user)?;
                let mut websites: BTreeMap<String, (u64, bool)> =
                    domains::websites(p, &user).into_iter().map(|w| (w.name, (0, false))).collect();
                for (site, bytes) in counts.traffic.month(&month) {
                    if bytes > 0 || websites.contains_key(site) {
                        websites.insert(site.into(), (bytes, counts.gone.contains(site)));
                    }
                }
                all.push(AccountTraffic {
                    user,
                    domain: a.domain,
                    owner: a.owner,
                    ip: a.ip,
                    package: a.package,
                    limit_mb: a.limits.bandwidth_mb,
                    websites: websites.into_iter().map(|(n, (bytes, gone))| (n, bytes, gone)).collect(),
                });
            }
            Ok(Reply::TrafficOfAll(all))
        }
        Op::Limit { user, megabytes } => {
            caller.need("limit-bandwidth")?;
            let mut limits = p.account(&user)?.limits.clone();
            limits.bandwidth_mb = megabytes;
            quota::within(p, caller, &user, &limits)?;
            p.change_limits(&user, limits, |_| ())?;
            Ok(Reply::Done)
        }
        Op::Visits { account, domain } => {
            own(p, &account)?;
            let site = website(p, &account, &domain)?.name;
            let visits = read(p, &account)?.visits.remove(&site).unwrap_or_default();
            Ok(Reply::Visits { site, visits, today: today() })
        }
        Op::Counting { account } => {
            own(p, &account)?;
            let off = p.store.state.stats.uncounted.get(&account);
            let on = |name: &String| !off.is_some_and(|o| o.contains(name));
            Ok(Reply::Counting(
                domains::websites(p, &account).into_iter().map(|w| (w.name.clone(), on(&w.name))).collect(),
            ))
        }
        Op::SetCounting { account, domain, on } => {
            own(p, &account)?;
            let site = website(p, &account, &domain)?.name;
            let changed = p.store.update(|s| {
                let off = s.stats.uncounted.entry(account).or_default();
                if on { off.remove(&site) } else { off.insert(site) }
            });
            changed.map_err(internal("save the change"))?;
            Ok(Reply::Done)
        }
        Op::Visitors { account, domain, most } => {
            own(p, &account)?;
            let site = website(p, &account, &domain)?.name;
            let most = most.min(MOST_LINES);
            let mut all = Vec::new();
            for (n, log) in logs(&site).iter().enumerate() {
                let lines = p.system.newest_lines(log, most).map_err(internal("read the visitor log"))?;
                all.extend(lines.iter().filter_map(|l| parse(l)).map(|(v, _)| Visitor { secure: n == 1, ..v }));
            }
            // Newest first.
            all.sort_by_key(|v| std::cmp::Reverse(v.at));
            all.truncate(most);
            Ok(Reply::Visitors(all))
        }
        Op::WebErrors { account, domain, most } => {
            let a = own(p, &account)?;
            website(p, &account, &domain)?;
            let log = format!("{}-error", a.domain);
            let lines = p.system.newest_lines(&log, most.min(MOST_LINES));
            Ok(Reply::Lines(lines.map_err(internal("read the error log"))?))
        }
        Op::ErrorFiles { account, domain } => {
            own(p, &account)?;
            let places = [ErrorFile::Panel, ErrorFile::Docroot, ErrorFile::Home];
            let files = places.into_iter().map(|w| look(p, &account, &domain, w, 0).map(|(f, _)| f));
            Ok(Reply::Files(files.collect::<Result<_, _>>()?))
        }
        Op::ErrorFile { account, domain, which, most } => {
            own(p, &account)?;
            let (file, tail) = look(p, &account, &domain, which, most.clamp(1, MOST_LINES))?;
            Ok(Reply::File { file, lines: tail.lines, partial: tail.partial })
        }
        Op::ArchiveSettings { account } => {
            own(p, &account)?;
            let state = &p.store.state;
            Ok(Reply::Archive { choice: archive_choice(state, &account), server_days: server_days(state) })
        }
        Op::SetArchive { account, archive, only_this_month, days } => {
            own(p, &account)?;
            if matches!(days, Some(Choice::Own(d)) if d > MOST_DAYS) {
                return reject(format!("Archives can stay for up to {MOST_DAYS} days, or without an end."));
            }
            let before = archive_choice(&p.store.state, &account);
            let changed = p.store.update(|s| {
                let a = s.stats.archives.entry(account).or_insert(before);
                a.on = archive.unwrap_or(a.on);
                a.only_this_month = only_this_month.unwrap_or(a.only_this_month);
                if let Some(days) = days {
                    a.days = days.own();
                }
            });
            changed.map_err(internal("save the change"))?;
            Ok(Reply::Done)
        }
        Op::Archives { account } => {
            let a = own(p, &account)?;
            let files = p.system.archives(&a.home, a.uid).map_err(|_| {
                Failure::Rejected("The folder “logs” in the home directory could not be read. Is it a link?".into())
            })?;
            let path = |name: &str| format!("{}/logs/{name}", a.home);
            Ok(Reply::Archives(files.into_iter().map(|(n, at)| (n.clone(), path(&n), at)).collect()))
        }
        Op::DeleteArchive { account, file } => {
            let a = own(p, &account)?;
            let known = p.system.archives(&a.home, a.uid).unwrap_or_default().iter().any(|(n, _)| *n == file);
            if !known || file.contains('/') {
                return reject("There is no such archive.");
            }
            let gid = p.system.group_id(&account).map_err(internal("look up the group"))?;
            p.system.delete_archive(&a.home, a.uid, gid, &file).map_err(internal("delete the archive"))?;
            Ok(Reply::Done)
        }
    }
}
