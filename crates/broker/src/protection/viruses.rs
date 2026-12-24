//! The virus scanner: customers scan their files, and Exim shows it the mail.
//!
//! One thread works on all scans in turn, a few seconds each, so that they
//! never take more than one processor. A program that has become the
//! account's user reads the files. Root only keeps the results.

use crate::{Inner, Panel, files, internal, mail, now, reject, store, system};
use panelkeel_proto::Failure;
use panelkeel_proto::files::{Cure, Reply as Done, Work};
use panelkeel_proto::protection::{Area, Op, Reply, Scan, Viruses};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Exim's configuration has the same.
pub(crate) fn socket() -> &'static str {
    panelkeel_places::here().clamd_socket
}
const PIECE: u32 = 5;
/// More would not help anybody, and every change writes the whole state file.
const MOST_FOUND: usize = 1000;
const LOG: &str = ".clamavconnector.disinfection.log";
const EVERYTHING: [Area; 4] = [Area::Home, Area::Mail, Area::PublicHtml, Area::PublicFtp];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Messages with viruses are refused.
    mail: bool,
    areas: BTreeSet<Area>,
    /// Accounts for which something else holds.
    own: BTreeMap<String, BTreeSet<Area>>,
    scans: BTreeMap<String, Kept>,
}

impl Default for State {
    fn default() -> Self {
        Self { mail: true, areas: EVERYTHING.into(), own: BTreeMap::new(), scans: BTreeMap::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    #[serde(flatten)]
    scan: Scan,
    /// Where to go on. Nothing before the files are counted.
    after: Option<String>,
}

impl State {
    pub(super) fn forget(&mut self, user: &str) {
        self.own.remove(user);
        self.scans.remove(user);
    }

    fn areas(&self, user: &str) -> &BTreeSet<Area> {
        self.own.get(user).unwrap_or(&self.areas)
    }
}

/// For Exim: whether it asks the scanner about mail. It looks for the scanner itself.
pub(crate) fn line(state: &store::State) -> String {
    format!("mail: {}\n", if state.protection.viruses.mail { "yes" } else { "no" })
}

/// The scanner answers. It is installed only on servers with enough memory.
/// Made by the program that downloads them, from both kinds of file that it keeps.
/// Whether the files of the account are being searched.
pub(crate) fn at_work(state: &store::State, user: &str) -> bool {
    state.protection.viruses.scans.get(user).is_some_and(|k| k.scan.ended.is_none())
}

pub(super) fn signatures_age() -> Option<std::time::Duration> {
    let files = std::fs::read_dir("/var/lib/clamav").ok()?.flatten();
    let lists = files.filter(|f| {
        let name = f.file_name();
        ["daily.cvd", "daily.cld"].iter().any(|n| name == *n)
    });
    lists.filter_map(|f| f.metadata().ok()?.modified().ok()?.elapsed().ok()).min()
}

pub(super) fn ready() -> bool {
    UnixStream::connect(socket()).is_ok()
}

pub(super) fn installed() -> bool {
    ["/usr/sbin/clamd", "/usr/bin/clamd"].iter().any(|p| Path::new(p).exists())
}

fn folder(area: Area) -> &'static str {
    match area {
        Area::Home => "",
        Area::Mail => "mail",
        Area::PublicHtml => "public_html",
        Area::PublicFtp => "public_ftp",
    }
}

fn need<S: system::System>(inner: &Inner<S>) -> Result<(), Failure> {
    if !inner.system.viruses_installed() {
        return reject("The virus scanner is not installed on this server.");
    }
    if inner.system.viruses_ready() { Ok(()) } else { reject("The virus scanner does not run at the moment.") }
}

pub(super) fn run<S: system::System>(p: &Panel<S>, op: Op) -> Result<Reply, Failure> {
    let mut inner = p.lock();
    match op {
        Op::Viruses => Ok(Reply::Viruses(settings(&inner))),
        Op::SetViruses { mail, areas } => {
            if !inner.system.viruses_installed() {
                return reject("The virus scanner is not installed on this server.");
            }
            let before = inner.store.state.protection.viruses.clone();
            inner.save(|s| {
                let v = &mut s.protection.viruses;
                v.mail = mail.unwrap_or(v.mail);
                v.areas = areas.unwrap_or_else(|| v.areas.clone());
            })?;
            if let Err(e) = mail::refresh(&mut inner) {
                inner.save(|s| s.protection.viruses = before)?;
                return Err(internal("tell the mail server")(e));
            }
            Ok(Reply::Viruses(settings(&inner)))
        }
        Op::SetScanAreas { account, areas } => {
            inner.account(&account)?;
            inner.save(|s| {
                let own = &mut s.protection.viruses.own;
                match areas {
                    Some(areas) => own.insert(account, areas),
                    None => own.remove(&account),
                };
            })?;
            Ok(Reply::Viruses(settings(&inner)))
        }
        Op::ScanAreas { account } => {
            need(&inner)?;
            Ok(Reply::Areas(inner.store.state.protection.viruses.areas(&account).clone()))
        }
        Op::StartScan { account, area } => {
            need(&inner)?;
            let v = &inner.store.state.protection.viruses;
            if !v.areas(&account).contains(&area) {
                return reject("The administrator does not allow scans of this folder.");
            }
            if v.scans.get(&account).is_some_and(|k| k.scan.ended.is_none()) {
                return reject("A scan is already running.");
            }
            // A suspended account's files are left alone.
            files::who(&inner, &account)?;
            let scan = Scan { area, started: now(), ..Scan::default() };
            inner.save(|s| _ = s.protection.viruses.scans.insert(account, Kept { scan, after: None }))?;
            Ok(Reply::Done)
        }
        Op::StopScan { account } => {
            let running = |k: &&mut Kept| k.scan.ended.is_none();
            if inner.store.state.protection.viruses.scans.get(&account).is_none_or(|k| k.scan.ended.is_some()) {
                return reject("No scan is running.");
            }
            inner.save(|s| {
                if let Some(k) = s.protection.viruses.scans.get_mut(&account).filter(running) {
                    k.scan.ended = Some(now());
                    k.scan.problem = "The scan was stopped.".into();
                }
            })?;
            Ok(Reply::Done)
        }
        Op::ScanStatus { account } => {
            let found = inner.store.state.protection.viruses.scans.get(&account);
            Ok(Reply::Scan(found.map(|k| Box::new(k.scan.clone()))))
        }
        Op::Disinfect { account, actions } => {
            let (worker, who) = files::who(&inner, &account)?;
            let Some(kept) = inner.store.state.protection.viruses.scans.get(&account) else {
                return reject("Scan the files first.");
            };
            if kept.scan.ended.is_none() {
                return reject("Wait for the end of the scan.");
            }
            // Documented: files that the scan did not find are left out.
            let known = |path: &str| kept.scan.found.iter().any(|(f, _)| f == path);
            let full = |path: &str| match path.strip_prefix('/') {
                Some(_) => path.to_owned(),
                None => format!("{}/{path}", who.home),
            };
            let all: Vec<(String, Cure)> =
                actions.into_iter().map(|(p, c)| (full(&p), c)).filter(|(p, _)| known(p)).collect();
            if all.is_empty() {
                return reject("None of these files was found by the last scan.");
            }
            drop(inner);
            let answer = worker.run(&who, Work::Cure { files: all, log: LOG.into() });
            let answer = answer.map_err(internal("change the files"))?.map_err(Failure::Rejected)?;
            let Done::Cured(done) = answer else { return reject("The files were not changed.") };
            let gone: BTreeSet<String> = done
                .iter()
                .filter(|(_, state, _)| !["error", "no-action"].contains(&state.as_str()))
                .map(|d| d.0.clone())
                .collect();
            let log = format!("{}/{LOG}", who.home);
            p.lock().save(|s| {
                if let Some(k) = s.protection.viruses.scans.get_mut(&account) {
                    k.scan.found.retain(|(f, _)| !gone.contains(f));
                    k.scan.cured = done;
                    k.scan.log.clone_from(&log);
                }
            })?;
            Ok(Reply::Log(log))
        }
        other => Err(internal("answer")(std::io::Error::other(format!("{other:?} is not about viruses")))),
    }
}

fn settings<S: system::System>(inner: &Inner<S>) -> Viruses {
    let v = &inner.store.state.protection.viruses;
    Viruses {
        installed: inner.system.viruses_installed(),
        running: inner.system.viruses_ready(),
        mail: v.mail,
        areas: v.areas.clone(),
        own: v.own.clone(),
    }
}

impl<S: system::System> Panel<S> {
    /// Works some seconds on the scan that waited longest. Says whether there was one.
    pub fn scan_files(&self, last: &mut String) -> bool {
        let next = {
            let inner = self.lock();
            let open = |(_, k): &(&String, &Kept)| k.scan.ended.is_none();
            let all: Vec<_> = inner.store.state.protection.viruses.scans.iter().filter(open).collect();
            // After the one of the last time, in the order of the names.
            let next = all.iter().find(|(user, _)| *user > last).or_else(|| all.first());
            next.map(|(user, k)| ((*user).clone(), (*k).clone(), files::who(&inner, user)))
        };
        let Some((user, kept, ready)) = next else { return false };
        last.clone_from(&user);
        let dir = folder(kept.scan.area).to_owned();
        let work = match &kept.after {
            None => Work::CountFiles { dir },
            Some(after) => Work::Scan { dir, after: after.clone(), seconds: PIECE },
        };
        let answer = ready.map_err(|_| "The account is suspended.".to_owned()).and_then(|(worker, who)| {
            let answer = worker.run(&who, work);
            answer.map_err(|e| {
                panelkeel_log::error!("the files of {user} could not be scanned: {e}");
                "The files could not be read.".to_owned()
            })?
        });
        let result = self.lock().save(|s| {
            let scans = &mut s.protection.viruses.scans;
            // Stopped, or begun again, while the program worked.
            let Some(k) = scans.get_mut(&user).filter(|k| k.scan.started == kept.scan.started) else { return };
            if k.scan.ended.is_none() {
                note(k, answer);
            }
        });
        if let Err(e) = result {
            // Without a pause it would try again at once.
            panelkeel_log::error!("the result of a scan could not be saved: {e:?}");
            return false;
        }
        true
    }
}

/// Adds what the last piece brought.
fn note(k: &mut Kept, answer: Result<Done, String>) {
    let scan = &mut k.scan;
    match answer {
        Ok(Done::Counted { files, bytes }) => {
            (scan.total_files, scan.total_bytes) = (files, bytes);
            k.after = Some(String::new());
        }
        Ok(Done::Scanned { files, bytes, skipped, found, current, after, end }) => {
            scan.files += files;
            scan.bytes += bytes;
            scan.skipped += skipped;
            scan.current = current;
            scan.found.extend(found);
            // Files can come and go meanwhile.
            scan.total_files = scan.total_files.max(scan.files);
            scan.total_bytes = scan.total_bytes.max(scan.bytes);
            k.after = Some(after);
            if scan.found.len() >= MOST_FOUND {
                scan.found.truncate(MOST_FOUND);
                scan.problem = format!("The scan ended early, because it found {MOST_FOUND} files with viruses.");
            }
            if end || !scan.problem.is_empty() {
                scan.ended = Some(now());
            }
        }
        Ok(_) => {}
        Err(why) => (scan.problem, scan.ended) = (why, Some(now())),
    }
}
