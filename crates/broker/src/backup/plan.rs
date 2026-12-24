//! Scheduled backups: when they are due, where they lie, which ones stay, and what is in them.

use super::archive::{Entry, Kind};
use super::jobs::{Done, Work};
use super::{pack, problem, reason, remote, today, tools};
use crate::{Inner, reject, system};
use chrono::{Datelike, NaiveDate};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::*;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

/// Beside the accounts of a set. Folders without it are not ours, so they are never deleted.
const STATUS: &str = ".panelkeel.json";
const PERIODS: [Period; 3] = [Period::Daily, Period::Weekly, Period::Monthly];

fn schedule(s: &Settings, p: Period) -> &Schedule {
    match p {
        Period::Daily => &s.daily,
        Period::Weekly => &s.weekly,
        Period::Monthly => &s.monthly,
    }
}

/// The folders that a setting may name. The published limits for the staging folder count for both.
pub(super) fn check_folder(text: &str) -> Result<(), Failure> {
    let path = Path::new(text);
    let top = path.components().nth(1).map(|c| c.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
    let alone = path.components().count() == 2 && ["home", "var", "usr"].contains(&top.as_str());
    let never = ["", "etc", "dev", "sys", "proc", "run", "boot"].contains(&top.as_str());
    if !path.is_absolute() || never || alone || text.contains('\\') || text.contains("..") || text.len() > 500 {
        return reject(format!("“{}” cannot be used for backups.", text.escape_debug()));
    }
    // Only existing parts can be checked now. The others are made when they are needed.
    let there = path.ancestors().find(|p| p.exists()).unwrap_or(Path::new("/"));
    tools::safe_folder(there).map_err(Failure::Rejected)
}

pub(super) fn check<S: system::System>(p: &Inner<S>, s: &Settings) -> Result<(), Failure> {
    check_folder(&s.folder)?;
    check_folder(&s.staging)?;
    for period in PERIODS {
        let one = schedule(s, period);
        let good = |d: &u32| match period {
            Period::Daily | Period::Weekly => *d <= 6,
            Period::Monthly => (1..=31).contains(d),
        };
        if !one.days.iter().all(good) || one.enabled && one.days.is_empty() {
            return reject("The days of a backup must be weekdays from 0 to 6, or days of the month from 1 to 31.");
        }
        if one.enabled && !(1..=9999).contains(&one.keep) {
            return reject("The number of backups to keep must be from 1 to 9999.");
        }
    }
    if s.enabled && !PERIODS.iter().any(|p| schedule(s, *p).enabled) {
        return reject("Choose at least one of daily, weekly and monthly.");
    }
    if s.enabled && !s.accounts {
        return reject("Backups of the server's system files are not supported, so accounts must be on.");
    }
    if s.min_free_percent && s.min_free > 99 {
        return reject("The free space must be below 100 percent.");
    }
    if !(600..=7 * 86400).contains(&s.backup_timeout) || !(600..=7 * 86400).contains(&s.restore_timeout) {
        return reject("The time limits must be from 600 to 604800 seconds.");
    }
    if !s.keep_local && !p.store.state.backup.destinations.values().any(|d| !d.disabled) {
        return reject("The copy on this server can only be given up if there is another destination.");
    }
    Ok(())
}

/// The kinds of backup that are due on this day.
pub(super) fn due(s: &Settings, day: NaiveDate) -> Vec<Period> {
    let weekday = day.weekday().num_days_from_sunday();
    let hit = |p: &Period| {
        let one = schedule(s, *p);
        one.enabled && one.days.contains(&if *p == Period::Monthly { day.day() } else { weekday })
    };
    PERIODS.into_iter().filter(hit).collect()
}

fn folder_of(s: &Settings, set: &Set) -> PathBuf {
    Path::new(&s.folder).join(set.id())
}

/// The sets on this server, the oldest first.
pub(super) fn sets(s: &Settings) -> Vec<Set> {
    if tools::safe_folder(Path::new(&s.folder)).is_err() {
        return vec![];
    }
    let mut out = Vec::new();
    for (period, below) in [(Period::Daily, ""), (Period::Weekly, "weekly"), (Period::Monthly, "monthly")] {
        for entry in fs::read_dir(Path::new(&s.folder).join(below)).into_iter().flatten().flatten() {
            let status = fs::read(entry.path().join(STATUS)).ok().and_then(|t| serde_json::from_slice::<Set>(&t).ok());
            let named = |set: &Set| set.period == period && entry.file_name() == *set.date && date(&set.date).is_ok();
            out.extend(status.filter(named));
        }
    }
    out.sort_by(|a, b| (&a.date, a.period).cmp(&(&b.date, b.period)));
    out
}

fn date(text: &str) -> Result<NaiveDate, Failure> {
    let day = NaiveDate::parse_from_str(text, DATE).ok().filter(|d| d.format(DATE).to_string() == text);
    day.ok_or_else(|| Failure::Rejected(format!("“{}” is not a date like 2026-12-31.", text.escape_debug())))
}

/// Reads what [`Set::id`] writes.
pub(super) fn read_id(id: &str) -> Result<(Period, String), Failure> {
    let (period, day) = match id.split_once('/') {
        None => (Period::Daily, id),
        Some(("weekly", d)) => (Period::Weekly, d),
        Some(("monthly", d)) => (Period::Monthly, d),
        _ => return reject("There is no such backup."),
    };
    date(day)?;
    Ok((period, day.into()))
}

/// The archive of one account in one set.
pub(super) fn file_of(s: &Settings, id: &str, user: &str) -> Result<PathBuf, Failure> {
    crate::validate::username(user).map_err(Failure::Rejected)?;
    let wanted = read_id(id)?;
    let set = sets(s).into_iter().find(|x| (x.period, &x.date) == (wanted.0, &wanted.1));
    let set = set.filter(|x| x.users.iter().any(|u| u == user));
    let Some(set) = set else { return reject(format!("There is no backup of “{user}” from {id} on this server.")) };
    let file = folder_of(s, &set).join("accounts").join(file_name(user, set.compressed));
    if file.exists() {
        Ok(file)
    } else {
        reject(format!("The backup of “{user}” from {id} is no longer on this server."))
    }
}

pub(super) fn file_name(user: &str, compressed: bool) -> String {
    format!("{user}.tar{}", if compressed { ".gz" } else { "" })
}

/// Which sets go, by their position. The last one was just made.
pub(super) fn doomed(good: &[bool], keep: usize, strict: bool) -> Vec<usize> {
    let Some(last) = good.last() else { return vec![] };
    if !last && !strict {
        return vec![];
    }
    let best = good.iter().rposition(|g| *g);
    let more = good.len().saturating_sub(keep.max(1));
    (0..good.len()).filter(|n| Some(*n) != best).take(more).collect()
}

fn write_status(folder: &Path, set: &Set) -> io::Result<()> {
    let tmp = folder.join(".status.new");
    let _ = fs::remove_file(&tmp);
    let mut f = super::new_file(&tmp)?;
    f.write_all(&serde_json::to_vec(set)?)?;
    f.sync_all()?;
    fs::rename(tmp, folder.join(STATUS))
}

fn enough_space(s: &Settings) -> Result<(), Failure> {
    if !s.check_space {
        return Ok(());
    }
    let (free, all) = tools::space(Path::new(&s.folder)).map_err(problem("measure the disk"))?;
    let needed = if s.min_free_percent { all / 100 * s.min_free } else { s.min_free << 20 };
    if free >= needed {
        return Ok(());
    }
    reject(format!("The disk with the backups has {} MB left, which is less than the settings ask for.", free >> 20))
}

/// The day's backup of all accounts. One that fails does not stop the others.
pub(super) fn run<S: system::System>(work: &mut Work<S>, force: bool, seconds: u64) -> Result<Done, Failure> {
    let (s, users) = {
        let p = work.panel.lock();
        let s = p.settings().clone();
        let takes = |u: &&String, a: &crate::store::Account| {
            !p.store.state.backup.off.contains(*u)
                && !p.store.state.nodes.keeps(u)
                && (s.suspended_accounts || a.suspension.is_none())
        };
        let users: Vec<String> =
            p.store.state.accounts.iter().filter(|(u, a)| takes(u, a)).map(|(u, _)| u.clone()).collect();
        (s, users)
    };
    let today = today();
    let mut periods = due(&s, date(&today)?);
    if periods.is_empty() && force {
        periods.extend(PERIODS.into_iter().find(|p| schedule(&s, *p).enabled));
    }
    let Some(first) = periods.first().copied() else { return reject("No backup is due today.") };
    // One that somebody started by hand is the day's backup too.
    work.panel.lock().save_backup(|s| s.last_run = today.clone())?;
    let base = Path::new(&s.folder);
    tools::make_folder(base).map_err(problem("make the backup folder"))?;
    enough_space(&s)?;

    let new = |period| Set {
        period,
        date: today.clone(),
        started: crate::now(),
        compressed: s.compress,
        users: vec![],
        complete: false,
    };
    let mut set = new(first);
    let folder = folder_of(&s, &set);
    let accounts = folder.join("accounts");
    tools::make_folder(&accounts).map_err(problem("make the backup folder"))?;
    write_status(&folder, &set).map_err(problem("write the backup"))?;
    let mut failed = Vec::new();
    for user in &users {
        let name = file_name(user, s.compress);
        let mut index = Index::default();
        let skip = Skip { databases: !s.databases, ..Skip::default() };
        work.log(&format!("Account {user}"));
        let packed = enough_space(&s).and_then(|()| {
            // Each account has its own time, so that one cannot use up everybody's.
            let mut own = work.part(seconds)?;
            let done = pack::pack_to_file(&mut own, user, &skip, false, &accounts.join(&name), |e| index.add(e));
            work.take_log(own);
            done
        });
        match packed {
            Ok(r) => {
                let gaps = super::jobs::gaps(&r);
                if !gaps.is_empty() {
                    failed.push(format!("{user} (not complete)"));
                    work.log(&gaps);
                }
                set.users.push(user.clone());
                // The other form of an earlier run on this day.
                let _ = fs::remove_file(accounts.join(file_name(user, !s.compress)));
                if s.index
                    && s.keep_local
                    && let Err(e) = index.write(&index_path(&s, &set.id(), user))
                {
                    work.log(&format!("The list of files could not be written: {e}"));
                }
            }
            Err(e) => {
                work.log(&format!("The backup of {user} failed: {}", reason(&e)));
                // Removed in the meantime.
                if work.panel.lock().store.state.accounts.contains_key(user) {
                    failed.push(user.clone());
                }
            }
        }
    }
    set.complete = failed.is_empty();
    write_status(&folder, &set).map_err(problem("write the backup"))?;

    let mut made = vec![set.clone()];
    for period in &periods[1..] {
        let copy = Set { period: *period, ..set.clone() };
        link(&s, &set, &copy).map_err(problem("copy the backup"))?;
        work.log(&format!("The backup is also the {} one.", copy.id().split('/').next().unwrap_or_default()));
        made.push(copy);
    }
    let mut lost = Vec::new();
    for one in &made {
        lost.extend(remote::send_set(work, &s, one)?);
        prune(work, &s, one)?;
    }
    if !failed.is_empty() {
        lost.insert(0, format!("These accounts have no complete backup: {}.", failed.join(", ")));
    }
    let problem = lost.join(" ");
    Ok(Done { file: folder.display().to_string(), problem, ..Done::default() })
}

/// The same files under another set, without using space again.
fn link(s: &Settings, from: &Set, to: &Set) -> io::Result<()> {
    let folder = folder_of(s, to);
    tools::make_folder(&folder.join("accounts"))?;
    write_status(&folder, &Set { complete: false, ..to.clone() })?;
    for user in &from.users {
        let name = Path::new("accounts").join(file_name(user, from.compressed));
        let target = folder.join(&name);
        let _ = fs::remove_file(&target);
        fs::hard_link(folder_of(s, from).join(&name), &target)?;
        let list = index_path(s, &from.id(), user);
        if list.exists() {
            let target = index_path(s, &to.id(), user);
            tools::make_folder(target.parent().unwrap_or(Path::new("/")))?;
            let _ = fs::remove_file(&target);
            fs::hard_link(list, target)?;
        }
    }
    write_status(&folder, to)
}

/// Deletes the sets that the settings no longer keep, here and at the destinations.
fn prune<S: system::System>(work: &mut Work<S>, s: &Settings, made: &Set) -> Result<(), Failure> {
    let mut same: Vec<Set> = sets(s).into_iter().filter(|x| x.period == made.period).collect();
    // A repeated backup of today is the last one too.
    same.sort_by_key(|x| x.date == made.date);
    let good: Vec<bool> = same.iter().map(|x| x.complete).collect();
    let one = schedule(s, made.period);
    for n in doomed(&good, one.keep as usize, one.strict) {
        let id = same[n].id();
        delete(s, &id).map_err(problem("delete an old backup"))?;
        work.log(&format!("The backup {id} was deleted, because {} are kept.", one.keep));
    }
    remote::prune(work, made, one)
}

/// Deletes one set of ours.
pub(super) fn delete(s: &Settings, id: &str) -> io::Result<()> {
    let folder = Path::new(&s.folder).join(id);
    tools::safe_folder(&folder).map_err(io::Error::other)?;
    if !folder.join(STATUS).exists() {
        return Err(io::Error::other("this is not a backup of the panel"));
    }
    fs::remove_dir_all(folder)?;
    match fs::remove_dir_all(index_folder(s, id)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// ---- lists of files ----

/// One line of a list: path, kind, size and time.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Listed(pub String, pub FileKind, pub u64, pub i64);

#[derive(Default)]
struct Index(Vec<u8>);

/// Restoring single files is documented for everything but these.
pub(super) const NOT_LISTED: [&str; 2] = ["mail", ".cpanel"];

impl Index {
    fn add(&mut self, e: &Entry) {
        // Undocumented: a name that is not text cannot be asked for.
        let Some(path) = e.path.to_str().filter(|p| !p.is_empty()) else { return };
        if NOT_LISTED.iter().any(|n| e.path.starts_with(n)) {
            return;
        }
        let kind = match e.kind {
            Kind::Folder => FileKind::Dir,
            Kind::Link => FileKind::Symlink,
            _ => FileKind::File,
        };
        let line = Listed(path.into(), kind, e.size, e.time as i64);
        if serde_json::to_writer(&mut self.0, &line).is_ok() {
            self.0.push(b'\n');
        }
    }

    fn write(&self, path: &Path) -> io::Result<()> {
        tools::make_folder(path.parent().unwrap_or(Path::new("/")))?;
        let _ = fs::remove_file(path);
        let mut to = flate2::write::GzEncoder::new(super::new_file(path)?, flate2::Compression::fast());
        to.write_all(&self.0)?;
        to.finish().map(drop)
    }
}

fn index_folder(s: &Settings, id: &str) -> PathBuf {
    Path::new(&s.folder).join(".meta").join(id.replace('/', "-"))
}

fn index_path(s: &Settings, id: &str, user: &str) -> PathBuf {
    index_folder(s, id).join(format!("{user}.gz"))
}

/// The files of one account in one set. Nothing if there is no list.
pub(super) fn listed(s: &Settings, id: &str, user: &str, mut each: impl FnMut(Listed)) -> io::Result<()> {
    let file = match File::open(index_path(s, id, user)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for line in io::BufReader::new(flate2::read::GzDecoder::new(file)).lines() {
        each(serde_json::from_str(&line?)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plays the published examples: a name ends in `f` if its backup failed.
    fn play(start: &str, new: &[&str], strict: bool) -> Vec<String> {
        let mut have: Vec<String> = start.split(' ').map(Into::into).collect();
        let mut out = vec![];
        for n in new {
            have.push(n.to_string());
            let good: Vec<bool> = have.iter().map(|h| !h.ends_with('f')).collect();
            let gone = doomed(&good, 4, strict);
            have = have.into_iter().enumerate().filter(|(n, _)| !gone.contains(n)).map(|(_, h)| h).collect();
            out.push(have.join(" "));
        }
        out
    }

    #[test]
    fn retention_follows_the_published_examples() {
        let new = ["5", "6f", "7f", "8f", "9f", "10"];
        let default = play("1 2 3 4", &new, false);
        assert_eq!(default[0], "2 3 4 5");
        assert_eq!(default[1], "2 3 4 5 6f");
        assert_eq!(default[4..], ["2 3 4 5 6f 7f 8f 9f", "7f 8f 9f 10"]);
        let strict = ["2 3 4 5", "3 4 5 6f", "4 5 6f 7f", "5 6f 7f 8f", "5 7f 8f 9f", "7f 8f 9f 10"];
        assert_eq!(play("1 2 3 4", &new, true), strict);
    }

    #[test]
    fn days_and_folders() {
        let mut s = Settings {
            weekly: Schedule { enabled: true, days: vec![4], keep: 1, strict: false },
            ..Settings::default()
        };
        let day = |t: &str| date(t).unwrap();
        // A Thursday, then a Friday.
        assert_eq!(due(&s, day("2026-12-31")), [Period::Daily, Period::Weekly]);
        assert_eq!(due(&s, day("2027-01-01")), []);
        s.monthly.enabled = true;
        assert_eq!(due(&s, day("2027-01-01")), [Period::Monthly]);
        for bad in ["/", "/home", "/var", "/usr", "/etc/x", "/proc", "/run/x", "/a/../b", "a", "/a\\b", ""] {
            assert!(check_folder(bad).is_err(), "{bad}");
        }
        assert!(check_folder("/backup").is_ok() && check_folder("/var/backups").is_ok());
        assert_eq!(read_id("weekly/2026-12-31").unwrap(), (Period::Weekly, "2026-12-31".into()));
        for bad in ["../etc", "2026-13-01", "2026-1-01", "weekly/../x", "yearly/2026-12-31", ""] {
            assert!(read_id(bad).is_err(), "{bad}");
        }
    }
}
