//! Jobs as files. `N.json` says what to do, `N.log` holds what the programs
//! printed, and `N.done` how it ended. The program that does the work locks
//! the first one, so a job without an owner and an end was interrupted.

use panelkeel_proto::software::{Job, Work};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Older ones are deleted.
const KEPT: usize = 30;
/// How long the program may take to begin.
const PATIENCE: i64 = 60;
const MOST_LOG: u64 = 256 << 10;

#[derive(Serialize, Deserialize)]
struct Order {
    work: Work,
    started: i64,
}

#[derive(Serialize, Deserialize)]
struct End {
    ok: bool,
    message: String,
    ended: i64,
}

pub struct Jobs(pub PathBuf);

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs() as i64
}

/// A complete file or none.
pub fn put(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&new, path)
}

impl Jobs {
    pub fn here() -> Self {
        Self(crate::folder())
    }

    fn file(&self, id: u32, ending: &str) -> PathBuf {
        self.0.join(format!("{id}.{ending}"))
    }

    pub fn log_path(&self, id: u32) -> PathBuf {
        self.file(id, "log")
    }

    fn numbers(&self) -> io::Result<Vec<u32>> {
        let files = match fs::read_dir(&self.0) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            files => files?,
        };
        let number = |f: fs::DirEntry| f.file_name().to_str()?.strip_suffix(".json")?.parse().ok();
        let mut all: Vec<u32> = files.flatten().filter_map(number).collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        Ok(all)
    }

    /// Writes a new job down. Whoever calls starts it.
    pub fn create(&self, work: Work) -> io::Result<u32> {
        DirBuilder::new().recursive(true).mode(0o700).create(&self.0)?;
        let all = self.numbers()?;
        let id = all.first().map_or(1, |last| last + 1);
        for old in all.iter().skip(KEPT - 1) {
            for ending in ["json", "log", "done"] {
                let _ = fs::remove_file(self.file(*old, ending));
            }
        }
        put(&self.file(id, "log"), b"")?;
        put(&self.file(id, "json"), &serde_json::to_vec(&Order { work, started: now() })?)?;
        Ok(id)
    }

    /// For the program that does the work. The job is its own as long as it keeps the file.
    pub fn take(&self, id: u32) -> io::Result<(Work, File)> {
        let mut file = File::open(self.file(id, "json"))?;
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        if self.file(id, "done").exists() {
            return Err(io::Error::other("this job has ended already"));
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok((serde_json::from_str::<Order>(&text)?.work, file))
    }

    pub fn end(&self, id: u32, result: Result<String, String>) -> io::Result<()> {
        let ok = result.is_ok();
        let message = result.unwrap_or_else(|e| e);
        put(&self.file(id, "done"), &serde_json::to_vec(&End { ok, message, ended: now() })?)
    }

    pub fn get(&self, id: u32) -> io::Result<Option<Job>> {
        let path = self.file(id, "json");
        let order: Order = match fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            text => serde_json::from_slice(&text?)?,
        };
        let job =
            |ended, ok, message| Some(Job { id, work: order.work.clone(), started: order.started, ended, ok, message });
        let end = || -> io::Result<Option<End>> {
            match fs::read(self.file(id, "done")) {
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                text => Ok(Some(serde_json::from_slice(&text?)?)),
            }
        };
        if let Some(e) = end()? {
            return Ok(job(Some(e.ended), Some(e.ok), e.message));
        }
        // The program writes there first of all, but after it has the lock. So this look comes before the other.
        let begun = fs::metadata(self.log_path(id)).is_ok_and(|m| m.len() > 0);
        let owned = flock(File::open(&path)?, FlockOperation::NonBlockingLockShared).is_err();
        if owned || !begun && now() - order.started < PATIENCE {
            return Ok(job(None, None, String::new()));
        }
        // It may have ended between the two looks.
        Ok(match end()? {
            Some(e) => job(Some(e.ended), Some(e.ok), e.message),
            None => job(None, Some(false), "It was interrupted, for example by a restart of the server.".into()),
        })
    }

    /// Newest first.
    pub fn all(&self) -> io::Result<Vec<Job>> {
        Ok(self.numbers()?.into_iter().filter_map(|id| self.get(id).ok().flatten()).collect())
    }

    /// Whole lines from this byte on, and where the next look begins. The last line needs no end once
    /// the job is over.
    pub fn log(&self, id: u32, offset: u64, over: bool) -> io::Result<(Vec<String>, u64)> {
        let mut file = File::open(self.log_path(id))?;
        let offset = offset.min(file.metadata()?.len());
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(MOST_LOG).read_to_end(&mut bytes)?;
        let whole = match bytes.iter().rposition(|b| *b == b'\n') {
            Some(last) if !over || bytes.len() as u64 == MOST_LOG => last + 1,
            None if !over => 0,
            _ => bytes.len(),
        };
        let text = String::from_utf8_lossy(&bytes[..whole]);
        // Programs draw bars by writing over a line.
        let lines = text.lines().map(|l| l.trim_end_matches('\r').rsplit('\r').next().unwrap_or_default().to_owned());
        Ok((lines.collect(), offset + whole as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_from_its_first_to_its_last_day() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs(dir.path().join("jobs"));
        assert!(jobs.all().unwrap().is_empty());
        let id = jobs.create(Work::Refresh).unwrap();
        assert!(jobs.get(id).unwrap().unwrap().is_active());
        let (work, owner) = jobs.take(id).unwrap();
        assert_eq!(work, Work::Refresh);
        assert!(jobs.take(id).is_err(), "two programs must not do the same job");
        fs::write(jobs.log_path(id), "one\n10%\r20%\r\ntwo").unwrap();
        assert_eq!(jobs.log(id, 0, false).unwrap(), (vec!["one".into(), "20%".into()], 13));
        assert_eq!(jobs.log(id, 13, false).unwrap(), (vec![], 13));
        assert_eq!(jobs.log(id, 13, true).unwrap(), (vec!["two".into()], 16));
        assert_eq!(jobs.log(id, 9999, true).unwrap(), (vec![], 16));
        jobs.end(id, Err("no space".into())).unwrap();
        drop(owner);
        let job = jobs.get(id).unwrap().unwrap();
        assert_eq!((job.ok, job.message.as_str()), (Some(false), "no space"));
        assert!(jobs.take(id).is_err());
        assert!(jobs.get(99).unwrap().is_none());
    }

    #[test]
    fn a_job_without_an_owner_was_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs(dir.path().into());
        let old = Order { work: Work::Refresh, started: now() - 2 * PATIENCE };
        put(&jobs.file(4, "json"), &serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(jobs.get(4).unwrap().unwrap().ok, Some(false));
        let owner = jobs.take(4).unwrap();
        assert!(jobs.get(4).unwrap().unwrap().is_active());
        drop(owner);
        // One that has not begun yet is given some time.
        let id = jobs.create(Work::Refresh).unwrap();
        assert!(jobs.get(id).unwrap().unwrap().is_active());
        fs::write(jobs.log_path(id), "== Begins\n").unwrap();
        assert_eq!(jobs.get(id).unwrap().unwrap().ok, Some(false));
        assert_eq!(jobs.create(Work::Refresh).unwrap(), 6);
    }

    #[test]
    fn only_the_last_ones_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let jobs = Jobs(dir.path().into());
        for _ in 0..KEPT + 5 {
            jobs.create(Work::Refresh).unwrap();
        }
        let all = jobs.all().unwrap();
        assert_eq!((all.len(), all[0].id), (KEPT, KEPT as u32 + 5));
    }
}
