//! One file per day, and another one when that is full. No file is ever renamed,
//! so nothing has to tell a running service about it.

use chrono::{DateTime, NaiveDate, Utc};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Entries hold addresses of people, so they do not stay for ever.
const DAYS: i64 = 30;
const FULL: u64 = 20 << 20;
const MOST_FILES: usize = 20;

pub struct Files {
    folder: PathBuf,
    program: &'static str,
    full: u64,
    open: Option<(File, NaiveDate)>,
}

/// The day and number in `<program>-2026-12-31.1.log`.
fn parts(path: &Path, program: &str) -> Option<(NaiveDate, u32)> {
    let name = path.file_name()?.to_str()?.strip_prefix(program)?.strip_prefix('-')?.strip_suffix(".log")?;
    let (day, number) = name.split_once('.')?;
    Some((day.parse().ok()?, number.parse().ok()?))
}

/// The day of a log file of any program.
pub fn day_of(path: &Path) -> Option<NaiveDate> {
    let program = path.file_name()?.to_str()?.split_once('-')?.0;
    parts(path, program).map(|(day, _)| day)
}

impl Files {
    pub fn new(folder: PathBuf, program: &'static str) -> Self {
        Self { folder, program, full: FULL, open: None }
    }

    pub fn append(&mut self, line: &str, time: DateTime<Utc>) -> io::Result<()> {
        let today = time.date_naive();
        let usable = |(file, day): &(File, NaiveDate)| {
            // No links are left if somebody deleted the file.
            *day == today && file.metadata().is_ok_and(|m| m.nlink() > 0 && m.len() + line.len() as u64 <= self.full)
        };
        if !self.open.as_ref().is_some_and(usable) {
            self.open = Some((self.next(today, line.len() as u64)?, today));
        }
        match &mut self.open {
            // In one piece, so that readers never see a part of it.
            Some((file, _)) => file.write_all(line.as_bytes()),
            None => Ok(()),
        }
    }

    fn next(&self, today: NaiveDate, more: u64) -> io::Result<File> {
        DirBuilder::new().recursive(true).mode(0o700).create(&self.folder)?;
        let mut all: Vec<_> = fs::read_dir(&self.folder)?
            .flatten()
            .filter_map(|e| parts(&e.path(), self.program).map(|key| (key, e.path())))
            .collect();
        all.sort();
        let last = all.last().filter(|((day, _), _)| *day == today);
        let number = last.map_or(1, |((_, n), path)| {
            let room = fs::symlink_metadata(path).is_ok_and(|m| m.len() + more < self.full);
            if room { *n } else { n + 1 }
        });
        let path = self.folder.join(format!("{}-{today}.{number}.log", self.program));
        let mut file = OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
        if file.metadata()?.len() > 0 {
            // The last line is unfinished if the machine lost its power.
            file.write_all(b"\n")?;
        }
        all.retain(|(_, p)| *p != path);
        let surplus = (all.len() + 1).saturating_sub(MOST_FILES);
        for (at, ((day, _), old)) in all.iter().enumerate() {
            if at < surplus || (today - *day).num_days() >= DAYS {
                let _ = fs::remove_file(old);
            }
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: &str) -> DateTime<Utc> {
        format!("{day}T12:00:00Z").parse().unwrap()
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut all: Vec<_> =
            fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        all.sort();
        all
    }

    #[test]
    fn a_new_file_each_day_and_when_full_and_old_ones_go() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("log");
        let mut files = Files { full: 10, ..Files::new(folder.clone(), "broker") };
        for day in ["2026-01-01", "2026-01-30"] {
            files.append("1234\n", at(day)).unwrap();
        }
        fs::write(folder.join("other.txt"), "").unwrap();
        files.append("1234567\n", at("2026-01-30")).unwrap();
        assert_eq!(
            names(&folder),
            ["broker-2026-01-01.1.log", "broker-2026-01-30.1.log", "broker-2026-01-30.2.log", "other.txt"]
        );
        files.append("x\n", at("2026-01-31")).unwrap();
        assert_eq!(names(&folder)[0], "broker-2026-01-30.1.log");
        assert_eq!(fs::metadata(folder.join("broker-2026-01-31.1.log")).unwrap().mode() & 0o777, 0o600);
        for _ in 0..50 {
            files.append("123456789\n", at("2026-02-01")).unwrap();
        }
        let left = names(&folder);
        assert_eq!(left.len(), MOST_FILES + 1);
        assert!(left.contains(&"broker-2026-02-01.50.log".into()), "{left:?}");
    }

    #[test]
    fn a_restart_goes_on_after_an_unfinished_line_and_a_deleted_file_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("web-2026-01-01.1.log");
        fs::write(&path, "{\"unfin").unwrap();
        let mut files = Files::new(dir.path().into(), "web");
        files.append("{}\n", at("2026-01-01")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"unfin\n{}\n");
        fs::remove_file(&path).unwrap();
        files.append("{}\n", at("2026-01-01")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{}\n");
        assert_eq!(day_of(&path), "2026-01-01".parse().ok());
    }
}
