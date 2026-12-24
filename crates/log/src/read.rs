//! Reads the files again, for `panelkeel-log` and for the administrator's screen.

use crate::{day_of, readable};
use chrono::{DateTime, Local, Utc};
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub struct Entry {
    pub time: DateTime<Utc>,
    line: String,
    pub fields: Map<String, Value>,
}

impl Entry {
    pub fn new(line: &str) -> Option<Self> {
        let fields: Map<String, Value> = serde_json::from_str(line).ok()?;
        Some(Self { time: fields.get("time")?.as_str()?.parse().ok()?, line: line.into(), fields })
    }

    fn field(&self, name: &str) -> &str {
        self.fields.get(name).and_then(Value::as_str).unwrap_or_default()
    }

    pub fn shown(&self, json: bool) -> String {
        if json {
            // Printed again, because the file could hold characters that control the terminal.
            return Value::Object(self.fields.clone()).to_string().replace(|c: char| c.is_control(), "?");
        }
        let time = self.time.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S%.3f");
        format!("{time} {:7} {}", self.field("program").escape_debug().to_string(), readable(&self.fields))
    }
}

/// Which entries to show. Remembers the requests that fit, so that all of their entries do.
pub struct Filter {
    text: Option<String>,
    problems: bool,
    requests: HashSet<String>,
}

impl Filter {
    pub fn new(text: Option<String>, problems: bool) -> Self {
        Self { text, problems, requests: HashSet::new() }
    }

    pub fn learn(&mut self, entries: &[Entry]) {
        let found: Vec<_> = entries.iter().filter(|e| self.fits(e)).map(|e| e.field("request").to_owned()).collect();
        self.requests.extend(found.into_iter().filter(|number| !number.is_empty()));
    }

    fn fits(&self, e: &Entry) -> bool {
        // Compared with the plain values, because the stored line escapes quotes.
        let found =
            |text: &str| e.line.contains(text) || e.fields.values().filter_map(Value::as_str).any(|v| v.contains(text));
        self.text.as_deref().is_none_or(found) && (!self.problems || ["warn", "error"].contains(&e.field("level")))
    }

    pub fn shows(&self, e: &Entry) -> bool {
        self.fits(e) || self.requests.contains(e.field("request"))
    }
}

/// Reads what was added to the files since the last time.
pub struct Reader {
    read: HashMap<PathBuf, u64>,
    /// How many bytes one call of `read` may take in, the newest first.
    most: u64,
    /// Files or parts of them that were left out, and why.
    pub left_out: Vec<String>,
}

impl Reader {
    pub fn new(most: u64) -> Self {
        Self { read: HashMap::new(), most, left_out: vec![] }
    }

    pub fn read(&mut self, folders: &[PathBuf], since: DateTime<Utc>) -> io::Result<Vec<Entry>> {
        self.left_out.clear();
        let mut files = Vec::new();
        for folder in folders {
            let owner = match fs::symlink_metadata(folder) {
                Ok(m) if m.is_dir() => m.uid(),
                Ok(_) => return Err(io::Error::other(format!("{} is not a folder", folder.display()))),
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for path in fs::read_dir(folder)?.flatten().map(|e| e.path()) {
                let Some(day) = day_of(&path).filter(|day| *day >= since.date_naive()) else { continue };
                let changed = fs::symlink_metadata(&path).ok().and_then(|m| m.modified().ok());
                files.push((day, changed, path, owner));
            }
        }
        files.sort();
        let (mut all, mut left) = (Vec::new(), self.most);
        for (_, _, path, owner) in files.into_iter().rev() {
            match self.read_file(&path, owner, &mut left) {
                Ok(text) => all.extend(text.lines().filter_map(Entry::new).filter(|e| e.time >= since)),
                // Deleted in the meantime.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => self.left_out.push(format!("{} was left out: {e}", path.display())),
            }
        }
        all.sort_by_key(|e| e.time);
        Ok(all)
    }

    /// The folder may belong to a service without privileges. If that is taken
    /// over, it must not make root read some other file, or wait for ever.
    fn read_file(&mut self, path: &Path, owner: u32, left: &mut u64) -> io::Result<String> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let mut file = File::from(openat(CWD, path, flags, Mode::empty())?);
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != owner || m.nlink() > 1 {
            return Err(io::Error::other("not a file that the service wrote"));
        }
        let from = self.read.entry(path.to_owned()).or_default();
        // The end is the newest part.
        let start = (*from).max(m.len().saturating_sub(*left));
        if start > *from {
            self.left_out.push(format!("{} was read in part, because there is too much", path.display()));
            *from = start;
        }
        file.seek(SeekFrom::Start(*from))?;
        let mut bytes = Vec::new();
        file.take(*left).read_to_end(&mut bytes)?;
        *left -= bytes.len() as u64;
        // An unfinished line is for the next time.
        bytes.truncate(bytes.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1));
        *from += bytes.len() as u64;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_shown_from_beginning_to_end() {
        let entry = |request: &str, level: &str, text: &str| {
            let line = serde_json::json!({
                "time": "2026-12-31T12:00:00Z", "level": level, "request": request, "text": text,
            });
            Entry::new(&line.to_string()).unwrap()
        };
        let all = [entry("a", "info", "user: \"bob\""), entry("a", "warn", "failed"), entry("b", "info", "other")];
        let shown = |text: Option<&str>, problems| {
            let mut filter = Filter::new(text.map(Into::into), problems);
            filter.learn(&all);
            all.iter().map(|e| filter.shows(e)).collect::<Vec<_>>()
        };
        assert_eq!(shown(Some("\"bob\""), false), [true, true, false]);
        assert_eq!(shown(None, true), [true, true, false]);
        assert_eq!(shown(None, false), [true, true, true]);
    }

    #[test]
    fn the_newest_part_is_read_if_there_is_too_much() {
        let dir = tempfile::tempdir().unwrap();
        let line = |n: u32| format!("{{\"time\":\"2026-01-0{n}T12:00:00Z\",\"n\":{n}}}\n");
        fs::write(dir.path().join("web-2026-01-01.1.log"), line(1) + &line(1)).unwrap();
        fs::write(dir.path().join("web-2026-01-02.1.log"), line(2) + &line(2)).unwrap();
        let since = "2026-01-01T00:00:00Z".parse().unwrap();
        let days = |most: u64| {
            let mut reader = Reader::new(most);
            let found = reader.read(&[dir.path().into()], since).unwrap();
            (found.iter().map(|e| e.fields["n"].as_u64().unwrap()).collect::<Vec<_>>(), reader.left_out.len())
        };
        assert_eq!(days(u64::MAX), (vec![1, 1, 2, 2], 0));
        let one = line(1).len() as u64;
        assert_eq!(days(2 * one + 3), (vec![2, 2], 1));
        assert_eq!(days(one + 3), (vec![2], 2));
    }
}
