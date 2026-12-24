//! Shows files to the virus scanner, in pieces of a few seconds.
//!
//! The scanner is a service that this program connects to before it goes into
//! the home. It never learns a path, only the bytes.

use super::{File, Home, Last, Outside, Result, make_dirs, open_file, rename_new};
use panelkeel_proto::files::{Cure, Reply};
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// The scanner ends the connection when it gets more. Viruses are small.
const LARGEST: u64 = 25 << 20;
/// Where removed files go. The name is documented nowhere, so it is our own.
const QUARANTINE: &str = ".panelkeel/quarantine";

/// One connection to the scanner. It answers each file before the next.
struct Scanner<'a> {
    to: &'a UnixStream,
    from: BufReader<&'a UnixStream>,
}

impl<'a> Scanner<'a> {
    fn new(stream: &'a UnixStream) -> io::Result<Self> {
        // Longer than it works on one file, by its own limit.
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(20)))?;
        let mut to = stream;
        to.write_all(b"zIDSESSION\0")?;
        Ok(Self { to: stream, from: BufReader::new(stream) })
    }

    /// The name of the virus, if there is one.
    fn scan(&mut self, mut file: File) -> io::Result<Option<String>> {
        self.to.write_all(b"zINSTREAM\0")?;
        let mut left = LARGEST;
        let mut part = vec![0; 128 * 1024];
        loop {
            // The file can grow while this reads.
            let most = part.len().min(left as usize);
            let n = file.read(&mut part[..most])?;
            self.to.write_all(&(n as u32).to_be_bytes())?;
            if n == 0 {
                break;
            }
            self.to.write_all(&part[..n])?;
            left -= n as u64;
        }
        let mut answer = vec![];
        (&mut self.from).take(4096).read_until(0, &mut answer)?;
        let answer = String::from_utf8_lossy(&answer);
        let answer = answer.trim_end_matches('\0');
        // Such as "2: stream: OK" or "2: stream: Eicar-Signature FOUND".
        let said = answer.split_once("stream: ").map_or(answer, |(_, said)| said);
        match said.strip_suffix(" FOUND") {
            // It can add the checksum and the size.
            Some(name) => Ok(Some(name.split('(').next().unwrap_or(name).to_owned())),
            None if said == "OK" => Ok(None),
            None => Err(io::Error::other(format!("the virus scanner said “{}”", said.escape_debug()))),
        }
    }
}

struct Round<'a> {
    scanner: Scanner<'a>,
    until: Instant,
    files: u64,
    bytes: u64,
    skipped: u64,
    found: Vec<(String, String)>,
    /// The last file, by its real name.
    last: Vec<u8>,
}

/// Every file below this folder in a fixed order, without following links.
/// `after` leads to the last file that was seen before. Ends when `see` says no.
fn walk(dir: &Path, after: &[&[u8]], see: &mut dyn FnMut(&Path, u64) -> io::Result<bool>) -> io::Result<bool> {
    // A folder can go away, or be closed for its owner.
    let Ok(entries) = fs::read_dir(dir) else { return Ok(true) };
    let mut all: Vec<_> = entries.flatten().collect();
    all.sort_by_key(fs::DirEntry::file_name);
    let first = after.first().copied().unwrap_or_default();
    for entry in all {
        let name = entry.file_name();
        let same = name.as_bytes() == first;
        if name.as_bytes() < first {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let goes_on = if meta.is_dir() {
            walk(&entry.path(), if same { &after[1..] } else { &[] }, see)?
        } else {
            !meta.is_file() || same && after.len() == 1 || see(&entry.path(), meta.len())?
        };
        if !goes_on {
            return Ok(false);
        }
    }
    Ok(true)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let pairs = text.as_bytes().chunks(2);
    pairs.map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}

impl Home {
    /// A folder that need not exist, such as the one for mail.
    fn scanned(&self, dir: &str) -> Result<std::path::PathBuf> {
        Ok(match self.find(dir, Last::Keep, Outside::Refuse) {
            Ok(spot) => self.at(&spot),
            Err(_) => self.root.join(dir),
        })
    }

    pub(super) fn count_files(&self, dir: &str) -> Result<Reply> {
        let (mut files, mut bytes) = (0, 0);
        let mut see = |_: &Path, size: u64| {
            files += 1;
            bytes += size;
            Ok(true)
        };
        walk(&self.scanned(dir)?, &[], &mut see).map_err(|e| e.to_string())?;
        Ok(Reply::Counted { files, bytes })
    }

    /// Scans for some seconds, and says where to go on.
    pub(super) fn scan(&self, dir: &str, after: &str, seconds: u32) -> Result<Reply> {
        let broken = |e: io::Error| format!("The virus scanner does not work: {e}.");
        let stream = self.scanner.as_ref().ok_or("The virus scanner does not run.")?;
        let after = unhex(after).ok_or("This is not a place to go on.")?;
        let before: Vec<&[u8]> = after.split(|b| *b == b'/').filter(|p| !p.is_empty()).collect();
        let place = self.scanned(dir)?;
        let mut r = Round {
            scanner: Scanner::new(stream).map_err(broken)?,
            until: Instant::now() + Duration::from_secs(seconds.min(10).into()),
            files: 0,
            bytes: 0,
            skipped: 0,
            found: vec![],
            last: after.clone(),
        };
        let mut see = |path: &Path, size: u64| {
            if Instant::now() > r.until {
                return Ok(false);
            }
            let inside = path.strip_prefix(&place).unwrap_or(path);
            r.last = inside.as_os_str().as_bytes().to_vec();
            r.files += 1;
            r.bytes += size;
            let file = if size <= LARGEST { open_file(path).ok() } else { None };
            let Some((file, _)) = file else {
                r.skipped += 1;
                return Ok(true);
            };
            match r.scanner.scan(file) {
                Ok(None) => {}
                Ok(Some(virus)) => {
                    let shown = path.strip_prefix(&self.root).unwrap_or(path);
                    r.found.push((format!("{}/{}", self.shown, shown.to_string_lossy()), virus));
                }
                // The connection may be of no more use. The next piece begins with a new one, after this file.
                Err(_) => {
                    r.skipped += 1;
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let end = walk(&place, &before, &mut see).map_err(broken)?;
        let current = format!("{}/{dir}/{}", self.shown, String::from_utf8_lossy(&r.last)).replace("//", "/");
        Ok(Reply::Scanned {
            files: r.files,
            bytes: r.bytes,
            skipped: r.skipped,
            found: r.found,
            current,
            after: hex(&r.last),
            end,
        })
    }

    /// Does what the customer chose for files with viruses. `log` is a name in the home.
    pub(super) fn cure(&self, files: Vec<(String, Cure)>, log: &str) -> Result<Reply> {
        let mut done = vec![];
        for (path, cure) in files {
            let (state, message) = match self.cure_one(&path, cure) {
                Ok(state) => (state, String::new()),
                Err(why) => ("error", why),
            };
            done.push((path, state.to_owned(), message));
        }
        let mut text = String::new();
        for (n, (file, state, message)) in done.iter().enumerate() {
            let line =
                serde_json::json!({ "id": n + 1, "type": "step", "file": file, "state": state, "message": message });
            text += &format!("{line}\n");
        }
        let line = serde_json::json!({ "id": done.len() + 1, "type": "done", "state": "success", "status": "done" });
        text += &format!("{line}\n");
        // In a new file, so that a link in its place is replaced and not followed.
        let own = self.root.join(super::OWN);
        make_dirs(&own).map_err(|e| e.to_string())?;
        let new = own.join(super::random()?);
        fs::write(&new, text).and_then(|()| fs::rename(&new, self.root.join(log))).map_err(|e| e.to_string())?;
        Ok(Reply::Cured(done))
    }

    fn cure_one(&self, path: &str, cure: Cure) -> Result<&'static str> {
        if cure == Cure::Ignore {
            return Ok("no-action");
        }
        let spot = self.find(path, Last::Keep, Outside::Refuse)?;
        let from = self.at(&spot);
        let meta = fs::symlink_metadata(&from).map_err(|e| self.problem(&spot, &e))?;
        if !meta.is_file() {
            return Err("This is not a file.".into());
        }
        match cure {
            Cure::Quarantine => {
                let dir = self.root.join(QUARANTINE);
                make_dirs(&dir)
                    .and_then(|()| fs::set_permissions(&dir, Permissions::from_mode(0o700)))
                    .map_err(|e| self.problem(&spot, &e))?;
                // Nobody can run it by mistake.
                fs::set_permissions(&from, Permissions::from_mode(0o600)).map_err(|e| self.problem(&spot, &e))?;
                let to = dir.join(format!("{}-{}", &super::random()?[..8], spot.name()));
                rename_new(&from, &to).map_err(|e| self.problem(&spot, &e))?;
                Ok("quarantined")
            }
            Cure::CleanseMailbox if !self.is_mail(&spot.0) => {
                Err("This is not a message in a mailbox. Delete the file, or move it to the quarantine.".into())
            }
            // Every message of a mailbox is a file of its own.
            _ => {
                fs::remove_file(&from).map_err(|e| self.problem(&spot, &e))?;
                Ok(if cure == Cure::Delete { "deleted" } else { "mailbox-cleansed" })
            }
        }
    }

    fn is_mail(&self, path: &Path) -> bool {
        let inside = |c: Component| ["cur", "new", "tmp"].iter().any(|d| c.as_os_str() == *d);
        path.starts_with("mail") && path.parent().and_then(|p| p.components().next_back()).is_some_and(inside)
    }
}

/// For tests: a scanner that finds the word VIRUS.
pub fn pretend() -> io::Result<UnixStream> {
    let (ours, theirs) = UnixStream::pair()?;
    std::thread::spawn(move || -> io::Result<()> {
        let mut from = BufReader::new(&theirs);
        let mut to = &theirs;
        let mut word = vec![];
        from.read_until(0, &mut word)?;
        loop {
            word.clear();
            if from.read_until(0, &mut word)? == 0 {
                return Ok(());
            }
            let mut text = vec![];
            loop {
                let mut size = [0; 4];
                from.read_exact(&mut size)?;
                let size = u32::from_be_bytes(size);
                if size == 0 {
                    break;
                }
                (&mut from).take(size.into()).read_to_end(&mut text)?;
            }
            let found = text.windows(5).any(|w| w == b"VIRUS");
            to.write_all(if found { b"1: stream: Test.Virus FOUND\0" } else { b"1: stream: OK\0" })?;
        }
    });
    Ok(ours)
}
