//! Account archives: tar files, usually compressed with gzip.
//!
//! Whoever restores an archive may have got it from anybody, so everything in
//! it is hostile. This reader allocates only small, fixed amounts, whatever an
//! archive claims, and refuses what tar programs read in different ways.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const BLOCK: usize = 512;
/// The longest path that Linux accepts.
const LONGEST_NAME: u64 = 4096;
const LONGEST_EXTENSION: u64 = 64 << 10;
/// More than any real account has.
const MOST_ENTRIES: u64 = 20_000_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    File,
    Folder,
    Link,
    /// Another name for a file that is in the archive already.
    HardLink,
    /// Devices, pipes and everything unknown. Never restored.
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// As the archive has it. See [`Entry::inside`].
    pub path: PathBuf,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    pub time: u64,
    pub target: PathBuf,
}

/// A relative path without `..`, or nothing.
pub fn clean(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

impl Entry {
    pub fn new(path: impl Into<PathBuf>, kind: Kind, size: u64) -> Self {
        let mode = if kind == Kind::Folder { 0o700 } else { 0o600 };
        Self { path: path.into(), kind, size, mode, time: crate::now().max(0) as u64, target: PathBuf::new() }
    }

    /// Prepares an entry of a home directory for its new place. `Err` says why it is left out.
    pub fn for_home(mut self) -> Result<Self, &'static str> {
        self.path = clean(&self.path).ok_or("its path leaves the home directory")?;
        match self.kind {
            Kind::Other => return Err("it is a device, a pipe or something unknown"),
            // Where a link leads does not matter: only the account's own user ever follows it.
            Kind::Link if self.target.as_os_str().is_empty() => return Err("it is a link to nothing"),
            Kind::HardLink => {
                self.target = clean(&self.target).ok_or("it is another name for a file outside the home directory")?;
            }
            _ => {}
        }
        // A program with these bits would run with rights that its user does not have.
        self.mode &= 0o1777;
        Ok(self)
    }
}

fn damaged<T>(why: &str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, format!("The archive is damaged or not supported: {why}.")))
}

pub struct Reader<R> {
    from: R,
    /// Unread bytes of the current entry, then what fills its last block.
    left: u64,
    filler: u64,
    entries: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(from: R) -> Self {
        Self { from, left: 0, filler: 0, entries: 0 }
    }

    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        let (mut path, mut target) = (None, None);
        loop {
            self.skip()?;
            let mut header = tar::Header::new_old();
            if !self.block(header.as_mut_bytes())? {
                return Ok(None);
            }
            if header.as_bytes().iter().all(|b| *b == 0) {
                return if path.is_some() || target.is_some() { damaged("it ends within an entry") } else { Ok(None) };
            }
            self.entries += 1;
            if self.entries > MOST_ENTRIES {
                return damaged("it has too many entries");
            }
            let sum: u32 = header
                .as_bytes()
                .iter()
                .enumerate()
                .map(|(n, b)| if (148..156).contains(&n) { 32 } else { u32::from(*b) })
                .sum();
            if header.cksum().ok() != Some(sum) {
                return damaged("a checksum is wrong");
            }
            let size = header.entry_size().or_else(|_| damaged("a size is not a number"))?;
            // Links and folders have no content, even if the header gives a size.
            let kind = header.as_bytes()[156];
            let content = if matches!(kind, b'1'..=b'6') { 0 } else { size };
            let Some(padded) = content.checked_next_multiple_of(BLOCK as u64) else {
                return damaged("a size is too large");
            };
            (self.left, self.filler) = (content, padded - content);
            match kind {
                b'L' => path = Some(self.text(LONGEST_NAME)?),
                b'K' => target = Some(self.text(LONGEST_NAME)?),
                b'x' => {
                    let (p, t) = extension(&self.small(LONGEST_EXTENSION)?)?;
                    path = p.or(path);
                    target = t.or(target);
                }
                // Comments for the whole archive.
                b'g' => {}
                _ => {
                    let name = path.unwrap_or_else(|| header.path_bytes().into_owned());
                    let link = target.or_else(|| header.link_name_bytes().map(|l| l.into_owned())).unwrap_or_default();
                    if name.is_empty() || name.contains(&0) || link.contains(&0) {
                        return damaged("a name is not valid");
                    }
                    return Ok(Some(Entry {
                        path: OsStr::from_bytes(&name).into(),
                        kind: match kind {
                            // Before tar had types, folders were files whose name ends in a slash.
                            0 | b'0' if name.ends_with(b"/") => Kind::Folder,
                            0 | b'0' | b'7' => Kind::File,
                            b'1' => Kind::HardLink,
                            b'2' => Kind::Link,
                            b'5' => Kind::Folder,
                            _ => Kind::Other,
                        },
                        size: content,
                        mode: header.mode().unwrap_or(0) & 0o7777,
                        time: header.mtime().unwrap_or(0),
                        target: OsStr::from_bytes(&link).into(),
                    }));
                }
            }
        }
    }

    /// Reads what follows the last entry. A program that still writes it would otherwise end with an error.
    pub fn finish(mut self) -> io::Result<()> {
        io::copy(&mut self.from, &mut io::sink()).map(drop)
    }

    /// Fills the block, or returns false at the end of the file.
    fn block(&mut self, block: &mut [u8; BLOCK]) -> io::Result<bool> {
        let mut have = 0;
        while have < BLOCK {
            match self.from.read(&mut block[have..])? {
                0 if have == 0 && self.entries > 0 => return damaged("its end is missing"),
                0 => return damaged("it is not a tar file, or not complete"),
                n => have += n,
            }
        }
        Ok(true)
    }

    fn skip(&mut self) -> io::Result<()> {
        let all = self.left + self.filler;
        if io::copy(&mut (&mut self.from).take(all), &mut io::sink())? != all {
            return damaged("it is not complete");
        }
        (self.left, self.filler) = (0, 0);
        Ok(())
    }

    /// The whole content of the current entry.
    pub fn small(&mut self, most: u64) -> io::Result<Vec<u8>> {
        if self.left > most {
            return damaged("a part of it is too large");
        }
        let (size, mut out) = (self.left, Vec::new());
        self.read_to_end(&mut out)?;
        if out.len() as u64 != size { damaged("it is not complete") } else { Ok(out) }
    }

    fn text(&mut self, most: u64) -> io::Result<Vec<u8>> {
        let mut text = self.small(most)?;
        text.truncate(text.iter().position(|b| *b == 0).unwrap_or(text.len()));
        Ok(text)
    }
}

/// The content of the current entry.
impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let most = buffer.len().min(self.left.try_into().unwrap_or(usize::MAX));
        match self.from.read(&mut buffer[..most])? {
            0 => damaged("it is not complete"),
            n => {
                self.left -= n as u64;
                Ok(n)
            }
        }
    }
}

type Names = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Reads the path and the link target from a POSIX extension: lines of `length key=value`.
fn extension(mut text: &[u8]) -> io::Result<Names> {
    let (mut path, mut target) = (None, None);
    while !text.is_empty() {
        let space = text.iter().position(|b| *b == b' ');
        let length = space.and_then(|s| std::str::from_utf8(&text[..s]).ok()?.parse::<usize>().ok());
        let (Some(space), Some(length)) = (space, length) else { return damaged("an extension is not valid") };
        if length <= space + 1 || length > text.len() || text[length - 1] != b'\n' {
            return damaged("an extension is not valid");
        }
        let line = &text[space + 1..length - 1];
        let Some(equals) = line.iter().position(|b| *b == b'=') else { return damaged("an extension is not valid") };
        let (key, value) = (&line[..equals], line[equals + 1..].to_vec());
        match key {
            b"path" => path = Some(value),
            b"linkpath" => target = Some(value),
            // Programs disagree about which size counts, and so about what is a header and what is content.
            b"size" => return damaged("it gives sizes twice"),
            k if k.starts_with(b"GNU.sparse") => return damaged("it has sparse files"),
            _ => {}
        }
        text = &text[length..];
    }
    if [&path, &target].into_iter().flatten().any(|v| v.len() as u64 > LONGEST_NAME) {
        return damaged("a name is too long");
    }
    Ok((path, target))
}

/// Watches that everything in an archive is below one folder, whatever its name.
#[derive(Default)]
pub struct Top(Option<PathBuf>);

impl Top {
    /// The path below that folder. Empty for the folder itself.
    pub fn strip(&mut self, path: &Path) -> io::Result<PathBuf> {
        let Some(path) = clean(path) else { return damaged("a path in it leaves the archive") };
        let mut parts = path.components();
        let Some(first) = parts.next() else { return Ok(PathBuf::new()) };
        let first = PathBuf::from(first.as_os_str());
        if *self.0.get_or_insert_with(|| first.clone()) != first {
            return damaged("it has more than one folder at the top");
        }
        Ok(parts.as_path().into())
    }
}

/// Writes entries below one top folder.
pub struct Writer<W: Write> {
    to: W,
    top: PathBuf,
    folders: BTreeSet<PathBuf>,
}

impl<W: Write> Writer<W> {
    /// An empty name puts entries at the top, for a home directory alone.
    pub fn new(to: W, top: &str) -> Self {
        Self { to, top: top.into(), folders: BTreeSet::new() }
    }

    /// Writes the entry with exactly `entry.size` bytes from `content`.
    pub fn put(&mut self, entry: &Entry, content: &mut dyn Read) -> io::Result<()> {
        let path = self.top.join(&entry.path);
        let path = if path.as_os_str().is_empty() { PathBuf::from(".") } else { path };
        let target = match entry.kind {
            Kind::HardLink => self.top.join(&entry.target),
            _ => entry.target.clone(),
        };
        let (path, target) = (path.as_os_str().as_bytes(), target.as_os_str().as_bytes());
        for (kind, text) in [(b'K', target), (b'L', path)] {
            if text.len() > 99 {
                self.header(kind, b"././@LongLink", b"", text.len() as u64 + 1, 0o644, 0)?;
                self.to.write_all(text)?;
                self.to.write_all(&vec![0; (text.len() + 1).next_multiple_of(BLOCK) - text.len()])?;
            }
        }
        let kind = match entry.kind {
            Kind::File => b'0',
            Kind::HardLink => b'1',
            Kind::Link => b'2',
            Kind::Folder => b'5',
            Kind::Other => return Err(io::Error::other("this kind of file is not put in archives")),
        };
        let size = if entry.kind == Kind::File { entry.size } else { 0 };
        self.header(kind, path, target, size, entry.mode, entry.time)?;
        if size > 0 {
            if io::copy(&mut content.take(size), &mut self.to)? != size {
                return Err(io::Error::other("a file became shorter while it was read"));
            }
            self.to.write_all(&vec![0; (size.next_multiple_of(BLOCK as u64) - size) as usize])?;
        }
        Ok(())
    }

    fn header(&mut self, kind: u8, path: &[u8], target: &[u8], size: u64, mode: u32, time: u64) -> io::Result<()> {
        let mut h = tar::Header::new_gnu();
        let old = h.as_old_mut();
        let cut = |t: &[u8]| t.len().min(99);
        old.name[..cut(path)].copy_from_slice(&path[..cut(path)]);
        old.linkname[..cut(target)].copy_from_slice(&target[..cut(target)]);
        old.linkflag[0] = kind;
        h.set_size(size);
        h.set_mode(mode);
        h.set_mtime(time);
        h.set_uid(0);
        h.set_gid(0);
        h.set_cksum();
        self.to.write_all(h.as_bytes())
    }

    /// Writes a small file, and the folders above it that are still missing.
    pub fn text(&mut self, path: &str, content: &[u8]) -> io::Result<()> {
        self.file(path, content.len() as u64, &mut &content[..])
    }

    pub fn file(&mut self, path: &str, size: u64, content: &mut dyn Read) -> io::Result<()> {
        if let Some(above) = Path::new(path).parent() {
            self.folder(above)?;
        }
        self.put(&Entry::new(path, Kind::File, size), content)
    }

    pub fn folder(&mut self, path: &Path) -> io::Result<()> {
        let mut above: Vec<&Path> = path.ancestors().collect();
        above.reverse();
        for f in above {
            if self.folders.insert(f.into()) {
                self.put(&Entry::new(f, Kind::Folder, 0), &mut io::empty())?;
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.to.write_all(&[0; 2 * BLOCK])?;
        Ok(self.to)
    }
}

/// Reads through gzip if the data begins like it.
pub fn open(mut from: impl Read + Send + 'static) -> io::Result<Box<dyn Read + Send>> {
    let mut start = Vec::new();
    from.by_ref().take(2).read_to_end(&mut start)?;
    let zipped = start == [0x1f, 0x8b];
    let whole = io::BufReader::with_capacity(1 << 16, io::Cursor::new(start).chain(from));
    Ok(if zipped { Box::new(flate2::bufread::MultiGzDecoder::new(whole)) } else { Box::new(whole) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8]) -> io::Result<Vec<(Entry, Vec<u8>)>> {
        let mut r = Reader::new(bytes);
        let mut out = vec![];
        while let Some(e) = r.next_entry()? {
            let text = r.small(1 << 20)?;
            out.push((e, text));
        }
        Ok(out)
    }

    fn raw(kind: u8, path: &[u8], target: &[u8], content: &[u8]) -> Vec<u8> {
        let mut w = Writer::new(vec![], "");
        w.header(kind, path, target, content.len() as u64, 0o6755, 7).unwrap();
        let mut out = w.to;
        out.extend(content);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
        out
    }

    fn end(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.extend([0; 2 * BLOCK]);
        bytes
    }

    #[test]
    fn what_is_written_reads_back() {
        let mut w = Writer::new(vec![], "top");
        let long = "x/".repeat(120) + "file";
        w.text("cp/bob", b"USER=bob\n").unwrap();
        w.text(&long, &[7; 600]).unwrap();
        let link = Entry { target: "/etc/".repeat(40).into(), ..Entry::new("homedir/link", Kind::Link, 0) };
        w.put(&link, &mut io::empty()).unwrap();
        let hard = Entry { target: "homedir/a".into(), ..Entry::new("homedir/b", Kind::HardLink, 0) };
        w.put(&hard, &mut io::empty()).unwrap();
        let bytes = w.finish().unwrap();
        let all = read(&bytes).unwrap();
        let mut top = Top::default();
        let find = |p: &str| all.iter().find(|(e, _)| e.path == Path::new("top").join(p)).unwrap();
        assert_eq!(find("cp/bob").1, b"USER=bob\n");
        assert_eq!(find(&long).1, [7; 600]);
        assert_eq!(find("homedir/link").0.target, link.target);
        assert_eq!(find("homedir/b").0.target, Path::new("top/homedir/a"));
        assert!(all.iter().all(|(e, _)| top.strip(&e.path).is_ok()));
        // Every cut is noticed, wherever it is.
        for cut in (0..bytes.len() - 2 * BLOCK).step_by(97) {
            assert!(read(&bytes[..cut]).is_err(), "{cut}");
        }
    }

    #[test]
    fn nothing_leaves_the_home_directory() {
        let made =
            |kind, path: &str, target: &str| Entry { target: target.into(), mode: 0o6755, ..Entry::new(path, kind, 0) };
        for bad in [
            made(Kind::File, "../x", ""),
            made(Kind::File, "/etc/passwd", ""),
            made(Kind::File, "a/../../x", ""),
            made(Kind::HardLink, "a", "/etc/shadow"),
            made(Kind::HardLink, "a", "../../etc/shadow"),
            made(Kind::Other, "dev", ""),
        ] {
            assert!(bad.clone().for_home().is_err(), "{bad:?}");
        }
        let good = made(Kind::File, "./a//b", "").for_home().unwrap();
        assert_eq!((good.path.as_path(), good.mode), (Path::new("a/b"), 0o755));
        assert!(made(Kind::Link, "l", "/etc").for_home().is_ok());
    }

    #[test]
    fn hostile_archives_are_refused_without_much_memory() {
        // A name of four gigabytes.
        let mut w = Writer::new(vec![], "");
        w.header(b'L', b"././@LongLink", b"", 4 << 30, 0, 0).unwrap();
        assert!(read(&w.to).unwrap_err().to_string().contains("too large"));
        // Two opinions about a size.
        for line in ["13 size=1000\n", "28 GNU.sparse.realsize=99999\n", "9 path=\n", "999 path=x\n", "x"] {
            let mut bytes = raw(b'x', b"p", b"", line.as_bytes());
            bytes.extend(raw(b'0', b"a", b"", b"text"));
            assert!(read(&end(bytes)).is_err(), "{line:?}");
        }
        let mut bytes = raw(b'x', b"p", b"", b"13 path=other\n"[..13].as_ref());
        bytes.extend(raw(b'0', b"a", b"", b"text"));
        assert!(read(&end(bytes)).is_err());
        let mut bytes = raw(b'x', b"p", b"", b"14 path=other\n");
        bytes.extend(raw(b'0', b"a", b"", b"text"));
        assert_eq!(read(&end(bytes)).unwrap()[0].0.path, Path::new("other"));
        // Devices and pipes are seen as what they are, without content.
        for kind in *b"346SM" {
            assert_eq!(read(&end(raw(kind, b"dev", b"", b""))).unwrap()[0].0.kind, Kind::Other);
        }
        assert!(read(&end(raw(b'0', b"", b"", b""))).is_err());
        let mut wrong = end(raw(b'0', b"a", b"", b""));
        wrong[0] = b'b';
        assert!(read(&wrong).is_err());
        assert!(read(b"").is_err() && read(b"not a tar file").is_err());
    }

    #[test]
    fn one_folder_at_the_top() {
        let mut top = Top::default();
        assert_eq!(top.strip(Path::new("./a/b/c")).unwrap(), Path::new("b/c"));
        assert_eq!(top.strip(Path::new("a")).unwrap(), Path::new(""));
        assert!(top.strip(Path::new("b/c")).is_err());
        assert!(top.strip(Path::new("a/../b")).is_err());
    }
}
