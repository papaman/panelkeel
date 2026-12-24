//! Work for the web disk and for calendars: like the rest, but inside one
//! folder of the home, and with answers for programs instead of people.

use super::{Home, Last, MOST_ENTRIES, Outside, Spot, open_file, random, rename_new};
use panelkeel_proto::calendars::{CALENDAR, CONTACTS, Kind, Properties};
use panelkeel_proto::files::dav::{Act, Collection, Item, MOST_READ, Reply, When, Why, Work};
use panelkeel_proto::files::{Content, Kind as FileKind};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// What a collection says about itself. Clients never see names with a dot in front here.
const PROPERTIES: &str = ".properties.json";
/// Larger ones are not ours.
const MOST_PROPERTIES: u64 = 256 << 10;

type Result<T> = std::result::Result<T, Why>;

fn why(e: io::Error) -> Why {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Why::Missing,
        io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty => Why::Exists,
        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidFilename | io::ErrorKind::InvalidInput => {
            Why::Forbidden
        }
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded | io::ErrorKind::FileTooLarge => Why::Full,
        io::ErrorKind::IsADirectory => Why::IsFolder,
        _ => Why::Failed,
    }
}

/// Where a file or folder keeps what `Remember` stored.
const ATTRIBUTE: &str = "user.panelkeel.dav";
/// The most that an ext4 file system keeps for one file.
const MOST_ATTRIBUTE: usize = 4096;

fn attribute(path: &Path) -> Option<Vec<u8>> {
    let mut text = vec![0; MOST_ATTRIBUTE];
    let n = rustix::fs::lgetxattr(path, ATTRIBUTE, &mut text[..]).ok()?;
    text.truncate(n);
    Some(text)
}

fn set_attribute(path: &Path, text: &[u8]) -> io::Result<()> {
    Ok(rustix::fs::lsetxattr(path, ATTRIBUTE, text, rustix::fs::XattrFlags::empty())?)
}

/// Clients can live without them, so this is no reason to refuse a copy.
pub(crate) fn copy_properties(from: &Path, to: &Path) {
    if let Some(text) = attribute(from) {
        let _ = set_attribute(to, &text);
    }
}

fn remembered(path: &Path) -> BTreeMap<String, String> {
    attribute(path).and_then(|text| serde_json::from_slice(&text).ok()).unwrap_or_default()
}

/// Every way to change a file changes one of these.
fn version(m: &Metadata) -> String {
    format!("{:x}-{:x}.{:x}-{:x}", m.ino(), m.mtime(), m.mtime_nsec(), m.size())
}

fn fits(when: &When, now: Option<&Metadata>) -> Result<()> {
    let now = now.map(version);
    let is = |list: &Vec<String>| now.as_ref().is_some_and(|v| list.iter().any(|l| l == "*" || l == v));
    if when.is.as_ref().is_some_and(|l| !is(l)) || when.is_not.as_ref().is_some_and(is) {
        return Err(Why::Changed);
    }
    Ok(())
}

/// The folder of the login, and nothing above it.
struct Base<'a> {
    home: &'a Home,
    spot: Spot,
}

impl Base<'_> {
    /// `Last` says what a link at the end means. Links that lead out of the folder lead nowhere.
    fn find(&self, path: &str, last: Last) -> Result<Spot> {
        let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.iter().any(|p| *p == "." || *p == ".." || p.chars().any(char::is_control)) {
            return Err(Why::Forbidden);
        }
        let whole = self.spot.0.join(parts.join("/"));
        // Without the text form, a name that is no UTF-8 would be another one.
        let whole = whole.to_str().ok_or(Why::Forbidden)?;
        let spot = self.home.find(whole, last, Outside::Under).map_err(|_| Why::Forbidden)?;
        if spot.0.starts_with(&self.spot.0) { Ok(spot) } else { Err(Why::Forbidden) }
    }

    /// Something to change: never the folder itself.
    fn item(&self, path: &str) -> Result<Spot> {
        let spot = self.find(path, Last::Keep)?;
        if spot == self.spot || spot.is_home() { Err(Why::Forbidden) } else { Ok(spot) }
    }

    fn meta(&self, spot: &Spot) -> io::Result<Metadata> {
        fs::symlink_metadata(self.home.at(spot))
    }

    /// A new place, in a folder that exists.
    fn place(&self, path: &str) -> Result<Spot> {
        let spot = self.item(path)?;
        match self.meta(&spot.parent()) {
            Ok(m) if m.is_dir() => Ok(spot),
            _ => Err(Why::NoParent),
        }
    }

    fn look(&self, spot: &Spot) -> Result<Item> {
        let mut entry = self.home.entry(spot, false).map_err(|_| Why::Missing)?;
        if spot == &self.spot {
            entry.name.clear();
        }
        let properties = remembered(&self.home.at(spot));
        Ok(Item { version: version(&self.meta(spot).map_err(why)?), entry, properties })
    }

    fn children(&self, spot: &Spot) -> Result<Vec<Item>> {
        let mut items = vec![];
        for child in fs::read_dir(self.home.at(spot)).map_err(why)?.flatten() {
            if items.len() == MOST_ENTRIES {
                return Err(Why::TooLarge);
            }
            // A name that is no text cannot be asked for.
            let Some(name) = child.file_name().to_str().map(str::to_owned) else { continue };
            let inside = spot.0.strip_prefix(&self.spot.0).unwrap_or(Path::new(""));
            let Some(path) = inside.join(&name).to_str().map(str::to_owned) else { continue };
            // Clients know no links, so they see what a link leads to, if that is in the folder.
            let Ok(target) = self.find(&path, Last::Follow) else { continue };
            let Ok(mut item) = self.look(&target) else { continue };
            if matches!(item.entry.kind, FileKind::Dir | FileKind::File) {
                item.entry.name = name;
                items.push(item);
            }
        }
        items.sort_by(|a, b| a.entry.name.cmp(&b.entry.name));
        Ok(items)
    }

    /// Removes what is there, if that is allowed. Whether there was something.
    fn clear(&self, spot: &Spot, overwrite: bool) -> Result<bool> {
        let Ok(m) = self.meta(spot) else { return Ok(false) };
        if !overwrite {
            return Err(Why::Exists);
        }
        self.home.remove(spot, &m).map_err(|_| Why::Failed)?;
        Ok(true)
    }

    fn copy(&self, from: &str, to: &str, overwrite: bool, shallow: bool) -> Result<bool> {
        let (source, target) = (self.find(from, Last::Follow)?, self.place(to)?);
        let m = self.meta(&source).map_err(why)?;
        apart(&source, &target)?;
        if self.meta(&target).is_ok() && !overwrite {
            return Err(Why::Exists);
        }
        // Elsewhere first, so that a full disk leaves the old one as it was.
        let own = self.home.own().map_err(|_| Why::Failed)?;
        let waiting = own.join(random().map_err(|_| Why::Failed)?);
        let copied = match shallow && m.is_dir() {
            true => fs::DirBuilder::new().mode(0o755).create(&waiting),
            false => self.home.copy(&self.home.at(&source), &waiting),
        };
        let done = copied.map_err(why).and_then(|()| {
            let replaced = self.clear(&target, overwrite)?;
            rename_new(&waiting, &self.home.at(&target)).map_err(why)?;
            Ok(replaced)
        });
        if done.is_err() {
            let _ = fs::remove_dir_all(&waiting).or_else(|_| fs::remove_file(&waiting));
        }
        done
    }

    fn move_it(&self, from: &str, to: &str, overwrite: bool) -> Result<bool> {
        let (source, target) = (self.item(from)?, self.place(to)?);
        self.meta(&source).map_err(why)?;
        apart(&source, &target)?;
        let replaced = self.clear(&target, overwrite)?;
        rename_new(&self.home.at(&source), &self.home.at(&target)).map_err(why)?;
        Ok(replaced)
    }

    fn properties(&self, spot: &Spot) -> Properties {
        let read = || {
            let (file, _) = open_file(&self.home.at(spot).join(PROPERTIES)).ok()?;
            serde_json::from_reader(file.take(MOST_PROPERTIES)).ok()
        };
        read().unwrap_or_else(|| {
            let name = spot.name();
            Properties {
                kind: if name == CONTACTS { Kind::Addressbook } else { Kind::Calendar },
                name,
                description: String::new(),
                color: String::new(),
                others: BTreeMap::new(),
            }
        })
    }

    fn set_properties(&self, spot: &Spot, properties: &Properties) -> Result<()> {
        let file = Spot(spot.0.join(PROPERTIES));
        let text = serde_json::to_vec(properties).map_err(|_| Why::Failed)?;
        if text.len() as u64 > MOST_PROPERTIES {
            return Err(Why::TooLarge);
        }
        let write = |f: &mut File| io::Write::write_all(f, &text).map_err(|e| e.to_string());
        self.home.put(&file, 0o600, write).map_err(|_| Why::Full)
    }

    fn collections(&self) -> Result<Vec<Collection>> {
        for (path, name, kind) in [(CALENDAR, "Calendar", Kind::Calendar), (CONTACTS, "Contacts", Kind::Addressbook)] {
            let spot = Spot(self.spot.0.join(path));
            if fs::DirBuilder::new().mode(0o700).create(self.home.at(&spot)).is_ok() {
                let (description, color) = (String::new(), String::new());
                self.set_properties(
                    &spot,
                    &Properties { kind, name: name.into(), description, color, others: BTreeMap::new() },
                )?;
            }
        }
        let mut all = vec![];
        for item in self.children(&self.spot)? {
            let path = item.entry.name;
            if item.entry.kind != FileKind::Dir || path.starts_with('.') {
                continue;
            }
            let spot = self.find(&path, Last::Follow)?;
            // The time of the folder alone is too coarse, and says nothing about files that were changed in place.
            let mut hash = DefaultHasher::new();
            for child in fs::read_dir(self.home.at(&spot)).map_err(why)?.flatten() {
                let Ok(m) = child.metadata() else { continue };
                // In any order.
                let mut one = DefaultHasher::new();
                (child.file_name(), version(&m)).hash(&mut one);
                hash.write_u64(one.finish());
            }
            all.push(Collection { properties: self.properties(&spot), version: format!("{:x}", hash.finish()), path });
        }
        Ok(all)
    }

    fn read_all(&self, path: &str, names: Option<Vec<String>>) -> Result<Reply> {
        let dir = self.find(path, Last::Follow)?;
        if !self.meta(&dir).map_err(why)?.is_dir() {
            return Err(Why::Missing);
        }
        let items = match names {
            None => self.children(&dir)?.into_iter().map(|i| i.entry.name).collect(),
            Some(names) => names,
        };
        let (mut files, mut left, mut cut) = (vec![], MOST_READ, false);
        for name in items {
            if name.contains('/') || name.starts_with('.') {
                continue;
            }
            let Ok(spot) = self.find(&format!("{path}/{name}"), Last::Follow) else { continue };
            let Ok((file, m)) = open_file(&self.home.at(&spot)) else { continue };
            if m.len() > left {
                cut = true;
                break;
            }
            left -= m.len();
            let mut content = vec![];
            file.take(m.len()).read_to_end(&mut content).map_err(why)?;
            let mut item = self.look(&spot)?;
            // Of the file that was read, in case another one took its place.
            (item.version, item.entry.name) = (version(&m), name);
            files.push((item, Content(content)));
        }
        Ok(Reply::Contents { files, cut })
    }

    fn act(&self, act: Act) -> Result<Reply> {
        match act {
            Act::Look { path, children } => {
                let spot = self.find(&path, Last::Follow)?;
                let mut items = vec![self.look(&spot)?];
                match items[0].entry.kind {
                    FileKind::Dir if children => items.extend(self.children(&spot)?),
                    FileKind::Dir | FileKind::File => {}
                    _ => return Err(Why::Forbidden),
                }
                Ok(Reply::Items(items))
            }
            Act::MakeDir { path } => {
                let spot = self.place(&path)?;
                fs::DirBuilder::new().mode(0o755).create(self.home.at(&spot)).map_err(why)?;
                Ok(Reply::Done(false))
            }
            Act::Delete { path, when } => {
                let spot = self.item(&path)?;
                let m = self.meta(&spot).map_err(why)?;
                fits(&when, Some(&m))?;
                self.home.remove(&spot, &m).map_err(|_| Why::Failed)?;
                Ok(Reply::Done(true))
            }
            Act::Copy { from, to, overwrite, shallow } => self.copy(&from, &to, overwrite, shallow).map(Reply::Done),
            Act::Move { from, to, overwrite } => self.move_it(&from, &to, overwrite).map(Reply::Done),
            Act::ReadAll { path, names } => self.read_all(&path, names),
            Act::Collections => self.collections().map(Reply::Collections),
            Act::Collection { path, properties, new } => {
                let spot = self.place(&path)?;
                if new {
                    fs::DirBuilder::new().mode(0o700).create(self.home.at(&spot)).map_err(why)?;
                } else if !self.meta(&spot).map_err(why)?.is_dir() {
                    return Err(Why::Missing);
                }
                self.set_properties(&spot, &properties)?;
                Ok(Reply::Done(!new))
            }
            Act::Remember { path, set } => {
                let place = self.home.at(&self.find(&path, Last::Follow)?);
                fs::symlink_metadata(&place).map_err(why)?;
                // A question whether the login may write. Also right where nothing can be remembered.
                if set.is_empty() {
                    return Ok(Reply::Done(true));
                }
                let mut all = remembered(&place);
                for (name, value) in set {
                    match value {
                        Some(value) => drop(all.insert(name, value)),
                        None => drop(all.remove(&name)),
                    }
                }
                let text = serde_json::to_vec(&all).map_err(|_| Why::Failed)?;
                if text.len() > MOST_ATTRIBUTE {
                    return Err(Why::Full);
                }
                // Not every file system has room for them.
                set_attribute(&place, &text).map_err(|_| Why::Forbidden)?;
                Ok(Reply::Done(true))
            }
            Act::Receive { .. } | Act::Send { .. } => Err(Why::Failed),
        }
    }
}

/// One in the other: the first step would destroy the second.
fn apart(a: &Spot, b: &Spot) -> Result<()> {
    if a.0.starts_with(&b.0) || b.0.starts_with(&a.0) { Err(Why::Forbidden) } else { Ok(()) }
}

impl Home {
    /// Goes to the folder of the login, and makes it if it is missing.
    fn base(&self, work: &Work) -> Result<Base<'_>> {
        let mut spot = Spot(Default::default());
        for part in work.base.split('/').filter(|p| !p.is_empty()) {
            if part == "." || part == ".." || part.chars().any(char::is_control) {
                return Err(Why::Forbidden);
            }
            let next = Spot(spot.0.join(part));
            // Folders with a hidden name are nobody else's business.
            let mode = if part.starts_with('.') { 0o700 } else { 0o755 };
            match fs::DirBuilder::new().mode(mode).create(self.at(&next)) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(why(e)),
                _ => {}
            }
            let next = next.0.to_str().ok_or(Why::Forbidden)?.to_owned();
            spot = self.folder(&next).map_err(|_| Why::Forbidden)?;
        }
        if let Some(private) = work.private
            && !spot.is_home()
            && spot.0 != Path::new("public_html")
        {
            let mode = Permissions::from_mode(if private { 0o700 } else { 0o755 });
            fs::set_permissions(self.at(&spot), mode).map_err(why)?;
        }
        if work.read_only && !work.act.only_reads() {
            return Err(Why::ReadOnly);
        }
        Ok(Base { home: self, spot })
    }

    pub(crate) fn work_on_dav(&self, work: Work) -> Reply {
        self.base(&work).and_then(|base| base.act(work.act)).unwrap_or_else(Reply::Refused)
    }

    /// Stores what arrives after `begin`, if everything fits.
    pub fn receive_dav<E>(
        &self,
        work: &Work,
        from: impl Read,
        begin: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<Reply, E> {
        let Act::Receive { path, when, most, size } = &work.act else { return Ok(Reply::Refused(Why::Failed)) };
        let ready = (|| {
            let base = self.base(work)?;
            // A link in this place is followed, so that the file it names changes.
            let spot = base.find(path, Last::Follow)?;
            if spot == base.spot {
                return Err(Why::IsFolder);
            }
            match base.meta(&spot.parent()) {
                Ok(m) if m.is_dir() => {}
                _ => return Err(Why::NoParent),
            }
            check_old(&base, &spot, when)?;
            if size.zip(*most).is_some_and(|(size, most)| size > most) {
                return Err(Why::TooLarge);
            }
            Ok((base, spot))
        })();
        let (base, spot) = match ready {
            Ok(ready) => ready,
            Err(why) => return Ok(Reply::Refused(why)),
        };
        begin()?;
        Ok(self.store(&base, &spot, from, when, *most, *size).unwrap_or_else(Reply::Refused))
    }

    fn store(
        &self,
        base: &Base<'_>,
        spot: &Spot,
        mut from: impl Read,
        when: &When,
        most: Option<u64>,
        size: Option<u64>,
    ) -> Result<Reply> {
        self.sweep();
        let waiting = self.own().map_err(|_| Why::Failed)?.join(random().map_err(|_| Why::Failed)?);
        let done = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&waiting).map_err(why)?;
            let limit = most.map_or(u64::MAX, |m| m.saturating_add(1));
            let got = match size {
                Some(_) => io::copy(&mut from.take(limit), &mut file),
                None => io::copy(&mut Pieces { from: &mut from, left: 0, end: false }.take(limit), &mut file),
            };
            let got = got.map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { Why::Cut } else { why(e) })?;
            if most.is_some_and(|m| got > m) {
                return Err(Why::TooLarge);
            }
            // Otherwise half a file would take the place of a whole one.
            if size.is_some_and(|s| s != got) {
                return Err(Why::Cut);
            }
            let old = check_old(base, spot, when)?;
            let mode = old.as_ref().map_or(0o644, |m| m.mode() & 0o777);
            file.set_permissions(Permissions::from_mode(mode)).map_err(why)?;
            copy_properties(&self.at(spot), &waiting);
            fs::rename(&waiting, self.at(spot)).map_err(why)?;
            let version = version(&file.metadata().map_err(why)?);
            Ok(Reply::Stored { new: old.is_none(), version })
        })();
        if done.is_err() {
            let _ = fs::remove_file(&waiting);
        }
        done
    }

    /// The answer, and what follows it.
    pub fn send_dav(&self, work: &Work) -> (Reply, Option<impl Read + use<>>) {
        let Act::Send { path, from, to } = &work.act else { return (Reply::Refused(Why::Failed), None) };
        let open = || {
            let base = self.base(work)?;
            let spot = base.find(path, Last::Follow)?;
            if base.meta(&spot).map_err(why)?.is_dir() {
                return Err(Why::IsFolder);
            }
            let (mut file, m) = open_file(&self.at(&spot)).map_err(why)?;
            let mut item = base.look(&spot)?;
            // Of the file that is open, in case it changes meanwhile.
            (item.version, item.entry.size) = (version(&m), m.len());
            if *from > 0 && *from >= m.len() {
                return Err(Why::OutOfRange);
            }
            file.seek(SeekFrom::Start(*from)).map_err(why)?;
            let end = to.map_or(m.len(), |to| to.saturating_add(1).min(m.len()));
            let length = end.saturating_sub(*from);
            Ok((Reply::Sending { item: Box::new(item), from: *from, length }, file.take(length)))
        };
        match open() {
            Ok((reply, file)) => (reply, Some(file)),
            Err(why) => (Reply::Refused(why), None),
        }
    }
}

/// A file that says where it ends, because its size was not known at first.
struct Pieces<'a, R> {
    from: &'a mut R,
    left: usize,
    end: bool,
}

impl<R: Read> Read for Pieces<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && !self.end {
            let mut length = [0; 4];
            self.from.read_exact(&mut length)?;
            self.left = u32::from_be_bytes(length) as usize;
            self.end = self.left == 0;
        }
        if self.end || buffer.is_empty() {
            return Ok(0);
        }
        let most = buffer.len().min(self.left);
        let n = self.from.read(&mut buffer[..most])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n;
        Ok(n)
    }
}

/// What a new file would replace, if it may.
fn check_old(base: &Base<'_>, spot: &Spot, when: &When) -> Result<Option<Metadata>> {
    let old = base.meta(spot).ok();
    if old.as_ref().is_some_and(Metadata::is_dir) {
        return Err(Why::IsFolder);
    }
    // Devices and the like are not ours to replace, and nobody can write to a file that is closed.
    if old.as_ref().is_some_and(|m| !m.is_file() || m.uid() == base.home.uid && m.mode() & 0o200 == 0) {
        return Err(Why::Forbidden);
    }
    fits(when, old.as_ref())?;
    Ok(old)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn home() -> (Home, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("home");
        fs::create_dir_all(root.join("shared/deep")).unwrap();
        fs::write(root.join("shared/a.txt"), "0123456789").unwrap();
        fs::write(root.join("secret"), "s").unwrap();
        let home = Home {
            root,
            shown: "/home/bob".into(),
            uid: rustix::process::getuid().as_raw(),
            zone: chrono::FixedOffset::east_opt(0).unwrap(),
            users: Default::default(),
            groups: Default::default(),
            scanner: None,
        };
        (home, dir)
    }

    fn work(act: Act) -> Work {
        Work { base: "shared".into(), read_only: false, private: None, act }
    }

    fn put(h: &Home, path: &str, text: &str, when: When, size: Option<u64>) -> Reply {
        let act = Act::Receive { path: path.into(), when, most: Some(20), size };
        let mut sent = text.as_bytes().to_vec();
        if size.is_none() {
            sent = text.as_bytes().chunks(2).chain([&b""[..]]).flat_map(piece).collect();
        }
        h.receive_dav::<()>(&work(act), &sent[..], || Ok(())).unwrap()
    }

    fn piece(text: &[u8]) -> Vec<u8> {
        [&(text.len() as u32).to_be_bytes()[..], text].concat()
    }

    fn refused(reply: &Reply) -> Option<Why> {
        match reply {
            Reply::Refused(why) => Some(*why),
            _ => None,
        }
    }

    #[test]
    fn nothing_leads_out_of_the_folder() {
        let (h, _d) = home();
        symlink("../secret", h.root.join("shared/link")).unwrap();
        symlink("/home/bob", h.root.join("shared/up")).unwrap();
        symlink("deep", h.root.join("shared/in")).unwrap();
        for path in ["../secret", "deep/../../secret", "link", "up/secret", "up", "./a.txt", "a\nb"] {
            let all = [
                Act::Look { path: path.into(), children: true },
                Act::Copy { from: path.into(), to: "x".into(), overwrite: true, shallow: false },
                Act::ReadAll { path: path.into(), names: Some(vec!["secret".into()]) },
            ];
            for act in all {
                assert_eq!(refused(&h.work_on_dav(work(act))), Some(Why::Forbidden), "{path}");
            }
            let send = Act::Send { path: path.into(), from: 0, to: None };
            assert_eq!(refused(&h.send_dav(&work(send)).0), Some(Why::Forbidden), "{path}");
            assert_eq!(refused(&put(&h, path, "x", When::default(), None)), Some(Why::Forbidden), "{path}");
        }
        assert_eq!(refused(&put(&h, "up/new", "x", When::default(), None)), Some(Why::Forbidden));
        for path in ["up/new", "../new"] {
            let act = Act::Move { from: "a.txt".into(), to: path.into(), overwrite: true };
            assert_eq!(refused(&h.work_on_dav(work(act))), Some(Why::Forbidden));
            assert!(refused(&h.work_on_dav(work(Act::MakeDir { path: path.into() }))).is_some());
        }
        // Links to the outside are not even listed. A delete takes the link, not what it names.
        let Reply::Items(items) = h.work_on_dav(work(Act::Look { path: "".into(), children: true })) else { panic!() };
        let names: Vec<_> = items.iter().map(|i| i.entry.name.as_str()).collect();
        assert_eq!(names, ["", "a.txt", "deep", "in"]);
        let delete = |path: &str| h.work_on_dav(work(Act::Delete { path: path.into(), when: When::default() }));
        assert!(matches!(delete("up"), Reply::Done(true)));
        assert_eq!(refused(&delete("")), Some(Why::Forbidden));
        assert_eq!(fs::read_to_string(h.root.join("secret")).unwrap(), "s");
    }

    #[test]
    fn files_are_stored_whole_or_not_at_all() {
        let (h, _d) = home();
        let Reply::Stored { new: true, version } = put(&h, "new", "one", When::default(), Some(3)) else { panic!() };
        assert_eq!(refused(&put(&h, "new", "tw", When::default(), Some(3))), Some(Why::Cut));
        assert_eq!(refused(&put(&h, "new", &"x".repeat(21), When::default(), None)), Some(Why::TooLarge));
        for cut in [&piece(b"half")[..], &piece(b"half")[..6], b""] {
            let act = Act::Receive { path: "new".into(), when: When::default(), most: None, size: None };
            let reply = h.receive_dav::<()>(&work(act), cut, || Ok(())).unwrap();
            assert_eq!(refused(&reply), Some(Why::Cut), "without its end");
        }
        assert_eq!(refused(&put(&h, "deep", "x", When::default(), None)), Some(Why::IsFolder));
        assert_eq!(refused(&put(&h, "no/new", "x", When::default(), None)), Some(Why::NoParent));
        let not_there = When { is_not: Some(vec!["*".into()]), is: None };
        assert_eq!(refused(&put(&h, "new", "two", not_there.clone(), None)), Some(Why::Changed));
        assert_eq!(fs::read_to_string(h.root.join("shared/new")).unwrap(), "one");
        let same = When { is: Some(vec![version]), is_not: None };
        assert!(matches!(put(&h, "new", "two", same.clone(), None), Reply::Stored { new: false, .. }));
        assert_eq!(refused(&put(&h, "new", "three", same, None)), Some(Why::Changed), "an older version");
        assert!(matches!(put(&h, "newer", "x", not_there, None), Reply::Stored { new: true, .. }));
        assert_eq!(fs::read_dir(h.root.join(".panelkeel")).unwrap().count(), 0, "leftovers");
        let mut only = work(Act::Receive { path: "new".into(), when: When::default(), most: None, size: None });
        only.read_only = true;
        assert_eq!(refused(&h.receive_dav::<()>(&only, &b"x"[..], || Ok(())).unwrap()), Some(Why::ReadOnly));
    }

    #[test]
    fn copies_moves_and_parts() {
        let (h, _d) = home();
        let copy = |from: &str, to: &str, overwrite| {
            h.work_on_dav(work(Act::Copy { from: from.into(), to: to.into(), overwrite, shallow: false }))
        };
        assert!(matches!(copy("a.txt", "deep/b.txt", false), Reply::Done(false)));
        assert_eq!(refused(&copy("a.txt", "deep/b.txt", false)), Some(Why::Exists));
        assert!(matches!(copy("deep", "deeper", true), Reply::Done(false)));
        assert_eq!(refused(&copy("deep", "deep/x", true)), Some(Why::Forbidden));
        assert_eq!(refused(&copy("deep/b.txt", "deep", true)), Some(Why::Forbidden), "its own folder");
        let act = Act::Move { from: "deeper/b.txt".into(), to: "a.txt".into(), overwrite: true };
        assert!(matches!(h.work_on_dav(work(act)), Reply::Done(true)));
        let part = |from, to| {
            let (reply, file) = h.send_dav(&work(Act::Send { path: "deep/b.txt".into(), from, to }));
            let mut text = String::new();
            file.map(|mut f| f.read_to_string(&mut text));
            (refused(&reply), text)
        };
        assert_eq!(part(0, None).1, "0123456789");
        assert_eq!(part(3, Some(4)).1, "34");
        assert_eq!(part(8, Some(99)).1, "89");
        assert_eq!(part(10, None).0, Some(Why::OutOfRange));
    }

    #[test]
    fn collections_begin_with_two_and_change_their_version() {
        let (h, _d) = home();
        let ask = |act| h.work_on_dav(Work { base: ".caldav/a@b.example".into(), ..work(act) });
        let all = || match ask(Act::Collections) {
            Reply::Collections(all) => all,
            other => panic!("{other:?}"),
        };
        let first = all();
        assert_eq!(first.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), [CONTACTS, CALENDAR]);
        assert_eq!(first[1].properties.name, "Calendar");
        assert_eq!(first, all());
        let file = h.root.join(".caldav/a@b.example/calendar/x.ics");
        fs::write(&file, "x").unwrap();
        let second = all();
        assert_ne!(first[1].version, second[1].version);
        fs::write(&file, "yy").unwrap();
        assert_ne!(all()[1].version, second[1].version);
        assert_eq!(all()[0].version, first[0].version);
        let Reply::Contents { files, cut: false } = ask(Act::ReadAll { path: "calendar".into(), names: None }) else {
            panic!()
        };
        assert_eq!(files.len(), 1, "without the properties");
        assert_eq!(fs::metadata(h.root.join(".caldav")).unwrap().mode() & 0o777, 0o700);
    }
}
