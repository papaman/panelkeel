//! The work on a customer's files.
//!
//! The program of this crate starts as root, makes the customer's home
//! directory its root directory, becomes the customer's user, and only then
//! looks at what it was asked. So a link or a path cannot lead out of the
//! home, whatever this code does. The library is the work itself.
//!
//! The error texts are for the customer.

mod archive;
mod dav;
mod folders;
mod images;
mod keys;
pub mod kinds;
mod tools;
mod trash;
pub mod viruses;

use panelkeel_proto::files::*;
use rustix::fs::{CWD, OFlags, RenameFlags, renameat_with};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The panel's own folder in a home: files on their way to their place.
const OWN: &str = ".panelkeel";
/// What an upload left behind goes after this time.
const LEFTOVERS: Duration = Duration::from_secs(2 * 3600);
/// More would not fit in an answer.
const MOST_ENTRIES: usize = 50_000;
/// Documented for `view_file`.
const MOST_VIEW: u64 = 1 << 20;
const VIEW_TIME: Duration = Duration::from_secs(30);
/// Documented for `search`.
const MOST_FOUND: usize = 10_000;
const SEARCH_TIME: Duration = Duration::from_secs(30);
const HEAD: u64 = 8192;

type Result<T> = std::result::Result<T, String>;

pub struct Home {
    /// Where the home is for this program. `/`, except in tests.
    pub root: PathBuf,
    /// Where it is for everyone else, such as `/home/bob`.
    pub shown: String,
    pub uid: u32,
    /// The server's time zone now. Its file is out of reach during the work.
    pub zone: chrono::FixedOffset,
    pub users: HashMap<u32, String>,
    pub groups: HashMap<u32, String>,
    /// The virus scanner, for the work that needs it.
    pub scanner: Option<UnixStream>,
}

/// What to do with a link at the end of a path.
#[derive(Clone, Copy, PartialEq)]
enum Last {
    Follow,
    Keep,
}

/// What to do with a path or a link that leads out of the home.
#[derive(Clone, Copy, PartialEq)]
enum Outside {
    /// Looks for it under the home, as documented for some functions. The
    /// others say nothing about it, so they do the same.
    Under,
    /// For the functions that are documented to refuse it. They also refuse the trash.
    Refuse,
}

/// A path from the home directory without links, `.` and `..`. Empty for the home itself.
#[derive(Clone, PartialEq, Debug)]
struct Spot(PathBuf);

impl Spot {
    fn name(&self) -> String {
        self.0.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }
    fn parent(&self) -> Self {
        Self(self.0.parent().map(Path::to_path_buf).unwrap_or_default())
    }
    fn is_home(&self) -> bool {
        self.0.as_os_str().is_empty()
    }
    fn within(&self, dir: &str) -> bool {
        self.0.starts_with(dir)
    }
}

fn reason(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => "it does not exist".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::AlreadyExists => "it already exists".into(),
        io::ErrorKind::NotADirectory => "a part of the path is not a folder".into(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => "there is no space left".into(),
        io::ErrorKind::InvalidFilename => "the name is too long".into(),
        io::ErrorKind::InvalidInput => "the name or the place cannot be used".into(),
        _ => e.to_string(),
    }
}

fn seconds(t: io::Result<SystemTime>) -> i64 {
    t.ok().and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64)
}

fn random() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn kind(m: &Metadata) -> Kind {
    let t = m.file_type();
    match () {
        _ if t.is_symlink() => Kind::Link,
        _ if t.is_dir() => Kind::Dir,
        _ if t.is_char_device() => Kind::Char,
        _ if t.is_block_device() => Kind::Block,
        _ if t.is_fifo() => Kind::Fifo,
        _ if t.is_socket() => Kind::Socket,
        _ => Kind::File,
    }
}

/// A name for one new file or folder.
fn good_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err("No name specified.".into());
    }
    if name.contains('/') {
        return Err("A name cannot contain a slash (/).".into());
    }
    if name == "." || name == ".." || name.chars().any(char::is_control) {
        return Err("This name cannot be used.".into());
    }
    Ok(())
}

/// Opens a file without waiting, in case somebody put something else there.
fn open_file(path: &Path) -> io::Result<(File, Metadata)> {
    let flags = OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    let file = OpenOptions::new().read(true).custom_flags(flags.bits() as i32).open(path)?;
    let m = file.metadata()?;
    if m.is_file() { Ok((file, m)) } else { Err(io::Error::other("it is not a file")) }
}

fn make_dirs(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o755).create(path)
}

/// What the FTP server keeps in a folder with a limit: the number of files, and their bytes.
const FTP_QUOTA: &str = ".ftpquota";

/// Counts bytes and files like the FTP server: the length of files, not their place on the disk.
fn measure(dir: &Path) -> io::Result<(u64, u64)> {
    let (mut bytes, mut files) = (0, 0);
    let mut open = vec![dir.to_owned()];
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(&dir)?.flatten() {
            // Without following links. Files can go away while this looks.
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                open.push(entry.path());
            } else if entry.file_name() != FTP_QUOTA {
                bytes += meta.len();
                files += 1;
            }
        }
    }
    Ok((bytes, files))
}

/// Unlike a plain rename, this never replaces anything.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    Ok(renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?)
}

impl Home {
    fn at(&self, spot: &Spot) -> PathBuf {
        self.root.join(&spot.0)
    }

    fn show(&self, spot: &Spot) -> String {
        if spot.is_home() { self.shown.clone() } else { format!("{}/{}", self.shown, spot.0.to_string_lossy()) }
    }

    fn problem(&self, spot: &Spot, e: &io::Error) -> String {
        format!("“{}”: {}.", self.show(spot), reason(e))
    }

    /// Takes the home off an absolute path.
    fn inside<'a>(&self, path: &'a Path, outside: Outside) -> Result<&'a Path> {
        match path.strip_prefix(&self.shown) {
            Ok(rest) => Ok(rest),
            Err(_) if path.is_absolute() && outside == Outside::Refuse => {
                Err(format!("“{}” is outside the home directory.", path.display()))
            }
            Err(_) => Ok(path),
        }
    }

    fn find(&self, text: &str, last: Last, outside: Outside) -> Result<Spot> {
        if text.contains('\0') || outside == Outside::Refuse && text.chars().any(char::is_control) {
            return Err("The path contains a character that cannot be used.".into());
        }
        let parts = |p: &Path| -> VecDeque<_> {
            let parts = p.components().filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir));
            parts.map(|c| c.as_os_str().to_owned()).collect()
        };
        let mut rest = parts(self.inside(Path::new(text), outside)?);
        let mut done = PathBuf::new();
        let mut links = 0;
        while let Some(part) = rest.pop_front() {
            if part == ".." {
                if !done.pop() && outside == Outside::Refuse {
                    return Err(format!("“{text}” is outside the home directory."));
                }
                continue;
            }
            let next = done.join(&part);
            let here = self.root.join(&next);
            let is_link = fs::symlink_metadata(&here).is_ok_and(|m| m.is_symlink());
            if !is_link || rest.is_empty() && last == Last::Keep {
                done = next;
                continue;
            }
            links += 1;
            if links > 40 {
                return Err(format!("“{text}” has too many links in it."));
            }
            let target = fs::read_link(&here).map_err(|e| self.problem(&Spot(next), &e))?;
            if target.is_absolute() {
                done = PathBuf::new();
            }
            let mut ahead = parts(self.inside(&target, outside)?);
            ahead.append(&mut rest);
            rest = ahead;
        }
        let spot = Spot(done);
        if outside == Outside::Refuse && spot.within(trash::DIR) {
            return Err("This cannot be done in the trash.".into());
        }
        Ok(spot)
    }

    /// A file in a folder. Follows a link, also to the file itself.
    fn file(&self, dir: &str, file: &str) -> Result<Spot> {
        if file.is_empty() || file.contains('/') || file == "." || file == ".." {
            return Err("“file” must be the name of a file, without its folder.".into());
        }
        self.find(&format!("{dir}/{file}"), Last::Follow, Outside::Under)
    }

    /// Something to change: never the home itself.
    fn item(&self, path: &str, outside: Outside) -> Result<(Spot, Metadata)> {
        let spot = self.find(path, Last::Keep, outside)?;
        if spot.is_home() {
            return Err("This cannot be done with the home directory itself.".into());
        }
        let m = fs::symlink_metadata(self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
        Ok((spot, m))
    }

    fn folder(&self, dir: &str) -> Result<Spot> {
        let spot = self.find(dir, Last::Follow, Outside::Under)?;
        match fs::metadata(self.at(&spot)) {
            Ok(m) if m.is_dir() => Ok(spot),
            Ok(_) => Err(format!("“{}” is not a folder.", self.show(&spot))),
            Err(e) => Err(self.problem(&spot, &e)),
        }
    }

    fn entry(&self, spot: &Spot, leaves: bool) -> Result<Entry> {
        let path = self.at(spot);
        let m = fs::symlink_metadata(&path).map_err(|e| self.problem(spot, &e))?;
        let kind = kind(&m);
        let name = spot.name();
        let has_folders = leaves
            && kind == Kind::Dir
            && fs::read_dir(&path).is_ok_and(|d| d.flatten().any(|e| e.file_type().is_ok_and(|t| t.is_dir())));
        // The kernel decides by the first class that fits.
        let shift = if m.uid() == self.uid { 6 } else { 0 };
        let may = |bit: u32| (m.mode() >> shift) & bit != 0;
        let named = |names: &HashMap<u32, String>, id: u32| names.get(&id).cloned().unwrap_or_else(|| id.to_string());
        Ok(Entry {
            mime: kinds::mime(&name, kind).into(),
            name,
            dir: self.show(&spot.parent()),
            kind,
            size: m.size(),
            used: m.blocks() * 512,
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            user: named(&self.users, m.uid()),
            group: named(&self.groups, m.gid()),
            atime: m.atime(),
            mtime: m.mtime(),
            ctime: m.ctime(),
            readable: may(4),
            writable: may(2),
            has_folders,
            target: fs::read_link(&path).ok().map(|t| t.to_string_lossy().into_owned()),
        })
    }

    /// The panel's folder, which only the customer can open.
    fn own(&self) -> Result<PathBuf> {
        let path = self.root.join(OWN);
        let made = match fs::DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => fs::symlink_metadata(&path),
        };
        match made {
            Ok(m) if m.is_dir() => Ok(path),
            Ok(_) => Err(format!("“{OWN}” in the home directory must be a folder.")),
            Err(e) => Err(self.problem(&Spot(OWN.into()), &e)),
        }
    }

    fn sweep(&self) {
        let Ok(own) = self.own() else { return };
        for file in fs::read_dir(own).into_iter().flatten().flatten() {
            let old =
                file.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a > LEFTOVERS));
            if old && file.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::remove_file(file.path());
            }
        }
    }

    /// Writes a file elsewhere first, so that nobody ever sees half of it and
    /// a full disk leaves the old one as it was.
    fn put(&self, spot: &Spot, mode: u32, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        let temporary = self.own()?.join(random()?);
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(|e| self.problem(spot, &e))?;
            write(&mut file)?;
            file.set_permissions(Permissions::from_mode(mode & 0o7777)).map_err(|e| self.problem(spot, &e))?;
            fs::rename(&temporary, self.at(spot)).map_err(|e| self.problem(spot, &e))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Where a copied or moved item goes: into an existing folder, or to a new name.
    fn destination(&self, from: &Spot, to: &str, into_folder: bool) -> Result<Spot> {
        let folder = self.find(to, Last::Follow, Outside::Under)?;
        let spot = if into_folder && fs::metadata(self.at(&folder)).is_ok_and(|m| m.is_dir()) {
            Spot(folder.0.join(from.0.file_name().unwrap_or_default()))
        } else {
            self.find(to, Last::Keep, Outside::Under)?
        };
        if fs::symlink_metadata(self.at(&spot)).is_ok() {
            return Err(format!("“{}” already exists.", self.show(&spot)));
        }
        if spot.0.starts_with(&from.0) {
            return Err("A folder cannot go into itself.".into());
        }
        Ok(spot)
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        let m = fs::symlink_metadata(from)?;
        if m.is_symlink() {
            return std::os::unix::fs::symlink(fs::read_link(from)?, to);
        }
        if m.is_dir() {
            fs::DirBuilder::new().mode(0o700).create(to)?;
            dav::copy_properties(from, to);
            for entry in fs::read_dir(from)? {
                let entry = entry?;
                self.copy(&entry.path(), &to.join(entry.file_name()))?;
            }
            // Last, because a folder may not allow new files, and they change its time.
            let dir = File::open(to)?;
            dir.set_permissions(m.permissions())?;
            return dir.set_modified(m.modified()?);
        }
        let (mut source, m) = open_file(from)?;
        let mut copy = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)?;
        io::copy(&mut source, &mut copy)?;
        dav::copy_properties(from, to);
        copy.set_permissions(m.permissions())?;
        copy.set_modified(m.modified()?)
    }

    fn head(&self, spot: &Spot, most: u64) -> Result<(Metadata, Vec<u8>)> {
        let (file, m) = open_file(&self.at(spot)).map_err(|e| self.problem(spot, &e))?;
        let mut bytes = Vec::new();
        file.take(most).read_to_end(&mut bytes).map_err(|e| self.problem(spot, &e))?;
        Ok((m, bytes))
    }

    fn view(&self, spot: &Spot) -> Result<Reply> {
        let (m, head) = self.head(spot, HEAD)?;
        let entry = Box::new(self.entry(spot, false)?);
        let description = kinds::describe(&head).to_owned();
        let name = entry.name.to_ascii_lowercase();
        let package = name.ends_with(".rpm") || name.ends_with(".deb") || name.ends_with(".tar.z");
        let archive = match kinds::archive(&name) {
            _ if head.starts_with(b"PK\x03\x04") && !name.ends_with(".docx") => Some(Archive::Zip),
            // Only files that hold a list of others, and .bz2, are documented.
            Some(Archive::Gz) => None,
            other => other,
        };
        let (mut view, mut content, mut warning) = (View::Embed, None, None);
        if package {
            view = View::Listing;
            content = Some("The content of this kind of file cannot be listed here.\n".into());
        } else if let Some(kind) = archive {
            view = View::Listing;
            let (list, cut) =
                archive::list(&self.at(spot), kind, self.zone, MOST_VIEW as usize, Instant::now() + VIEW_TIME);
            (content, warning) = (Some(list), cut);
        } else if entry.mime.starts_with("image/") {
            view = View::Image;
        } else if m.len() <= MOST_VIEW && kinds::is_text(&head) {
            let (_, all) = self.head(spot, MOST_VIEW)?;
            view = View::Text;
            content = Some(String::from_utf8_lossy(&all).into_owned());
        }
        Ok(Reply::View { entry, view, description, content, warning })
    }

    fn search(&self, dir: &str, pattern: &str, deep: bool) -> Result<Reply> {
        let start = self.folder(dir)?;
        let pattern = regex::bytes::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| format!("The regular expression cannot be used: {e}"))?;
        let until = Instant::now() + SEARCH_TIME;
        let (mut entries, mut cut) = (Vec::new(), None);
        let mut pending = vec![start.clone()];
        fs::read_dir(self.at(&start)).map_err(|e| self.problem(&start, &e))?;
        'all: while let Some(dir) = pending.pop() {
            // Folders that are closed or gone by now have nothing to show.
            for item in fs::read_dir(self.at(&dir)).into_iter().flatten().flatten() {
                if Instant::now() > until {
                    cut = Some(format!("The search stopped after {} seconds.", SEARCH_TIME.as_secs()));
                    break 'all;
                }
                let spot = Spot(dir.0.join(item.file_name()));
                if deep && item.file_type().is_ok_and(|t| t.is_dir()) {
                    pending.push(spot.clone());
                }
                if pattern.is_match(item.file_name().as_bytes())
                    && let Ok(entry) = self.entry(&spot, false)
                {
                    if entries.len() == MOST_FOUND {
                        cut = Some(format!("The search stopped after {MOST_FOUND} results."));
                        break 'all;
                    }
                    entries.push(entry);
                }
            }
        }
        Ok(Reply::Entries { dir: self.show(&start), entries, cut })
    }

    fn list(&self, dir: &Spot, leaves: bool, wanted: impl Fn(&OsStr) -> bool) -> Result<Reply> {
        let mut entries = Vec::new();
        let mut cut = None;
        for item in fs::read_dir(self.at(dir)).map_err(|e| self.problem(dir, &e))?.flatten() {
            if !wanted(&item.file_name()) {
                continue;
            }
            if entries.len() == MOST_ENTRIES {
                cut = Some(format!("The folder has more than {MOST_ENTRIES} entries. The others are not shown."));
                break;
            }
            // One that is gone since is not an error.
            entries.extend(self.entry(&Spot(dir.0.join(item.file_name())), leaves));
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Reply::Entries { dir: self.show(dir), entries, cut })
    }

    /// Does everything except `Receive` and `Send`, which have methods of their own.
    pub fn run(&self, work: Work) -> Result<Reply> {
        use Outside::*;
        match work {
            Work::List { dir, leaves } => self.list(&self.folder(&dir)?, leaves, |_| true),
            Work::Info { path, leaves } => {
                Ok(Reply::Entry(Box::new(self.entry(&self.find(&path, Last::Keep, Under)?, leaves)?)))
            }
            Work::Complete { path, all: true } => self.list(&self.folder(&path)?, false, |_| true),
            Work::Complete { path, all: false } => {
                let (dir, start) = path.rsplit_once('/').unwrap_or(("", &path));
                let dir = if dir.is_empty() { "/" } else { dir };
                self.list(&self.folder(dir)?, false, |n| n.as_bytes().starts_with(start.as_bytes()))
            }
            Work::Resolve { path } => Ok(Reply::Path(self.show(&self.find(&path, Last::Follow, Under)?))),
            Work::Read { dir, file } => {
                let spot = self.file(&dir, &file)?;
                let (_, content) = self.head(&spot, MOST_CONTENT + 1)?;
                if content.len() as u64 > MOST_CONTENT {
                    return Err(format!("The file is larger than {} MB. Download it instead.", MOST_CONTENT >> 20));
                }
                Ok(Reply::Content { entry: Box::new(self.entry(&spot, false)?), content: Content(content) })
            }
            Work::View { dir, file } => self.view(&self.file(&dir, &file)?),
            Work::Look { dir, file } => {
                let spot = self.file(&dir, &file)?;
                let (_, head) = self.head(&spot, HEAD)?;
                Ok(Reply::Content { entry: Box::new(self.entry(&spot, false)?), content: Content(head) })
            }
            Work::CountFiles { dir } => self.count_files(&dir),
            Work::Scan { dir, after, seconds } => self.scan(&dir, &after, seconds),
            Work::Cure { files, log } => self.cure(files, &log),
            Work::Search { dir, pattern, deep } => self.search(&dir, &pattern, deep),
            Work::Prepare { dir, count } => {
                let mut spot = self.folder("/")?;
                for part in dir.split('/').filter(|p| !p.is_empty()) {
                    good_name(part)?;
                    let next = Spot(spot.0.join(part));
                    match fs::DirBuilder::new().mode(0o755).create(self.at(&next)) {
                        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(self.problem(&next, &e)),
                        _ => {}
                    }
                    spot = self.folder(&next.0.to_string_lossy())?;
                }
                if count {
                    let (bytes, files) = measure(&self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
                    let quota = Spot(spot.0.join(FTP_QUOTA));
                    self.put(&quota, 0o600, |f| writeln!(f, "{files} {bytes}").map_err(|e| self.problem(&quota, &e)))?;
                }
                Ok(Reply::Path(self.show(&spot)))
            }
            Work::Measure { dirs } => {
                let size = |dir: &String| measure(&self.at(&self.folder(dir).ok()?)).ok();
                Ok(Reply::Sizes(dirs.iter().map(size).collect()))
            }
            Work::MakeDir { dir, name, mode } => {
                good_name(&name)?;
                let folder = self.folder(&dir)?;
                let spot = Spot(folder.0.join(&name));
                let path = self.at(&spot);
                fs::DirBuilder::new().mode(0o755).create(&path).map_err(|e| self.problem(&spot, &e))?;
                if let Some(mode) = mode {
                    fs::set_permissions(&path, Permissions::from_mode(mode)).map_err(|e| self.problem(&spot, &e))?;
                }
                Ok(Reply::Entry(Box::new(self.entry(&spot, false)?)))
            }
            Work::MakeFile { dir, name, mode, content } => {
                good_name(&name)?;
                let spot = Spot(self.folder(&dir)?.0.join(&name));
                let make = || -> io::Result<()> {
                    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644).open(self.at(&spot))?;
                    if let Some(mode) = mode {
                        file.set_permissions(Permissions::from_mode(mode))?;
                    }
                    file.write_all(&content.0)
                };
                make().map_err(|e| self.problem(&spot, &e))?;
                Ok(Reply::Entry(Box::new(self.entry(&spot, false)?)))
            }
            Work::Save { dir, file, content } => {
                good_name(&file)?;
                self.folder(&dir)?;
                let spot = self.file(&dir, &file)?;
                let mode = match fs::symlink_metadata(self.at(&spot)) {
                    Ok(m) if !m.is_file() => return Err(format!("“{}” is not a file.", self.show(&spot))),
                    Ok(m) if m.uid() == self.uid && m.mode() & 0o200 == 0 => {
                        return Err(format!("“{}” is read-only. Change its permissions first.", self.show(&spot)));
                    }
                    Ok(m) => m.mode(),
                    Err(_) => 0o644,
                };
                self.put(&spot, mode, |f| f.write_all(&content.0).map_err(|e| self.problem(&spot, &e)))?;
                Ok(Reply::Path(self.show(&spot)))
            }
            Work::Copy { from, to } => {
                let (source, _) = self.item(&from, Under)?;
                let target = self.destination(&source, &to, true)?;
                self.copy(&self.at(&source), &self.at(&target)).map_err(|e| {
                    format!("“{}” was not copied, or not completely: {}.", self.show(&source), reason(&e))
                })?;
                Ok(Reply::Moved { from: self.show(&source), to: self.show(&target) })
            }
            Work::Move { from, to, same_dir } => {
                let (source, _) = self.item(&from, Under)?;
                let target = self.destination(&source, &to, !same_dir)?;
                if same_dir && source.parent() != target.parent() {
                    return Err("The new name must be in the same folder.".into());
                }
                rename_new(&self.at(&source), &self.at(&target)).map_err(|e| self.problem(&target, &e))?;
                Ok(Reply::Moved { from: self.show(&source), to: self.show(&target) })
            }
            Work::Link { target, path } => {
                let spot = self.find(&path, Last::Keep, Under)?;
                std::os::unix::fs::symlink(&target, self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
                Ok(Reply::Moved { from: target, to: self.show(&spot) })
            }
            Work::Delete { path } => {
                let (spot, m) = self.item(&path, Under)?;
                self.remove(&spot, &m)?;
                Ok(Reply::Path(self.show(&spot)))
            }
            Work::Trash { path } => self.trash(&path),
            Work::Restore { path } => self.restore(&path),
            Work::DeleteTrashed { path } => self.delete_trashed(&path),
            Work::EmptyTrash { older_than } => self.empty_trash(older_than),
            Work::Permissions { path, mode } => {
                let spot = self.find(&path, Last::Keep, Refuse)?;
                let m = fs::symlink_metadata(self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
                if m.is_symlink() {
                    return Err("A link has no permissions of its own.".into());
                }
                fs::set_permissions(self.at(&spot), Permissions::from_mode(mode & 0o7777))
                    .map_err(|e| self.problem(&spot, &e))?;
                Ok(Reply::Path(self.show(&spot)))
            }
            Work::Compress { sources, to, kind } => self.compress(&sources, &to, kind),
            Work::Extract { from, to, utf8_names } => self.extract(&from, &to, utf8_names),
            Work::Place { id, dir, name, mode, overwrite } => self.place(&id, &dir, &name, mode, overwrite),
            Work::Folder(work) => self.work_on_folder(work),
            Work::Key(work) => self.work_on_keys(work),
            Work::Dav(work) => Ok(Reply::Dav(self.work_on_dav(work))),
            Work::Tool(work) => self.tool(work).map(Reply::Tool),
            Work::Receive | Work::Send { .. } => Err("This needs a connection of its own.".into()),
        }
    }

    fn remove(&self, spot: &Spot, m: &Metadata) -> Result<()> {
        let path = self.at(spot);
        let removed = if m.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) };
        removed.map_err(|e| format!("“{}” was not deleted completely: {}.", self.show(spot), reason(&e)))
    }

    /// Stores what arrives, until its end.
    pub fn receive(&self, mut from: impl Read) -> Result<Reply> {
        self.sweep();
        let id = random()?;
        let path = self.own()?.join(&id);
        let mut store = || -> io::Result<u64> {
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
            io::copy(&mut from, &mut file)
        };
        match store() {
            Ok(size) => Ok(Reply::Received { id, size }),
            Err(e) => {
                let _ = fs::remove_file(&path);
                Err(format!("The file was not stored: {}.", reason(&e)))
            }
        }
    }

    fn place(&self, id: &str, dir: &str, name: &str, mode: Option<u32>, overwrite: bool) -> Result<Reply> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("This upload is unknown.".into());
        }
        let waiting = self.own()?.join(id);
        let result = (|| {
            good_name(name)?;
            let folder = self.find(dir, Last::Follow, Outside::Under)?;
            make_dirs(&self.at(&folder)).map_err(|e| self.problem(&folder, &e))?;
            let spot = Spot(folder.0.join(name));
            let old = fs::symlink_metadata(self.at(&spot)).ok().filter(Metadata::is_file);
            let mode = mode.or(old.map(|m| m.mode())).unwrap_or(0o644);
            let (file, _) = open_file(&waiting).map_err(|_| "This upload is unknown.".to_owned())?;
            file.set_permissions(Permissions::from_mode(mode & 0o777)).map_err(|e| self.problem(&spot, &e))?;
            let to = self.at(&spot);
            let moved = if overwrite { fs::rename(&waiting, to) } else { rename_new(&waiting, &to) };
            moved.map_err(|e| self.problem(&spot, &e))?;
            Ok(Reply::Entry(Box::new(self.entry(&spot, false)?)))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&waiting);
        }
        result
    }

    /// A file to send, after an answer that tells its size.
    pub fn send(&self, path: &str) -> Result<(Reply, impl Read)> {
        let spot = self.find(path, Last::Follow, Outside::Under)?;
        let (file, m) = open_file(&self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
        let mut entry = self.entry(&spot, false)?;
        // The size of the file that is open, and never more, in case it grows meanwhile.
        entry.size = m.len();
        Ok((Reply::Entry(Box::new(entry)), file.take(m.len())))
    }
}

#[cfg(test)]
mod tests;
