//! Making and opening archives, without any other program.

use crate::*;
use bzip2::{read::MultiBzDecoder, write::BzEncoder};
use chrono::{Datelike, FixedOffset, TimeZone, Timelike};
use flate2::{read::MultiGzDecoder, write::GzEncoder};
use std::io::{BufReader, BufWriter, Seek};
use tar::EntryType;
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

/// The names in an answer stop here.
const MOST_OUTPUT: usize = 1 << 20;

/// One name on each line.
#[derive(Default)]
struct Names(String);

impl Names {
    fn add(&mut self, name: &str) {
        if self.0.len() + name.len() < MOST_OUTPUT {
            self.0.push_str(name);
            self.0.push('\n');
        }
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Where the files of an archive go. Archives come from strangers: none of
/// their names may lead out of the folder, also not through a link that the
/// same archive made.
struct Target {
    dir: PathBuf,
    zone: FixedOffset,
    /// Set at the end, because a folder may not allow new files.
    folders: Vec<(PathBuf, u32)>,
    names: Names,
}

impl Target {
    /// Makes the folders on the way to `name`.
    fn path(&self, name: &Path) -> io::Result<PathBuf> {
        let mut path = self.dir.clone();
        let mut parts = Vec::new();
        for part in name.components() {
            match part {
                Component::Normal(p) => parts.push(p),
                Component::RootDir | Component::CurDir => {}
                _ => return Err(other(format!("the archive has a name that leads elsewhere: {}", name.display()))),
            }
        }
        let last = parts.pop();
        for part in parts {
            path.push(part);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(other(format!("a part of “{}” is not a folder", name.display()))),
                Err(_) => fs::DirBuilder::new().mode(0o755).create(&path)?,
            }
        }
        path.extend(last);
        Ok(path)
    }

    /// The place of a file or link. What was there before goes.
    fn free(&self, name: &Path) -> io::Result<PathBuf> {
        let path = self.path(name)?;
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => Err(other(format!("there is already a folder named “{}”", name.display()))),
            Ok(_) => fs::remove_file(&path).map(|()| path),
            Err(_) => Ok(path),
        }
    }

    fn folder(&mut self, name: &Path, mode: Option<u32>) -> io::Result<()> {
        let path = self.path(name)?;
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(other(format!("“{}” is not a folder", name.display()))),
            Err(_) => {
                fs::DirBuilder::new().mode(0o755).create(&path)?;
                self.folders.extend(mode.map(|m| (path, m & 0o777)));
            }
        }
        self.names.add(&format!("{}/", name.display().to_string().trim_end_matches('/')));
        Ok(())
    }

    fn file(&mut self, name: &Path, mode: Option<u32>, time: Option<i64>, mut from: impl Read) -> io::Result<()> {
        let path = self.free(name)?;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        io::copy(&mut from, &mut file)?;
        // Without the bits that change the user.
        file.set_permissions(Permissions::from_mode(mode.unwrap_or(0o644) & 0o777))?;
        if let Some(time) = time.and_then(|t| u64::try_from(t).ok()) {
            file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(time))?;
        }
        self.names.add(&name.display().to_string());
        Ok(())
    }

    fn link(&mut self, name: &Path, target: &Path) -> io::Result<()> {
        std::os::unix::fs::symlink(target, self.free(name)?)?;
        self.names.add(&name.display().to_string());
        Ok(())
    }

    fn tar(&mut self, from: impl Read) -> io::Result<()> {
        let mut archive = tar::Archive::new(from);
        for entry in archive.entries()? {
            let entry = entry?;
            let name = entry.path()?.into_owned();
            let (mode, time) = (entry.header().mode().ok(), entry.header().mtime().ok());
            let target = entry.link_name()?.map(|t| t.into_owned());
            match (entry.header().entry_type(), target) {
                (EntryType::Directory, _) => self.folder(&name, mode)?,
                (EntryType::Symlink, Some(target)) => self.link(&name, &target)?,
                (EntryType::Link, Some(target)) => {
                    let target = self.path(&target)?;
                    let path = self.free(&name)?;
                    fs::hard_link(target, path)?;
                    self.names.add(&name.display().to_string());
                }
                (EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse, _) => {
                    self.file(&name, mode, time.map(|t| t as i64), entry)?;
                }
                _ => self.names.add(&format!("{} (skipped: not a file, folder or link)", name.display())),
            }
        }
        Ok(())
    }

    fn zip(&mut self, from: File, utf8_names: bool) -> io::Result<()> {
        let mut archive = ZipArchive::new(BufReader::new(from)).map_err(other)?;
        for n in 0..archive.len() {
            let mut entry = archive.by_index(n).map_err(other)?;
            // The bytes as they are, unless the caller wants what the archive marks as UTF-8.
            let name = if utf8_names {
                PathBuf::from(entry.name().map_err(other)?.into_owned())
            } else {
                PathBuf::from(OsStr::from_bytes(entry.name_raw()))
            };
            let (mode, time) = (entry.unix_mode(), entry.last_modified().and_then(|t| from_zip_time(t, self.zone)));
            if entry.is_dir() {
                self.folder(&name, mode)?;
            } else if entry.is_symlink() {
                let mut target = Vec::new();
                (&mut entry).take(4096).read_to_end(&mut target)?;
                self.link(&name, Path::new(OsStr::from_bytes(&target)))?;
            } else {
                self.file(&name, mode, time, entry)?;
            }
        }
        Ok(())
    }

    fn finish(self) -> io::Result<String> {
        for (path, mode) in self.folders.iter().rev() {
            // The archive may have replaced it since, so never through a link.
            if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                fs::set_permissions(path, Permissions::from_mode(*mode))?;
            }
        }
        Ok(self.names.0)
    }
}

/// Zip archives hold the local time.
fn from_zip_time(t: zip::DateTime, zone: FixedOffset) -> Option<i64> {
    let day = chrono::NaiveDate::from_ymd_opt(t.year().into(), t.month().into(), t.day().into())?;
    let time = day.and_hms_opt(t.hour().into(), t.minute().into(), t.second().into())?;
    zone.from_local_datetime(&time).earliest().map(|t| t.timestamp())
}

fn zip_time(m: &Metadata, zone: FixedOffset) -> zip::DateTime {
    let local = zone.timestamp_opt(m.mtime(), 0).single();
    let parts = local.and_then(|t| {
        let (year, second) = (u16::try_from(t.year()).ok()?, t.second().min(59) as u8);
        let date = (t.month() as u8, t.day() as u8, t.hour() as u8, t.minute() as u8);
        zip::DateTime::from_date_and_time(year, date.0, date.1, date.2, date.3, second).ok()
    });
    parts.unwrap_or_default()
}

/// An archive that is being written. There is one at a time, so its size does not matter.
#[allow(clippy::large_enum_variant)]
enum Maker<W: Write + io::Seek> {
    Tar(tar::Builder<Box<dyn Finish>>),
    Zip(ZipWriter<W>),
}

/// A writer with something to write at the end.
trait Finish: Write {
    fn finish(self: Box<Self>) -> io::Result<()>;
}
impl Finish for BufWriter<File> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        self.flush()
    }
}
impl Finish for GzEncoder<BufWriter<File>> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        GzEncoder::finish(*self)?.flush()
    }
}
impl Finish for BzEncoder<BufWriter<File>> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        BzEncoder::finish(*self)?.flush()
    }
}

fn packed(kind: Archive, file: File) -> Box<dyn Finish> {
    let file = BufWriter::new(file);
    match kind {
        Archive::TarGz | Archive::Gz => Box::new(GzEncoder::new(file, flate2::Compression::default())),
        Archive::TarBz2 | Archive::Bz2 => Box::new(BzEncoder::new(file, bzip2::Compression::default())),
        Archive::Tar | Archive::Zip => Box::new(file),
    }
}

impl Maker<BufWriter<File>> {
    fn add(&mut self, path: &Path, name: &Path, zone: FixedOffset, names: &mut Names) -> io::Result<()> {
        let m = fs::symlink_metadata(path)?;
        let shown = name.to_string_lossy();
        match kind(&m) {
            Kind::File => {
                let (mut file, m) = open_file(path)?;
                match self {
                    Self::Tar(tar) => {
                        let mut header = tar::Header::new_gnu();
                        header.set_metadata(&m);
                        // The header says the size, so a file that grows meanwhile must not add more.
                        tar.append_data(&mut header, name, (&mut file).take(m.len()))?;
                    }
                    Self::Zip(zip) => {
                        zip.start_file(&*shown, options(&m, zone)).map_err(other)?;
                        io::copy(&mut file, zip)?;
                    }
                }
                names.add(&shown);
            }
            Kind::Link => {
                let target = fs::read_link(path)?;
                match self {
                    Self::Tar(tar) => {
                        let mut header = tar::Header::new_gnu();
                        header.set_metadata(&m);
                        header.set_size(0);
                        tar.append_link(&mut header, name, target)?;
                    }
                    Self::Zip(zip) => {
                        zip.add_symlink(&*shown, &*target.to_string_lossy(), options(&m, zone)).map_err(other)?;
                    }
                }
                names.add(&shown);
            }
            Kind::Dir => {
                match self {
                    Self::Tar(tar) => tar.append_dir(name, path)?,
                    Self::Zip(zip) => zip.add_directory(&*shown, options(&m, zone)).map_err(other)?,
                }
                names.add(&format!("{shown}/"));
                let mut inside = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
                inside.sort_by_key(|e| e.file_name());
                for entry in inside {
                    self.add(&entry.path(), &name.join(entry.file_name()), zone, names)?;
                }
            }
            _ => names.add(&format!("{shown} (skipped: not a file, folder or link)")),
        }
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        match self {
            Self::Tar(tar) => tar.into_inner()?.finish(),
            Self::Zip(zip) => zip.finish().map_err(other)?.flush(),
        }
    }
}

fn options(m: &Metadata, zone: FixedOffset) -> SimpleFileOptions {
    let options = SimpleFileOptions::default().unix_permissions(m.mode() & 0o777).last_modified_time(zip_time(m, zone));
    options.large_file(m.len() >= u32::MAX.into())
}

fn unpacked(kind: Archive, file: File) -> Box<dyn Read> {
    let file = BufReader::new(file);
    match kind {
        Archive::TarGz | Archive::Gz => Box::new(MultiGzDecoder::new(file)),
        Archive::TarBz2 | Archive::Bz2 => Box::new(MultiBzDecoder::new(file)),
        Archive::Tar | Archive::Zip => Box::new(file),
    }
}

/// How many bytes an archive becomes, and whether that is only a guess.
pub(crate) fn unpacked_size(path: &Path) -> io::Result<(u64, bool)> {
    let kind = kinds::archive(&path.to_string_lossy()).ok_or_else(|| other("it is not an archive"))?;
    let (mut file, m) = open_file(path)?;
    Ok(match kind {
        Archive::Tar => (m.len(), true),
        Archive::Zip => {
            let mut zip = ZipArchive::new(BufReader::new(file)).map_err(other)?;
            let mut sum = 0u64;
            for n in 0..zip.len() {
                sum = sum.saturating_add(zip.by_index_raw(n).map_err(other)?.size());
            }
            (sum, false)
        }
        // The last four bytes say the size, without what is over 4 GB.
        Archive::Gz | Archive::TarGz if m.len() > 18 => {
            let mut last = [0; 4];
            file.seek(io::SeekFrom::End(-4))?;
            file.read_exact(&mut last)?;
            (u64::from(u32::from_le_bytes(last)).max(m.len()), true)
        }
        // Nothing in the file says it. Text becomes about four times as large.
        _ => (m.len().saturating_mul(4), true),
    })
}

/// What is in an archive, for people. The second says why the list is not complete.
pub(crate) fn list(
    path: &Path,
    kind: Archive,
    zone: FixedOffset,
    most: usize,
    until: Instant,
) -> (String, Option<String>) {
    let mut out = String::new();
    let mut cut = None;
    // Whether there is room and time for more.
    let mut line = |mode: u32, size: u64, time: Option<i64>, name: &str| {
        let time = time.and_then(|t| zone.timestamp_opt(t, 0).single());
        let time = time.map_or("-".into(), |t| t.format("%Y-%m-%d %H:%M").to_string());
        let line = format!("{mode:04o} {size:>12} {time:>16} {name}\n");
        if out.len() + line.len() > most {
            cut = Some(format!("The list stops after {most} bytes."));
        } else if Instant::now() > until {
            cut = Some(format!("The list stops after {} seconds.", VIEW_TIME.as_secs()));
        } else {
            out.push_str(&line);
        }
        cut.is_none()
    };
    let mut read = || -> io::Result<()> {
        let (file, _) = open_file(path)?;
        if kind == Archive::Zip {
            let mut zip = ZipArchive::new(BufReader::new(file)).map_err(other)?;
            for n in 0..zip.len() {
                let e = zip.by_index_raw(n).map_err(other)?;
                let name = String::from_utf8_lossy(e.name_raw()).into_owned();
                let time = e.last_modified().and_then(|t| from_zip_time(t, zone));
                if !line(e.unix_mode().unwrap_or(0) & 0o7777, e.size(), time, &name) {
                    break;
                }
            }
            return Ok(());
        }
        for entry in tar::Archive::new(unpacked(kind, file)).entries()? {
            let entry = entry?;
            let (h, name) = (entry.header(), String::from_utf8_lossy(&entry.path_bytes()).into_owned());
            if !line(h.mode().unwrap_or(0) & 0o7777, entry.size(), h.mtime().ok().map(|t| t as i64), &name) {
                break;
            }
        }
        Ok(())
    };
    // Documented: a damaged archive shows its error in the list.
    if let Err(e) = read() {
        out.push_str(&format!("This archive cannot be read: {e}\n"));
    }
    (out, cut)
}

impl Home {
    pub(crate) fn compress(&self, sources: &[String], to: &str, kind: Archive) -> Result<Reply> {
        let mut found = Vec::new();
        for source in sources {
            let (spot, m) = self.item(source, Outside::Refuse)?;
            if found.iter().any(|(s, _): &(Spot, _)| s.parent() != spot.parent()) {
                return Err("Everything in one archive must be in the same folder.".into());
            }
            found.push((spot, m));
        }
        let single = matches!(kind, Archive::Gz | Archive::Bz2);
        let Some((first, m)) = found.first() else { return Err("Name at least one file or folder.".into()) };
        if single && (found.len() != 1 || !m.is_file()) {
            return Err("This kind of archive holds exactly one file, and no folder.".into());
        }
        let archive = self.find(to, Last::Keep, Outside::Refuse)?;
        if archive.is_home() || to.ends_with('/') || fs::symlink_metadata(self.at(&archive)).is_ok_and(|m| m.is_dir()) {
            return Err(format!("“{}” is a folder. Name a file for the archive.", self.show(&archive)));
        }
        if found.iter().any(|(s, _)| archive.0.starts_with(&s.0)) {
            return Err("The archive cannot be one of the files that go into it, or inside of them.".into());
        }
        let parent = archive.parent();
        make_dirs(&self.at(&parent)).map_err(|e| self.problem(&parent, &e))?;
        let mut names = Names::default();
        self.put(&archive, 0o644, |file| {
            let mut make = || -> io::Result<()> {
                let file = file.try_clone()?;
                if single {
                    let mut out = packed(kind, file);
                    io::copy(&mut open_file(&self.at(first))?.0, &mut out)?;
                    names.add(&first.name());
                    return out.finish();
                }
                let mut maker = if kind == Archive::Zip {
                    Maker::Zip(ZipWriter::new(BufWriter::new(file)))
                } else {
                    Maker::Tar(tar::Builder::new(packed(kind, file)))
                };
                for (spot, _) in &found {
                    maker.add(
                        &self.at(spot),
                        Path::new(spot.0.file_name().unwrap_or_default()),
                        self.zone,
                        &mut names,
                    )?;
                }
                maker.finish()
            };
            make().map_err(|e| format!("The archive was not made: {}.", reason(&e)))
        })?;
        let sources = found.iter().map(|(s, _)| self.show(s)).collect();
        Ok(Reply::Archive { path: self.show(&archive), sources, output: names.0 })
    }

    pub(crate) fn extract(&self, from: &str, to: &str, utf8_names: bool) -> Result<Reply> {
        let archive = self.find(from, Last::Follow, Outside::Refuse)?;
        let (mut file, _) = open_file(&self.at(&archive)).map_err(|e| self.problem(&archive, &e))?;
        let name = archive.name();
        let mut start = Vec::new();
        (&file).take(4).read_to_end(&mut start).map_err(|e| self.problem(&archive, &e))?;
        io::Seek::rewind(&mut file).map_err(|e| self.problem(&archive, &e))?;
        let kind = kinds::archive(&name).or_else(|| (start == b"PK\x03\x04").then_some(Archive::Zip));
        let Some(kind) = kind else { return Err("This kind of archive is not supported.".into()) };
        let dir = self.find(to, Last::Follow, Outside::Refuse)?;
        let failed =
            |e: io::Error| format!("“{}” was not extracted, or not completely: {}.", self.show(&archive), reason(&e));
        let sources = vec![self.show(&archive)];
        if matches!(kind, Archive::Gz | Archive::Bz2) {
            // Documented: next to the archive, whatever the destination.
            let short = name.rsplit_once('.').map_or(name.as_str(), |(n, _)| n);
            good_name(short)?;
            let spot = Spot(archive.parent().0.join(short));
            self.put(&spot, 0o644, |f| io::copy(&mut unpacked(kind, file), f).map(drop).map_err(failed))?;
            return Ok(Reply::Archive { path: self.show(&spot.parent()), sources, output: format!("{short}\n") });
        }
        make_dirs(&self.at(&dir)).map_err(|e| self.problem(&dir, &e))?;
        let mut target = Target { dir: self.at(&dir), zone: self.zone, folders: Vec::new(), names: Names::default() };
        let done = if kind == Archive::Zip { target.zip(file, utf8_names) } else { target.tar(unpacked(kind, file)) };
        // Also after an error, for what is there by then.
        let output = target.finish();
        done.map_err(failed)?;
        Ok(Reply::Archive { path: self.show(&dir), sources, output: output.map_err(failed)? })
    }
}
