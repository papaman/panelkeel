//! Sizes, stored values, types of files, and how far an extraction is.

use crate::folders::{Directive, quoted, without};
use crate::*;
use panelkeel_proto::files::tools::{
    Extraction, FileType, FolderSize, Inside, MOST_KEY, MOST_VALUE, Reply as Answer, Work as Tool,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// One file for each value. The folder is documented by its use; its form is ours.
const VALUES: &str = ".cpanel/nvdata";
/// Undocumented where these are, so the place is ours.
const SCOPES: &str = ".cpanel/scoped_userdata";
const MOST_SCOPE: usize = 256 << 10;
const EXTRACTION: &str = "extraction.json";

/// What is remembered of an extraction.
#[derive(Serialize, Deserialize)]
struct Begun {
    started: i64,
    /// From the home directory.
    to: PathBuf,
    /// Bytes that were there before.
    before: u64,
    total: u64,
    estimated: bool,
}

/// For names of files that come from a program.
fn key(name: &str, most: usize) -> Result<&str> {
    let good = |c: char| c.is_ascii_alphanumeric() || "_-.:@".contains(c);
    if name.is_empty() || name.len() > most || name.starts_with('.') || !name.chars().all(good) {
        return Err(format!("A name has 1 to {most} letters, digits and “_ - . : @”, and does not begin with a dot."));
    }
    Ok(name)
}

/// The size on the disk, as a limit counts it.
fn used(m: &Metadata) -> u64 {
    m.blocks() * 512
}

fn now() -> i64 {
    seconds(Ok(SystemTime::now()))
}

/// An ending of file names, with its dot. Apache takes it with and without one.
fn ending(text: &str) -> Result<String> {
    let bare = text.trim().trim_start_matches('.');
    let good = |c: char| c.is_ascii_alphanumeric() || "_-+.".contains(c);
    if bare.is_empty() || bare.len() > 30 || !bare.chars().all(good) {
        return Err("The ending has 1 to 30 letters, digits and “_ - + .”, such as .txt.".into());
    }
    Ok(format!(".{}", bare.to_ascii_lowercase()))
}

fn media_type(text: &str) -> Result<&str> {
    let good = |c: char| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c);
    let part = |p: &str| !p.is_empty() && p.len() <= 64 && p.chars().all(good);
    match text.split_once('/') {
        Some((a, b)) if part(a) && part(b) => Ok(text),
        _ => Err("The type must look like “text/plain”.".into()),
    }
}

/// Lines that only say what the web server compresses.
fn compresses(d: &Directive) -> bool {
    d.name == "addoutputfilterbytype" && d.values.first().is_some_and(|v| v.eq_ignore_ascii_case("DEFLATE"))
}

fn types_of(all: &[Directive]) -> impl Iterator<Item = FileType> {
    let rows = all.iter().filter(|d| d.name == "addtype" && !d.values.is_empty());
    rows.flat_map(|d| {
        let value = &d.values[0];
        d.values[1..]
            .iter()
            .map(|e| FileType { ending: format!(".{}", e.trim_start_matches('.')), value: value.clone() })
    })
}

impl Home {
    pub(crate) fn tool(&self, work: Tool) -> Result<Answer> {
        match work {
            Tool::Sizes { path } => self.sizes(&path),
            Tool::TrashSize => self.trash_size().map(Answer::Trash),
            Tool::DeleteForGood { path } => self.delete_for_good(&path).map(Answer::Yes),
            // Documented: also for a folder that does not exist or cannot be read.
            Tool::IsEmpty { dir, files_only } => {
                let entries = self.folder(&dir).ok().and_then(|d| fs::read_dir(self.at(&d)).ok());
                let counts = |e: &fs::DirEntry| !files_only || !e.file_type().is_ok_and(|t| t.is_dir());
                Ok(Answer::Yes(!entries.into_iter().flatten().flatten().any(|e| counts(&e))))
            }
            Tool::BeginExtraction { archive, to } => self.begin_extraction(&archive, &to),
            Tool::Extraction => {
                let Some(begun) = self.begun()? else { return Ok(Answer::Extraction(None)) };
                let there = measure(&self.at(&Spot(begun.to))).map_or(0, |(bytes, _)| bytes);
                Ok(Answer::Extraction(Some(Extraction {
                    started: begun.started,
                    done: there.saturating_sub(begun.before),
                    total: begun.total,
                    estimated: begun.estimated,
                })))
            }
            Tool::EndExtraction => {
                let _ = fs::remove_file(self.own()?.join(EXTRACTION));
                Ok(Answer::Done)
            }
            Tool::ImageSize { file } => {
                let (width, height) = self.image_size(&file)?;
                Ok(Answer::Image { width, height })
            }
            Tool::ConvertImage { file, kind } => self.convert(&file, &kind).map(Answer::Path),
            Tool::ResizeImage { file, width, height, keep_as } => {
                self.resize(&file, width, height, keep_as.as_deref()).map(Answer::Path)
            }
            Tool::Thumbnails { dir, width, height } => self.thumbnails(&dir, width, height).map(Answer::Thumbnails),
            Tool::Values { names } => self.values(names).map(Answer::Values),
            Tool::SetValues { values } => {
                for (name, value) in &values {
                    key(name, MOST_KEY)?;
                    if value.len() > MOST_VALUE {
                        return Err(format!("The value of “{name}” has more than {MOST_VALUE} bytes."));
                    }
                }
                let dir = self.private_folder(VALUES)?;
                for (name, value) in &values {
                    let spot = Spot(dir.0.join(name));
                    self.put(&spot, 0o600, |f| f.write_all(value.as_bytes()).map_err(|e| self.problem(&spot, &e)))?;
                }
                Ok(Answer::Values(values))
            }
            Tool::Scope { scope } => self.scope(key(&scope, MOST_KEY)?).map(Answer::Values),
            Tool::SetScope { scope, values } => {
                key(&scope, MOST_KEY)?;
                let dir = self.private_folder(SCOPES)?;
                // Two changes at once would lose one, so the second waits.
                let lock = File::open(self.at(&dir)).map_err(|e| self.problem(&dir, &e))?;
                lock.lock().map_err(|e| self.problem(&dir, &e))?;
                let mut all = self.scope(&scope)?;
                all.extend(values);
                let text = serde_json::to_vec(&all).map_err(|e| e.to_string())?;
                if text.len() > MOST_SCOPE {
                    return Err(format!("The values of “{scope}” would have more than {} KB.", MOST_SCOPE >> 10));
                }
                let spot = Spot(dir.0.join(format!("{scope}.json")));
                self.put(&spot, 0o600, |f| f.write_all(&text).map_err(|e| self.problem(&spot, &e)))?;
                Ok(Answer::Values(all))
            }
            Tool::MysqlUser => Ok(Answer::Name(self.mysql_user())),
            Tool::Types { dirs } => {
                let mut all: Vec<FileType> = Vec::new();
                for dir in &dirs {
                    // A website whose folder is gone has nothing to say.
                    let Ok(folder) = self.folder(dir) else { continue };
                    for t in types_of(&self.htaccess(&folder)?.1) {
                        if !all.contains(&t) {
                            all.push(t);
                        }
                    }
                }
                all.sort_by(|a, b| a.ending.cmp(&b.ending));
                Ok(Answer::Types(all))
            }
            Tool::AddType { dirs, ending: text, value } => {
                let (ending, value) = (ending(&text)?, media_type(&value)?);
                self.change_types(&dirs, |t| t.ending == ending, Some(&format!("AddType {value} {ending}\n")))
            }
            Tool::RemoveType { dirs, value } => self.change_types(&dirs, |t| t.value == value, None),
            Tool::Compressed { dir } => {
                let (_, all) = self.htaccess(&self.folder(&dir)?)?;
                let types = all.iter().filter(|d| compresses(d)).flat_map(|d| d.values[1..].iter().cloned());
                Ok(Answer::Compressed(types.collect()))
            }
            Tool::SetCompressed { dir, types } => {
                if types.len() > 100 {
                    return Err("Name at most 100 types.".into());
                }
                for t in &types {
                    media_type(t)?;
                }
                let (file, all) = self.htaccess(&self.folder(&dir)?)?;
                let mut text = without(&all, compresses);
                if !types.is_empty() {
                    text += &format!(
                        "AddOutputFilterByType DEFLATE {}\n",
                        types.iter().map(|t| quoted(t)).collect::<Vec<_>>().join(" ")
                    );
                }
                self.write_text(&file, &text)?;
                Ok(Answer::Compressed(types))
            }
        }
    }

    // ---- sizes ----

    /// Everything in a folder. Files with several names count once.
    fn sum(&self, dir: &Path, seen: &mut HashSet<u64>) -> io::Result<Inside> {
        let mut sum = Inside { all: 0, mine: 0, folders: 0 };
        let mut open = vec![(dir.to_owned(), true)];
        while let Some((dir, first)) = open.pop() {
            let entries = match fs::read_dir(&dir) {
                Err(e) if first => return Err(e),
                entries => entries.into_iter().flatten().flatten(),
            };
            for entry in entries {
                let Ok(m) = entry.metadata() else { continue };
                if m.is_dir() {
                    sum.folders += first as u64;
                    open.push((entry.path(), false));
                } else if m.nlink() > 1 && !seen.insert(m.ino()) {
                    continue;
                }
                sum.all += used(&m);
                sum.mine += if m.uid() == self.uid { used(&m) } else { 0 };
            }
        }
        Ok(sum)
    }

    fn sizes(&self, path: &str) -> Result<Answer> {
        // As documented: without “..”, and an absolute path is the home.
        let path = if path.starts_with('/') { String::new() } else { path.replace("..", "") };
        let spot = self.folder(&path)?;
        let owner = |m: &Metadata| self.users.get(&m.uid()).cloned().unwrap_or_else(|| m.uid().to_string());
        let m = fs::symlink_metadata(self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
        let mut folder = FolderSize { name: self.show(&spot), owner: owner(&m), own: used(&m), inside: None };
        let mut inside = Vec::new();
        let mut seen = HashSet::new();
        let Ok(entries) = fs::read_dir(self.at(&spot)) else {
            return Ok(Answer::Sizes { folder, inside });
        };
        let mut sum = Inside { all: 0, mine: 0, folders: 0 };
        for entry in entries.flatten() {
            let Ok(m) = entry.metadata() else { continue };
            let mine = |bytes: u64| if m.uid() == self.uid { bytes } else { 0 };
            if !m.is_dir() {
                if m.nlink() == 1 || seen.insert(m.ino()) {
                    sum.all += used(&m);
                    sum.mine += mine(used(&m));
                }
                continue;
            }
            let found = self.sum(&entry.path(), &mut seen).ok();
            sum.all += used(&m) + found.map_or(0, |i| i.all);
            sum.mine += mine(used(&m)) + found.map_or(0, |i| i.mine);
            sum.folders += 1;
            let name = entry.file_name().to_string_lossy().into_owned();
            inside.push(FolderSize { name, owner: owner(&m), own: used(&m), inside: found });
        }
        folder.inside = Some(sum);
        inside.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Answer::Sizes { folder, inside })
    }

    // ---- extraction ----

    fn begun(&self) -> Result<Option<Begun>> {
        match open_file(&self.own()?.join(EXTRACTION)) {
            Ok((file, _)) => Ok(serde_json::from_reader(file.take(64 << 10)).ok()),
            Err(_) => Ok(None),
        }
    }

    fn begin_extraction(&self, archive: &str, to: &str) -> Result<Answer> {
        let spot = self.find(archive, Last::Follow, Outside::Refuse)?;
        let to = self.find(to, Last::Follow, Outside::Refuse)?;
        let (total, estimated) = archive::unpacked_size(&self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
        let before = measure(&self.at(&to)).map_or(0, |(bytes, _)| bytes);
        let begun = Begun { started: now(), to: to.0, before, total, estimated };
        let text = serde_json::to_vec(&begun).map_err(|e| e.to_string())?;
        self.own()?;
        let marker = Spot(Path::new(OWN).join(EXTRACTION));
        self.put(&marker, 0o600, |f| f.write_all(&text).map_err(|e| self.problem(&marker, &e)))?;
        Ok(Answer::Done)
    }

    // ---- stored values ----

    /// A folder for the panel's data, which only the customer can open.
    fn private_folder(&self, path: &str) -> Result<Spot> {
        let spot = self.find(path, Last::Follow, Outside::Under)?;
        let made = fs::DirBuilder::new().recursive(true).mode(0o700).create(self.at(&spot));
        made.map_err(|e| self.problem(&spot, &e))?;
        Ok(spot)
    }

    /// Without those that nobody stored.
    fn values(&self, names: Vec<String>) -> Result<BTreeMap<String, String>> {
        let dir = self.find(VALUES, Last::Follow, Outside::Under)?;
        let mut all = BTreeMap::new();
        for name in names {
            let spot = Spot(dir.0.join(key(&name, MOST_KEY)?));
            if let Ok((_, value)) = self.head(&spot, MOST_VALUE as u64) {
                all.insert(name, String::from_utf8_lossy(&value).into_owned());
            }
        }
        Ok(all)
    }

    fn scope(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let dir = self.find(SCOPES, Last::Follow, Outside::Under)?;
        let spot = Spot(dir.0.join(format!("{name}.json")));
        if fs::symlink_metadata(self.at(&spot)).is_err() {
            return Ok(BTreeMap::new());
        }
        let (_, text) = self.head(&spot, MOST_SCOPE as u64 + 1)?;
        serde_json::from_slice(&text).map_err(|_| format!("“{}” is damaged.", self.show(&spot)))
    }

    /// The `user` in the section `[client]` of `~/.my.cnf`. Never the password beside it.
    fn mysql_user(&self) -> Option<String> {
        let (_, text) = self.head(&self.find(".my.cnf", Last::Follow, Outside::Under).ok()?, 64 << 10).ok()?;
        let text = String::from_utf8_lossy(&text);
        let (mut client, mut user) = (false, None);
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                client = line == "[client]";
            } else if client
                && let Some((name, value)) = line.split_once('=')
                && name.trim() == "user"
            {
                user = Some(value.trim().trim_matches(['"', '\'']).to_owned());
            }
        }
        user.filter(|u| !u.is_empty())
    }

    // ---- types of files ----

    /// Takes types away in every folder, and adds a line. A folder inside of another one gets the
    /// line too, because its own `.htaccess` may say something else.
    fn change_types(&self, dirs: &[String], gone: impl Fn(&FileType) -> bool, new: Option<&str>) -> Result<Answer> {
        let mut changed = false;
        for dir in dirs {
            let Ok(folder) = self.folder(dir) else { continue };
            let (file, mut all) = self.htaccess(&folder)?;
            let hit = types_of(&all).any(|t| gone(&t));
            if !hit && new.is_none() {
                continue;
            }
            for d in all.iter_mut().filter(|d| d.name == "addtype" && !d.values.is_empty()) {
                let one = std::slice::from_ref(d);
                if !types_of(one).any(|t| gone(&t)) {
                    continue;
                }
                let left: Vec<String> = types_of(one).filter(|t| !gone(t)).map(|t| t.ending).collect();
                d.text = match left.is_empty() {
                    true => String::new(),
                    false => format!("AddType {} {}\n", quoted(&d.values[0]), left.join(" ")),
                };
            }
            let text = without(&all, |_| false) + new.unwrap_or_default();
            self.write_text(&file, &text)?;
            changed = true;
        }
        Ok(Answer::Yes(changed))
    }
}
