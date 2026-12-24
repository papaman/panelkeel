//! The trash: a folder in the home, and a record of where each thing was.

use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DIR: &str = ".trash";
/// The name and the form of the record are undocumented, so these are ours.
pub const RECORD: &str = ".panelkeel.json";

/// The name in the trash, and where it was.
type Items = BTreeMap<String, Item>;

#[derive(Serialize, Deserialize)]
pub(crate) struct Item {
    /// From the home directory.
    path: PathBuf,
    at: i64,
}

fn now() -> i64 {
    seconds(Ok(SystemTime::now()))
}

/// Lets the owner change every folder below, so that all of it can be deleted.
fn open_folders(dir: &Path) {
    // What fails here shows when it is deleted.
    let _ = fs::set_permissions(dir, Permissions::from_mode(0o700));
    for item in fs::read_dir(dir).into_iter().flatten().flatten() {
        if item.file_type().is_ok_and(|t| t.is_dir()) {
            open_folders(&item.path());
        }
    }
}

impl Home {
    /// Opens the trash. Two changes at once would lose a record, so the second waits.
    pub(crate) fn trash_items(&self) -> Result<(File, Items)> {
        let path = self.root.join(DIR);
        let spot = Spot(DIR.into());
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(self.problem(&spot, &e)),
            _ => {}
        }
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Err(format!("“{}” is not a folder, so there is no trash.", self.show(&spot)));
        }
        let dir = File::open(&path).map_err(|e| self.problem(&spot, &e))?;
        dir.lock().map_err(|e| self.problem(&spot, &e))?;
        let items = match open_file(&path.join(RECORD)) {
            // A damaged record must not make the trash useless.
            Ok((file, _)) => serde_json::from_reader(file.take(64 << 20)).unwrap_or_default(),
            Err(_) => Items::new(),
        };
        Ok((dir, items))
    }

    fn save_items(&self, items: &Items) -> Result<()> {
        let text = serde_json::to_vec(items).map_err(|e| e.to_string())?;
        let spot = Spot(Path::new(DIR).join(RECORD));
        self.put(&spot, 0o600, |f| f.write_all(&text).map_err(|e| self.problem(&spot, &e)))
    }

    pub(crate) fn trash(&self, path: &str) -> Result<Reply> {
        let (spot, _) = self.item(path, Outside::Under)?;
        if spot.within(DIR) {
            return Err("This is already in the trash.".into());
        }
        let (_lock, mut items) = self.trash_items()?;
        let name = spot.name();
        let free = |n: &String| fs::symlink_metadata(self.root.join(DIR).join(n)).is_err();
        let names = std::iter::once(name.clone()).chain((2..).map(|n| format!("{name}.{n}")));
        let leaf = names.into_iter().find(|n| n != RECORD && free(n)).unwrap_or(name);
        // The record first: without it, the thing could not go back.
        items.insert(leaf.clone(), Item { path: spot.0.clone(), at: now() });
        self.save_items(&items)?;
        rename_new(&self.at(&spot), &self.root.join(DIR).join(&leaf)).map_err(|e| self.problem(&spot, &e))?;
        Ok(Reply::Trashed { path: self.show(&spot), leaf })
    }

    pub(crate) fn restore(&self, path: &str) -> Result<Reply> {
        let spot = self.find(path, Last::Keep, Outside::Under)?;
        let (_lock, mut items) = self.trash_items()?;
        let leaf = if spot.within(DIR) {
            spot.0.strip_prefix(DIR).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
        } else {
            let there = |leaf: &str| fs::symlink_metadata(self.root.join(DIR).join(leaf)).is_ok();
            let copies = items.iter().filter(|(leaf, i)| i.path == spot.0 && there(leaf));
            copies.max_by_key(|(leaf, i)| (i.at, leaf.len(), *leaf)).map(|(l, _)| l.clone()).unwrap_or_default()
        };
        let Some(item) = items.get(&leaf) else {
            return Err("The trash does not know where this was. Move it out of the trash instead.".into());
        };
        // The customer can change the record, so this looks at the path again.
        let to = self.find(&format!("/{}", item.path.to_string_lossy()), Last::Keep, Outside::Under)?;
        if to.is_home() || to.within(DIR) {
            return Err("The place where this was cannot be used.".into());
        }
        let parent = to.parent();
        make_dirs(&self.at(&parent)).map_err(|e| self.problem(&parent, &e))?;
        rename_new(&self.root.join(DIR).join(&leaf), &self.at(&to)).map_err(|e| self.problem(&to, &e))?;
        items.remove(&leaf);
        self.save_items(&items)?;
        Ok(Reply::Trashed { path: self.show(&to), leaf })
    }

    /// Also what its permissions protect. False if it is gone already.
    pub(crate) fn delete_for_good(&self, path: &str) -> Result<bool> {
        let spot = self.find(path, Last::Keep, Outside::Under)?;
        let leaf = spot.0.strip_prefix(DIR).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        if leaf.is_empty() || leaf == RECORD {
            return Err("This is not something in the trash.".into());
        }
        let Ok(m) = fs::symlink_metadata(self.at(&spot)) else { return Ok(false) };
        let (_lock, mut items) = self.trash_items()?;
        if m.is_dir() {
            open_folders(&self.at(&spot));
        }
        self.remove(&spot, &m)?;
        if items.remove(&leaf).is_some() {
            self.save_items(&items)?;
        }
        Ok(true)
    }

    /// Bytes and things in the trash. Nothing if there is no trash.
    pub(crate) fn trash_size(&self) -> Result<Option<(u64, u64)>> {
        let path = self.root.join(DIR);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Ok(None);
        }
        let mut all = (0, 0);
        for item in fs::read_dir(&path).map_err(|e| self.problem(&Spot(DIR.into()), &e))?.flatten() {
            let Ok(m) = item.metadata() else { continue };
            if item.file_name() != RECORD {
                let inside = if m.is_dir() { measure(&item.path()).map_or(0, |(bytes, _)| bytes) } else { 0 };
                all = (all.0 + m.len() + inside, all.1 + 1);
            }
        }
        Ok(Some(all))
    }

    pub(crate) fn delete_trashed(&self, path: &str) -> Result<Reply> {
        let (spot, m) = self.item(path, Outside::Under)?;
        let leaf = spot.0.strip_prefix(DIR).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        if leaf.is_empty() || leaf == RECORD {
            return Err("This is not something in the trash.".into());
        }
        let (_lock, mut items) = self.trash_items()?;
        self.remove(&spot, &m)?;
        if items.remove(&leaf).is_some() {
            self.save_items(&items)?;
        }
        Ok(Reply::Trashed { path: self.show(&spot), leaf })
    }

    pub(crate) fn empty_trash(&self, older_than: u32) -> Result<Reply> {
        let (_lock, mut items) = self.trash_items()?;
        let limit = now() - i64::from(older_than) * 86400;
        let mut left = Vec::new();
        for file in fs::read_dir(self.root.join(DIR)).into_iter().flatten().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            let Ok(m) = fs::symlink_metadata(file.path()) else { continue };
            // Without a record, the last change is the move into the trash or later.
            let since = items.get(&name).map_or(m.ctime(), |i| i.at);
            if name == RECORD || older_than > 0 && since > limit {
                continue;
            }
            match self.remove(&Spot(Path::new(DIR).join(file.file_name())), &m) {
                Ok(()) => drop(items.remove(&name)),
                Err(why) => left.push(why),
            }
        }
        items.retain(|leaf, _| fs::symlink_metadata(self.root.join(DIR).join(leaf)).is_ok());
        self.save_items(&items)?;
        Ok(Reply::Left(left))
    }
}
