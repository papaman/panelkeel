//! Smaller work in a home directory: sizes, pictures, types of files, and
//! what programs keep there for later.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Documented for stored values.
pub const MOST_KEY: usize = 128;
pub const MOST_VALUE: usize = 2048;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    /// The size of a folder, and of each folder in it.
    Sizes {
        path: String,
    },
    TrashSize,
    /// Deletes one thing in the trash, also one that its permissions protect.
    DeleteForGood {
        path: String,
    },
    IsEmpty {
        dir: String,
        files_only: bool,
    },
    /// Remembers an extraction that is about to begin, so that `Extraction` can say how far it is.
    BeginExtraction {
        archive: String,
        to: String,
    },
    Extraction,
    EndExtraction,
    ImageSize {
        file: String,
    },
    ConvertImage {
        file: String,
        kind: String,
    },
    ResizeImage {
        file: String,
        width: u32,
        height: u32,
        keep_as: Option<String>,
    },
    /// Percent of the width and of the height.
    Thumbnails {
        dir: String,
        width: u32,
        height: u32,
    },
    /// Values that screens and plugins keep, by key.
    Values {
        names: Vec<String>,
    },
    SetValues {
        values: BTreeMap<String, String>,
    },
    /// Values that belong together under a name.
    Scope {
        scope: String,
    },
    SetScope {
        scope: String,
        values: BTreeMap<String, String>,
    },
    /// Whose name the settings of the MySQL programs have.
    MysqlUser,
    /// Which types the `.htaccess` of these folders give to endings of files.
    Types {
        dirs: Vec<String>,
    },
    AddType {
        dirs: Vec<String>,
        ending: String,
        value: String,
    },
    RemoveType {
        dirs: Vec<String>,
        value: String,
    },
    /// The types of files that the web server sends compressed, as the folder's `.htaccess` says.
    Compressed {
        dir: String,
    },
    /// Without any, only what the server and the folders above say.
    SetCompressed {
        dir: String,
        types: Vec<String>,
    },
}

impl Work {
    pub fn only_reads(&self) -> bool {
        matches!(
            self,
            Self::Sizes { .. }
                | Self::TrashSize
                | Self::IsEmpty { .. }
                | Self::Extraction
                | Self::ImageSize { .. }
                | Self::Values { .. }
                | Self::Scope { .. }
                | Self::MysqlUser
                | Self::Types { .. }
                | Self::Compressed { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderSize {
    pub name: String,
    pub owner: String,
    /// Of the folder's own entry.
    pub own: u64,
    /// Everything in it. Nothing if it cannot be opened.
    pub inside: Option<Inside>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Inside {
    pub all: u64,
    /// The part that belongs to the account's user.
    pub mine: u64,
    pub folders: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extraction {
    pub started: i64,
    /// Bytes that came since the start.
    pub done: u64,
    pub total: u64,
    /// Whether `total` is only near the truth.
    pub estimated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileType {
    pub ending: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thumbnail {
    pub file: String,
    /// Why there is none.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Sizes {
        folder: FolderSize,
        inside: Vec<FolderSize>,
    },
    /// Nothing if nothing was ever thrown away.
    Trash(Option<(u64, u64)>),
    /// Whether there was something to delete, or whether it is empty.
    Yes(bool),
    Extraction(Option<Extraction>),
    Image {
        width: u32,
        height: u32,
    },
    Path(String),
    Thumbnails(Vec<Thumbnail>),
    Values(BTreeMap<String, String>),
    Name(Option<String>),
    Types(Vec<FileType>),
    Compressed(Vec<String>),
}
