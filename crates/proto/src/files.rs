//! Work on the files of one account. The broker checks the caller and the
//! account; a program that runs as the account's own user does the work.
//!
//! Paths are what the customer typed: absolute, or from the home directory.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The largest file that is sent as a whole, for the editor.
pub const MOST_CONTENT: u64 = 10 << 20;

pub mod dav;
pub mod folders;
pub mod keys;
pub mod tools;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Op {
    pub account: String,
    pub work: Work,
}

/// What a file holds. Never printed, because it may be a password or a key.
#[derive(Clone, PartialEq)]
pub struct Content(pub Vec<u8>);

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{} bytes]", self.0.len())
    }
}

impl Serialize for Content {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        use base64::Engine;
        to.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.0))
    }
}

impl<'a> Deserialize<'a> for Content {
    fn deserialize<D: Deserializer<'a>>(from: D) -> Result<Self, D::Error> {
        use base64::Engine;
        let text = String::deserialize(from)?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Archive {
    Zip,
    Tar,
    TarGz,
    TarBz2,
    Gz,
    Bz2,
}

/// What to do with a file that has a virus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cure {
    CleanseMailbox,
    Delete,
    Quarantine,
    Ignore,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Work {
    /// `leaves` also looks into every folder for others.
    List {
        dir: String,
        leaves: bool,
    },
    Info {
        path: String,
        leaves: bool,
    },
    /// Names that begin with `path`, or everything in the folder `path`.
    Complete {
        path: String,
        all: bool,
    },
    /// The path without links, `.` and `..`.
    Resolve {
        path: String,
    },
    Read {
        dir: String,
        file: String,
    },
    /// What a file is, its text or the list of an archive, and how to show it.
    View {
        dir: String,
        file: String,
    },
    /// The first bytes of a file.
    Look {
        dir: String,
        file: String,
    },
    Search {
        dir: String,
        pattern: String,
        deep: bool,
    },
    MakeDir {
        dir: String,
        name: String,
        mode: Option<u32>,
    },
    MakeFile {
        dir: String,
        name: String,
        mode: Option<u32>,
        content: Content,
    },
    Save {
        dir: String,
        file: String,
        content: Content,
    },
    Copy {
        from: String,
        to: String,
    },
    /// `same_dir` only changes the name.
    Move {
        from: String,
        to: String,
        same_dir: bool,
    },
    Link {
        target: String,
        path: String,
    },
    Delete {
        path: String,
    },
    Trash {
        path: String,
    },
    Restore {
        path: String,
    },
    DeleteTrashed {
        path: String,
    },
    /// Keeps what is younger than this many days.
    EmptyTrash {
        older_than: u32,
    },
    Permissions {
        path: String,
        mode: u32,
    },
    Compress {
        sources: Vec<String>,
        to: String,
        kind: Archive,
    },
    /// `utf8_names` uses the names that a Zip archive marks as UTF-8.
    Extract {
        from: String,
        to: String,
        utf8_names: bool,
    },
    /// Makes a folder with those above it, unless it exists. `count` writes its size where the FTP server looks for it.
    Prepare {
        dir: String,
        count: bool,
    },
    /// The size of folders, without links. In the same order; nothing for one that cannot be opened.
    Measure {
        dirs: Vec<String>,
    },
    // For the virus scanner.
    CountFiles {
        dir: String,
    },
    /// Works for some seconds. `after` is where the last piece ended.
    Scan {
        dir: String,
        after: String,
        seconds: u32,
    },
    /// Writes what it did into the file `log` as well.
    Cure {
        files: Vec<(String, Cure)>,
        log: String,
    },
    /// The file follows on the connection, after the first answer.
    Receive,
    /// Puts a received file in its place.
    Place {
        id: String,
        dir: String,
        name: String,
        /// Without one, the mode of the file that it replaces.
        mode: Option<u32>,
        overwrite: bool,
    },
    /// The file follows on the connection, after the answer.
    Send {
        path: String,
    },
    Folder(folders::Work),
    Key(keys::Work),
    /// Only for the web disk and calendars: the broker refuses it in [`Op`].
    Dav(dav::Work),
    Tool(tools::Work),
}

impl Work {
    /// Whether a file comes or goes on the connection.
    pub fn is_transfer(&self) -> bool {
        matches!(self, Self::Receive | Self::Send { .. }) || matches!(self, Self::Dav(d) if d.act.is_transfer())
    }

    pub fn only_reads(&self) -> bool {
        matches!(
            self,
            Self::List { .. }
                | Self::Info { .. }
                | Self::Complete { .. }
                | Self::Resolve { .. }
                | Self::Read { .. }
                | Self::View { .. }
                | Self::Look { .. }
                | Self::Search { .. }
                | Self::Send { .. }
                | Self::Measure { .. }
                | Self::Folder(folders::Work::Look { .. } | folders::Work::LookAround { .. } | folders::Work::Users { .. })
                // Documented: not `Fetch`, which can return a private key.
                | Self::Key(keys::Work::List { .. })
        ) || matches!(self, Self::Tool(work) if work.only_reads())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Dir,
    Link,
    Char,
    Block,
    Fifo,
    Socket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// The folder that holds it.
    pub dir: String,
    pub kind: Kind,
    pub size: u64,
    /// What it uses on the disk, in bytes.
    pub used: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub user: String,
    pub group: String,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub mime: String,
    /// Whether the account's user can read and change it.
    pub readable: bool,
    pub writable: bool,
    /// Whether a folder holds others. Only if that was asked.
    pub has_folders: bool,
    /// Where a link points, as it is written in the link.
    pub target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Listing,
    Image,
    Text,
    Embed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Counted {
        files: u64,
        bytes: u64,
    },
    Scanned {
        files: u64,
        bytes: u64,
        /// Files that the scanner did not see: too large, or closed for their owner.
        skipped: u64,
        /// Path, and the name of the virus.
        found: Vec<(String, String)>,
        current: String,
        after: String,
        end: bool,
    },
    /// Path, what was done, and why not.
    Cured(Vec<(String, String, String)>),
    /// Bytes, and the number of files.
    Sizes(Vec<Option<(u64, u64)>>),
    /// The path that was changed or found.
    Path(String),
    Moved {
        from: String,
        to: String,
    },
    /// `cut` says that there was more than fits in an answer, and why.
    Entries {
        dir: String,
        entries: Vec<Entry>,
        cut: Option<String>,
    },
    Entry(Box<Entry>),
    Content {
        entry: Box<Entry>,
        content: Content,
    },
    View {
        entry: Box<Entry>,
        view: View,
        description: String,
        content: Option<String>,
        warning: Option<String>,
    },
    /// The name in the trash, too.
    Trashed {
        path: String,
        leaf: String,
    },
    /// The output is one name on each line.
    Archive {
        path: String,
        sources: Vec<String>,
        output: String,
    },
    Received {
        id: String,
        size: u64,
    },
    /// What was left, and why.
    Left(Vec<String>),
    Folder(Box<folders::Reply>),
    Key(keys::Reply),
    Dav(dav::Reply),
    Tool(tools::Reply),
}
