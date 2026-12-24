//! Work for the web disk and for calendars. Every path is inside one folder,
//! which the broker chooses, and nothing leads out of it, not even a link.

use super::{Content, Entry};
use crate::calendars::Properties;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The most that `ReadAll` returns at once.
pub const MOST_READ: u64 = 20 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Work {
    /// From the home directory. Set by the broker, never by a client. Made if it is missing.
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub read_only: bool,
    /// Closes the folder for everyone else, or opens it. Never the home directory itself or `public_html`.
    #[serde(default)]
    pub private: Option<bool>,
    pub act: Act,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Act {
    /// The item, then what is in it if `children`.
    Look {
        path: String,
        children: bool,
    },
    MakeDir {
        path: String,
    },
    Delete {
        path: String,
        when: When,
    },
    Copy {
        from: String,
        to: String,
        overwrite: bool,
        /// Without what is in the folder.
        shallow: bool,
    },
    Move {
        from: String,
        to: String,
        overwrite: bool,
    },
    /// The file follows on the connection, after the first answer.
    Receive {
        path: String,
        when: When,
        most: Option<u64>,
        /// Ends the work without a file if fewer bytes arrive. Without it the file arrives in
        /// pieces, each with its length in front (`u32`, big endian), and ends with an empty one.
        size: Option<u64>,
    },
    /// The file follows on the connection, after the answer.
    Send {
        path: String,
        from: u64,
        /// The last byte, counted from 0.
        to: Option<u64>,
    },
    /// Files of a folder with their content, for calendars. Without names, all of them.
    ReadAll {
        path: String,
        names: Option<Vec<String>>,
    },
    /// Properties that only clients understand. Nothing removes one.
    Remember {
        path: String,
        set: BTreeMap<String, Option<String>>,
    },
    /// Every collection of a user, with its properties. Makes the first ones.
    Collections,
    /// Makes a collection, or changes its properties.
    Collection {
        path: String,
        properties: Properties,
        new: bool,
    },
}

/// What must be true of the present file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct When {
    /// One of these versions. `*` is any.
    pub is: Option<Vec<String>>,
    /// None of these.
    pub is_not: Option<Vec<String>>,
}

impl Act {
    pub fn only_reads(&self) -> bool {
        matches!(self, Self::Look { .. } | Self::Send { .. } | Self::ReadAll { .. } | Self::Collections)
    }

    pub fn is_transfer(&self) -> bool {
        matches!(self, Self::Receive { .. } | Self::Send { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub entry: Entry,
    /// Changes with every new content.
    pub version: String,
    /// What `Remember` stored: `{namespace}name`, then XML.
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Collection {
    pub path: String,
    pub properties: Properties,
    /// Changes when anything in it changes.
    pub version: String,
}

/// Why something was not done, in the kinds that clients know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    Missing,
    /// The folder for it does not exist.
    NoParent,
    Exists,
    Forbidden,
    ReadOnly,
    /// `When` did not fit.
    Changed,
    IsFolder,
    TooLarge,
    /// The file has fewer bytes than the first one that was asked for.
    OutOfRange,
    Full,
    /// The connection ended too early.
    Cut,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Refused(Why),
    /// `true` if something was replaced.
    Done(bool),
    Items(Vec<Item>),
    /// Before a file that is sent: the item, the first byte and the number of bytes.
    Sending {
        item: Box<Item>,
        from: u64,
        length: u64,
    },
    Stored {
        new: bool,
        version: String,
    },
    Contents {
        files: Vec<(Item, Content)>,
        cut: bool,
    },
    Collections(Vec<Collection>),
}
