//! The keys in `~/.ssh`.

use crate::Secret;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    List {
        public: bool,
    },
    Fetch {
        name: String,
    },
    Delete {
        name: String,
        /// Leaves a public key in `authorized_keys`.
        keep_access: bool,
    },
    Make {
        name: String,
        bits: usize,
        comment: String,
        passphrase: Option<Secret>,
    },
    Import {
        name: Option<String>,
        key: Secret,
        passphrase: Option<Secret>,
    },
    /// Whether a public key opens the account.
    Authorize {
        name: String,
        on: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Key {
    /// The name of its file.
    pub file: String,
    pub path: String,
    pub mtime: i64,
    pub ctime: i64,
    /// For a private key: whether the public one is there too.
    pub has_public: bool,
    /// For a public key: the options in `authorized_keys`, empty without any. Nothing if it is not there.
    pub access: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Keys(Vec<Key>),
    Text(Option<Secret>),
    Deleted { path: String },
    Made { name: String, path: String, fingerprint: String },
    Done { name: String },
}
