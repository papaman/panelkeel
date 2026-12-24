//! Keys that a customer's programs use: for encrypted messages and files, and
//! those of servers that they reach with SSH. Programs of the customer do the
//! work, in the service for apps.

use crate::Secret;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    List {
        secret: bool,
    },
    Make {
        name: String,
        email: String,
        comment: String,
        passphrase: Secret,
        bits: u32,
        /// Nothing for a key that stays valid.
        expires: Option<i64>,
    },
    /// The passphrase is for secret keys only.
    Export {
        id: String,
        secret: bool,
        passphrase: Secret,
    },
    Import {
        key: Secret,
    },
    /// Every key with this id, with its secret half.
    Delete {
        id: String,
    },
    /// Asks a server for its keys, and compares them with the known ones.
    CheckHost {
        host: String,
        port: u16,
    },
    /// Trusts the keys that the server shows now.
    AddHost {
        host: String,
        port: u16,
        /// Whether those that were known go.
        replace: bool,
    },
    ForgetHost {
        host: String,
        port: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Key {
    pub id: String,
    pub algorithm: String,
    pub bits: u32,
    pub created: i64,
    pub expires: Option<i64>,
    pub owner: String,
}

/// What a file of known servers says about one.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Known,
    New,
    Changed,
}

/// From a process of the customer, so it is only a claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    Done,
    Keys(Vec<Key>),
    /// The text of a key, or the id of a new one.
    Text(Secret),
    /// Lines as in `~/.ssh/known_hosts`.
    Host {
        trust: Trust,
        lines: Vec<String>,
    },
}
