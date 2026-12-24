//! What the broker and the program that makes unknown mail servers wait share.
//! Exim asks the same socket with one line of text, see `crates/greylist`.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/panelkeel-greylist.sock";
/// Written by the broker. The program reads it again when it changes.
pub const SETTINGS: &str = "/etc/panelkeel/greylist.json";

/// Times in minutes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Times {
    /// How long a new triplet has to wait.
    pub initial: u32,
    /// Until when it must have come back. After that it is new again.
    pub must_try: u32,
    /// How long it is remembered.
    pub remember: u32,
    /// How often old ones are removed.
    pub purge: u32,
}

impl Default for Times {
    fn default() -> Self {
        // The documented defaults.
        Self { initial: 5, must_try: 240, remember: 4320, purge: 60 }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub times: Times,
    /// Mail servers that never wait.
    pub trusted: Vec<IpNet>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Question {
    /// The newest entries, at most this many.
    Entries(usize),
}

/// One triplet. Times are seconds since 1970.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    pub ip: String,
    pub from: String,
    pub to: String,
    pub created: i64,
    pub blocked_until: i64,
    pub retry_until: i64,
    pub expires: i64,
    pub deferred: u64,
    pub accepted: u64,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Entries {
    pub total: usize,
    pub entries: Vec<Entry>,
}
