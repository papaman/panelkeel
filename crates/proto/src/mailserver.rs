//! Settings of the mail server itself, and whom it keeps away.

use crate::Secret;
use crate::settings::Setting;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Options,
    /// Only the named ones change.
    SetOptions {
        values: BTreeMap<String, String>,
        /// For the server that takes the outgoing mail. Empty: removed.
        password: Option<Secret>,
    },
    /// Back to what a new server has. The blocked countries and domains stay.
    ResetOptions,
    /// Tests the configuration in use. With `repair`, the panel's part of it is written again if it is broken.
    Check {
        repair: bool,
    },
    /// Tests a complete configuration that is not in use.
    Try(String),
    /// The names of the mail server's own options and abilities.
    Abilities,
    /// The configuration in use, without passwords.
    Text,
    /// Removes what an interrupted test left behind.
    CleanUp,
    Blocks,
    /// `on` blocks, and otherwise they are allowed again.
    Block {
        what: Blocked,
        names: Vec<String>,
        on: bool,
    },
    SpamFilter,
    SetSpamFilter(SpamFilter),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocked {
    Country,
    Domain,
}

/// How the spam filter's service runs. A field without a value stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpamFilter {
    pub children: Option<u32>,
    pub connections: Option<u32>,
    /// Seconds.
    pub child_timeout: Option<u32>,
    pub tcp_timeout: Option<u32>,
}

/// What a test found: the line, if the program names one, and its message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fault {
    pub line: Option<u32>,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Options {
        options: Vec<Setting>,
        password_set: bool,
    },
    /// None: nothing is wrong.
    Checked(Option<Fault>),
    Abilities {
        /// What the program says about itself.
        version: String,
        options: Vec<String>,
    },
    Text {
        exim: String,
        dovecot: String,
    },
    Blocks {
        countries: Vec<String>,
        domains: Vec<String>,
        /// Every country that can be blocked.
        known: Vec<String>,
        /// Where the addresses of the countries are from, and of when. None: this server does not have them.
        source: Option<String>,
    },
    /// Whether anything changed.
    Updated(bool),
    SpamFilter(SpamFilter),
}
