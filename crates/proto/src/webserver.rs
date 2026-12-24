//! Settings of the web server for all websites.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub enum Kind {
    Choice(&'static [&'static str]),
    /// From, to, and in steps of.
    Number(u32, u32, u32),
    /// A list as OpenSSL writes it.
    Ciphers,
}

pub struct Setting {
    /// The web server's own name for it.
    pub name: &'static str,
    pub kind: Kind,
    /// What counts without a choice, with the files of the distribution and of the panel.
    pub default: &'static str,
}

const fn setting(name: &'static str, kind: Kind, default: &'static str) -> Setting {
    Setting { name, kind, default }
}

const SWITCH: Kind = Kind::Choice(&["On", "Off"]);

/// Every setting that the panel changes. The rest of the web server's settings is left to the texts
/// that an administrator can add.
pub const SETTINGS: &[Setting] = &[
    setting("SSLProtocol", Kind::Choice(&["TLSv1.2 TLSv1.3", "TLSv1.3"]), "TLSv1.2 TLSv1.3"),
    setting(
        "SSLCipherSuite",
        Kind::Ciphers,
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
    ),
    setting("SSLUseStapling", SWITCH, "Off"),
    setting("LogLevel", Kind::Choice(&["emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"]), "warn"),
    setting("ServerTokens", Kind::Choice(&["ProductOnly", "Major", "Minor", "Minimal", "OS", "Full"]), "OS"),
    setting("ServerSignature", Kind::Choice(&["On", "Off", "Email"]), "On"),
    setting("TraceEnable", SWITCH, "Off"),
    setting("FileETag", Kind::Choice(&["None", "MTime Size", "INode MTime Size"]), "MTime Size"),
    setting("Timeout", Kind::Number(1, 3600, 1), "300"),
    setting("KeepAlive", SWITCH, "On"),
    setting("KeepAliveTimeout", Kind::Number(1, 300, 1), "5"),
    setting("MaxKeepAliveRequests", Kind::Number(0, 100_000, 1), "100"),
    setting("StartServers", Kind::Number(1, 100, 1), "2"),
    setting("MaxRequestWorkers", Kind::Number(25, 20_000, 25), "150"),
    setting("MaxConnectionsPerChild", Kind::Number(0, 1_000_000, 1), "0"),
];

/// The names that the web server looks for in a folder, best first.
pub const INDEX: [&str; 3] = ["index.php", "index.html", "index.htm"];

/// Where a text of the administrator counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// Before all other settings that the panel or the distribution adds.
    PreMain,
    PreVirtualhost,
    PostVirtualhost,
}

impl Place {
    pub const ALL: [Self; 3] = [Self::PreMain, Self::PreVirtualhost, Self::PostVirtualhost];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Every {
    Day,
    Week,
    Month,
}

/// When the logs of websites begin anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub every: Every,
    /// How many old ones stay.
    pub keep: u32,
    /// Earlier if a log is larger than this. Looked at once a day.
    pub megabytes: Option<u32>,
}

impl Default for Rotation {
    fn default() -> Self {
        Self { every: Every::Week, keep: 4, megabytes: None }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Show,
    /// Only the names that the web server looks for in a folder. For customers too.
    Index,
    /// Changes the named settings and keeps the others. `None` takes a choice back.
    Set {
        values: BTreeMap<String, Option<String>>,
    },
    SetIndex {
        names: Vec<String>,
    },
    SetRotation {
        rotation: Rotation,
    },
    /// The texts of the administrator. They can hold passwords, so no log may show them.
    Texts,
    /// An empty one takes the file away.
    SetText {
        place: Place,
        text: Secret,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    State {
        /// Only those that somebody chose.
        values: BTreeMap<String, String>,
        index: Vec<String>,
        rotation: Rotation,
    },
    Index(Vec<String>),
    Texts(BTreeMap<Place, Secret>),
    Done,
}
