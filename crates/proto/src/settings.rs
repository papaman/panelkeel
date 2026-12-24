//! Settings of the whole server, with the names that other tools know.

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Every setting that something here reads.
    List,
    Get {
        module: Module,
        key: String,
    },
    Set {
        module: Module,
        key: String,
        value: String,
    },
    /// What the panel's web server follows. Anybody may know it.
    ForWeb,
    /// Limits for new packages of those who may not make unlimited ones.
    ForPackages,
    /// Takes over what a saved configuration holds, all of it or nothing. Other settings stay.
    Restore {
        module: Module,
        from: Saved,
    },
    /// The same with the settings of another server.
    Take(crate::nodes::Sent),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Saved {
    /// A file on this server.
    File(String),
    Text(String),
}

/// The groups that `get_tweaksetting` documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    Apache,
    Basic,
    Mail,
    Main,
}

impl Module {
    pub const ALL: [Self; 4] = [Self::Apache, Self::Basic, Self::Mail, Self::Main];

    pub fn name(self) -> &'static str {
        match self {
            Self::Apache => "Apache",
            Self::Basic => "Basic",
            Self::Mail => "Mail",
            Self::Main => "Main",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// `1` or `0`.
    Flag,
    Number {
        least: u64,
        most: u64,
    },
    /// Up to two digits after the point.
    Decimal {
        least: f64,
        most: f64,
    },
    Choice(Vec<String>),
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Setting {
    pub module: Module,
    pub key: String,
    /// The part of the panel that reads it.
    pub part: String,
    pub kind: Kind,
    pub default: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForWeb {
    /// Whether browsers may offer to fill in the sign-in page.
    pub autocomplete: bool,
    /// Where people go after they signed out. Empty for the sign-in page.
    pub after_sign_out: String,
    /// The largest upload in MB.
    pub upload_mb: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Settings(Vec<Setting>),
    Setting(Setting),
    ForWeb(ForWeb),
    /// All in MB.
    ForPackages {
        quota: u64,
        bandwidth: u64,
        mailbox: u64,
    },
    Restored {
        changed: Vec<String>,
        /// Nothing here reads them.
        unknown: Vec<String>,
    },
}
