//! Mail from unknown senders waits until they confirm that they wrote it.
//!
//! Everything about a mailbox lies in its account's home directory, and a
//! program that runs as the account works on it, for Exim and for the broker.

use serde::{Deserialize, Serialize};

/// Where Exim finds the program too.
pub const PROGRAM: &str = "panelkeel-verify";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Addresses of the account from which questions to senders go out. The first one counts.
    pub from_addresses: Vec<String>,
    pub from_name: String,
    /// How long logs and waiting messages are kept.
    pub queue_days: u32,
    /// Mail with a lower spam score does not wait.
    pub spam_score: f64,
    /// Whoever gets mail from this mailbox may answer.
    pub allow_recipients: bool,
    /// The other people in mail from an allowed sender are allowed too.
    pub allow_associates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            from_addresses: vec![],
            from_name: String::new(),
            queue_days: 14,
            // The documented default.
            spam_score: -2.5,
            allow_recipients: true,
            allow_associates: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum List {
    Allow,
    /// Deleted, and the sender is told.
    Block,
    /// Deleted without a word.
    Ignore,
}

/// What the program writes to people.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Template {
    Blacklist,
    Verify,
    VerifyReleased,
    ReturnVerify,
}

pub const TEMPLATES: [Template; 4] =
    [Template::Blacklist, Template::ReturnVerify, Template::Verify, Template::VerifyReleased];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Deliver,
    /// Everything from the sender of this message.
    DeliverAll,
    Delete,
    DeleteAll,
    /// Also all that waits from this sender.
    Blacklist,
    Whitelist,
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Work {
    Settings,
    Save(Settings),
    List(List),
    SetList(List, Vec<String>),
    /// Mail from allowed senders also goes to these addresses.
    Forwarders,
    SetForwarders(Vec<String>),
    Template(Template),
    /// `None` brings back the panel's own text.
    SetTemplate(Template, Option<String>),
    /// Of the day with this time, or of today.
    Log(Option<i64>),
    /// All, or those of the day with this time.
    Queue(Option<i64>),
    Message(String),
    Process {
        actions: Vec<Action>,
        files: Vec<String>,
    },
}

impl Work {
    pub fn only_reads(&self) -> bool {
        !matches!(
            self,
            Self::Save(_) | Self::SetList(..) | Self::SetForwarders(_) | Self::SetTemplate(..) | Self::Process { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Settings(Settings),
    Lines(Vec<String>),
    Text(String),
    Log { date: i64, path: String, lines: Vec<String> },
    Queue(Vec<Waiting>),
    Processed(Vec<Processed>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Waiting {
    pub from: String,
    pub file: String,
    pub subject: String,
    pub time: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Processed {
    /// The sender.
    pub email: String,
    pub action: Action,
    /// The files that are no longer waiting.
    pub files: Vec<String>,
    pub problem: Option<String>,
}
