//! Folders with a password that notice when a visitor gives the password away.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The folders that are watched.
    List {
        account: String,
    },
    Look {
        account: String,
        dir: String,
    },
    Set {
        account: String,
        dir: String,
        rule: Rule,
    },
    Delete {
        account: String,
        dir: String,
    },
}

impl Op {
    pub fn account(&self) -> &str {
        match self {
            Self::List { account }
            | Self::Look { account, .. }
            | Self::Set { account, .. }
            | Self::Delete { account, .. } => account,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Places from which one visitor may sign in within two hours.
    pub most: u32,
    pub act: Act,
    /// Who gets a message.
    pub email: Option<String>,
}

/// What happens to a visitor who signs in from more places.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Act {
    /// Only the message.
    Tell,
    /// Two hours long, everybody with this name gets to this address instead.
    Redirect(String),
    /// The password stays closed until the visitor gets a new one.
    Close,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Folders(Vec<String>),
    Folder {
        path: String,
        protected: bool,
        rule: Option<Rule>,
        /// Visitors who signed in from too many places, and until when that counts.
        over: Vec<(String, i64)>,
        /// Visitors whose password is closed.
        closed: Vec<String>,
    },
}
