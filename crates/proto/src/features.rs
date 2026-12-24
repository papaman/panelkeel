//! Feature lists: which tools the accounts of a package have.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Feature, then whether it is on.
pub type Settings = BTreeMap<String, bool>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Every feature that this server knows.
    Known,
    Lists,
    ReadList {
        name: String,
    },
    /// Features that are not named are off, except in the list “disabled”.
    WriteList {
        name: String,
        settings: Settings,
        write: Write,
    },
    DeleteList {
        name: String,
    },
    /// What the account has. The customer's own question.
    OfAccount {
        account: String,
    },
    /// How that comes about. An administrator's question.
    Explain {
        user: String,
    },
    /// None takes the account's own setting away.
    SetOverrides {
        user: String,
        settings: BTreeMap<String, Option<bool>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Write {
    /// Only if there is no such list.
    New,
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Feature {
    pub id: String,
    pub name: String,
    pub plugin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Explained {
    pub list: String,
    pub in_list: bool,
    /// The account's own setting.
    pub own: Option<bool>,
    /// The result.
    pub on: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Known(Vec<Feature>),
    Names(Vec<String>),
    /// The list's complete name and settings.
    List {
        name: String,
        settings: Settings,
    },
    Settings(Settings),
    Explained(BTreeMap<String, Explained>),
}
