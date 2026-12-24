//! What a customer decides about their account for themselves: where messages
//! go, which ones, and the language. And what the panel tells them about it.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The languages of the screens: name in the interface, its own name, English name.
pub const LANGUAGES: &[(&str, &str, &str)] = &[("en", "English", "English")];

/// As many as the documented facts about an account have room for.
pub const MOST_ADDRESSES: usize = 2;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The addresses for messages to the customer.
    Contacts {
        account: String,
    },
    /// Needs the account's password. `old` must be the addresses until now, so that two changes at once show.
    SetContacts {
        account: String,
        password: Secret,
        old: Vec<String>,
        new: Vec<String>,
    },
    /// Which messages the customer wants.
    Notices {
        account: String,
    },
    SetNotices {
        account: String,
        changes: BTreeMap<String, bool>,
    },
    /// From where the customer signed in last.
    LastSignIn {
        account: String,
    },
    SetLanguage {
        account: String,
        language: String,
    },
    News {
        account: String,
        kind: NewsKind,
    },
    /// A number for addresses of files, so that browsers fetch them again after a change.
    CacheId {
        account: String,
        renew: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewsKind {
    /// From the administrator, for everyone.
    Everyone,
    /// From the administrator, for the customers of resellers.
    OfResellers,
    /// From the owner of the account.
    Owner,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notice {
    pub name: String,
    pub about: String,
    pub on: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Contacts(Vec<String>),
    /// `problem` says why no message can go out now, if that is so.
    Notices {
        all: Vec<Notice>,
        problem: Option<String>,
    },
    Address(Option<IpAddr>),
    /// HTML, as its author wrote it. Nothing if there is no such news.
    News(Option<String>),
    CacheId(u32),
}
