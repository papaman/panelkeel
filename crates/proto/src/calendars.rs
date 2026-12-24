//! Operations on calendars and address books, and on who may use those of others.
//!
//! `user` is a mailbox, or the account's name for its main mailbox.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PLAIN_PORT: u16 = 2079;
pub const TLS_PORT: u16 = 2080;
/// Every user has these two, and they cannot be deleted.
pub const CALENDAR: &str = "calendar";
pub const CONTACTS: &str = "addressbook";
/// The folder in the home directory that holds everything.
pub const DIR: &str = ".caldav";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Calendar,
    Tasks,
    Addressbook,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::Tasks => "tasks",
            Self::Addressbook => "addressbook",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Calendar, Self::Tasks, Self::Addressbook].into_iter().find(|k| k.name() == name)
    }
}

/// What a collection says about itself. Kept beside its entries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Properties {
    pub kind: Kind,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub color: String,
    /// Other properties that a client stored: namespace and name, then the text.
    #[serde(default)]
    pub others: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub from: String,
    /// The calendar. Without one, all of them.
    pub collection: Option<String>,
    pub to: String,
    pub read_only: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Who can have calendars, and what is shared.
    Users {
        account: String,
    },
    Share {
        account: String,
        share: Share,
        replace: bool,
    },
    Unshare {
        account: String,
        from: String,
        collection: Option<String>,
        to: String,
    },
    /// Opens the address book of the account's own user to all of its mailboxes.
    SetCommon {
        account: String,
        on: bool,
    },
    /// Work on the collections of one user.
    Work {
        account: String,
        user: String,
        act: crate::files::dav::Act,
    },
    /// What the caller, who signed in with a calendar program, may use of others.
    Mine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub login: String,
    /// Undocumented what it is made from. It stays the same.
    pub uuid: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// `Share::to` is the caller, and `common` says whether the account's address book is open.
    Mine {
        login: String,
        account: String,
        shares: Vec<Share>,
        common: bool,
    },
    Users {
        users: Vec<User>,
        shares: Vec<Share>,
        common: bool,
    },
}
