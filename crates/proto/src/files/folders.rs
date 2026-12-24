//! What a website's folder asks of its visitors, and what it shows them. Both are in its `.htaccess`.

use crate::Secret;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    Look {
        dir: String,
    },
    /// Also the home, the folder above, and those in it.
    LookAround {
        dir: String,
    },
    /// Asks for a password from now on, with this name. Nothing opens the folder.
    Protect {
        dir: String,
        name: Option<String>,
    },
    Users {
        dir: String,
    },
    /// A user who exists gets the new password.
    AddUser {
        dir: String,
        user: String,
        password: Secret,
    },
    DeleteUser {
        dir: String,
        user: String,
    },
    /// Makes the user's password useless until there is a new one.
    CloseUser {
        dir: String,
        user: String,
    },
    /// The users whose password is closed.
    ClosedUsers {
        dir: String,
    },
    /// Sends these users to another address until a time. Without users, nobody any more.
    TurnAway {
        dir: String,
        users: Vec<String>,
        to: String,
        until: i64,
    },
    List {
        dir: String,
        index: Index,
    },
}

/// What visitors see in a folder without a start page.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Index {
    /// What the folder above says.
    Inherit,
    Off,
    /// Names only.
    Plain,
    /// With sizes and times.
    Detailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    pub path: String,
    pub protected: bool,
    pub name: String,
    pub users_file: String,
    pub index: Index,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Folder(Folder),
    Around { home: Folder, parent: Folder, current: Folder, children: Vec<Folder> },
    Users(Vec<String>),
}
