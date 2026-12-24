//! Operations on FTP accounts.

use crate::Secret;
use crate::mail::NewPassword;
use serde::{Deserialize, Serialize};

/// The owner's own login has no domain. It uses the password of the account and has no limit.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Whether the server runs, and on which port. For everyone.
    Server,
    List {
        account: String,
    },
    Add {
        account: String,
        /// `name@domain`.
        login: String,
        password: NewPassword,
        /// From the home folder.
        dir: String,
        quota_mb: u64,
    },
    Delete {
        account: String,
        login: String,
        /// Refuses if the login's folder holds something else too, because the caller wants to delete it.
        destroy: bool,
    },
    Password {
        account: String,
        login: String,
        password: Secret,
    },
    Quota {
        account: String,
        login: String,
        quota_mb: u64,
    },
    Dir {
        account: String,
        login: String,
        dir: String,
    },
    Sessions {
        account: String,
    },
    /// Whether visitors may read `public_ftp` without a password, as `anonymous@DOMAIN`.
    Visitors {
        account: String,
        /// Without it, nothing changes.
        set: Option<bool>,
    },
    /// Without a login, all sessions of the account. Returns how many ended.
    End {
        account: String,
        login: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Login {
    pub login: String,
    /// From the home folder, empty for all of it.
    pub dir: String,
    /// 0 for no limit.
    pub quota_mb: u64,
    pub main: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub pid: u32,
    pub login: String,
    pub since: i64,
    pub state: State,
    pub file: String,
    pub from: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Idle,
    Download,
    Upload,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Server {
        running: bool,
        port: u16,
    },
    /// The account's own login first.
    Logins(Vec<Login>),
    Sessions(Vec<Session>),
    Ended(usize),
    Visitors(bool),
}
