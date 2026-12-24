//! Moving accounts here from another server that runs this panel.
//!
//! The server that gets the accounts does the work. It signs in to the other
//! one over the same ports as everybody else, and reads. Only [`Op::Overview`],
//! [`Op::Send`], [`Op::Sent`] and [`Op::Readdress`] are answered by the other one.

use crate::backup::{Finding, Skip};
use crate::{Limits, Secret, features, resellers::Reseller};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Version of what two servers tell each other.
pub const FORMAT: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Asks another server for its certificate, before it is told anything.
    Identify {
        host: String,
        port: u16,
    },
    /// Connects to the other server and signs in. Waits for the result.
    Create(Box<New>),
    /// Only signs in, and keeps nothing.
    Try(Box<New>),
    /// Reads anew what the other server has. Waits for the result.
    Analyze {
        id: String,
    },
    /// Gives a session its login again. It is only kept in memory, and not for long.
    SignIn {
        id: String,
        login: Login,
    },
    Enqueue {
        id: String,
        item: What,
    },
    /// Also goes on after a pause.
    Start {
        id: String,
    },
    /// What is being moved is finished first.
    Pause {
        id: String,
    },
    Abort {
        id: String,
    },
    /// Without a number, all of them.
    Sessions {
        id: Option<String>,
    },
    /// What the other server has, as it was read last.
    Remote {
        id: String,
    },
    /// Without the number of an item, the log of the session.
    Log {
        id: String,
        item: Option<usize>,
    },
    /// Changes the addresses in the DNS zones at the other server to this one, or back.
    Switch {
        id: String,
        user: String,
        back: bool,
    },
    /// Removes an account that this session made here. The one at the other server stays.
    Undo {
        id: String,
        user: String,
    },
    /// The mark by which another server knows this one.
    Fingerprint,
    /// Whether an account that comes here can have this name.
    Name {
        user: String,
    },

    // ---- answered by the server that has the accounts ----
    Overview,
    /// The answer comes with an open pipe: the archive. `id` is chosen by the caller.
    Send {
        account: String,
        id: String,
        skip: Skip,
    },
    /// What became of an archive that was sent.
    Sent {
        account: String,
        id: String,
    },
    /// In the zones of one account.
    Readdress {
        account: String,
        from: Ipv4Addr,
        to: Ipv4Addr,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct New {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    /// Empty for accounts that sign in themselves.
    pub user: String,
    pub login: Login,
    /// The server's public key, if its certificate is not from a known authority.
    pub fingerprint: Option<String>,
    /// How many accounts are moved at once.
    pub threads: u32,
    /// The archives decide about limits, owners and shells. Otherwise this server does.
    pub trusted: bool,
    pub resellers: bool,
    /// An account with faults stays here instead of being removed.
    pub keep_incomplete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An administrator of the other server signs in.
    Server,
    /// The accounts sign in, with one password for all of them.
    Accounts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    Password(Secret),
    Token(Secret),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    FeatureList { name: String },
    Package { name: String },
    Account(Account),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub user: String,
    /// Its name here.
    pub local: String,
    pub skip: Skip,
    pub reseller: bool,
    /// Changes the addresses at the other server once the account is here and checked.
    pub switch: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Pending,
    Running,
    Paused,
    Completed,
    Aborted,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Pending,
    Fetching,
    Restoring,
    Checking,
    Done,
    Failed,
    Aborted,
    /// It was here, and was removed again on request.
    Undone,
}

impl Step {
    pub fn is_running(self) -> bool {
        matches!(self, Self::Fetching | Self::Restoring | Self::Checking)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The accepted public key. Empty: a known authority vouches for the server.
    pub fingerprint: String,
    pub stage: Stage,
    pub created: i64,
    pub started: i64,
    pub finished: i64,
    pub threads: u32,
    pub trusted: bool,
    pub resellers: bool,
    pub keep_incomplete: bool,
    /// Whether the login is still known.
    #[serde(default)]
    pub signed_in: bool,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub what: What,
    pub step: Step,
    pub started: i64,
    pub finished: i64,
    pub bytes: u64,
    /// An estimate.
    pub expected: u64,
    pub findings: Vec<Finding>,
    /// What the check at the end compared.
    #[serde(default)]
    pub checked: Vec<String>,
    pub problem: String,
    /// The user number of the account that was made for this item. No other one ever gets it.
    pub uid: Option<u32>,
    /// The addresses at the other server and here, once the zones there name this one.
    pub switched: Option<(Ipv4Addr, Ipv4Addr)>,
}

/// What a server has that can be moved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Overview {
    pub format: u32,
    pub version: String,
    pub hostname: String,
    pub accounts: Vec<Offered>,
    pub packages: BTreeMap<String, Limits>,
    pub feature_lists: BTreeMap<String, features::Settings>,
    pub resellers: Vec<Reseller>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Offered {
    pub user: String,
    pub domain: String,
    pub owner: String,
    pub package: String,
    pub ip: String,
    pub suspended: bool,
    pub disk_used_mb: u64,
    pub databases: u64,
}

/// How an archive ended. A pipe alone cannot say whether it is complete.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Receipt {
    /// Not set while it is still being sent.
    pub ended: bool,
    /// Why it broke off.
    pub problem: String,
    pub bytes: u64,
    pub sha256: String,
    /// Files that could not be read.
    pub left_out: Vec<String>,
    /// Databases without their content.
    pub databases: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// A known authority vouches for the server, or not. Its public key.
    Identity {
        trusted: bool,
        fingerprint: String,
    },
    /// Of a new session.
    Id(String),
    Sessions(Vec<Session>),
    Overview(Box<Overview>),
    Log(String),
    Fingerprint(String),
    Name {
        exists: bool,
        /// It belongs to the system, not to an account.
        reserved: bool,
        valid: bool,
    },
    /// The archive comes with the answer.
    Sending,
    Receipt(Box<Receipt>),
    /// Zone, then how many records changed.
    Readdressed(BTreeMap<String, u64>),
}
