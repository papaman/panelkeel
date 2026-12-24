//! Other servers with this panel: those that work for this one, and those
//! that get the same settings.

use crate::Secret;
use crate::mail;
use crate::settings::Module;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How to sign in to another server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub user: String,
    pub token: Secret,
    /// Whether a certificate that no authority vouches for is accepted. The key that
    /// the server shows now is then the only one that is accepted later.
    pub any_certificate: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Changes {
    pub host: Option<String>,
    pub user: Option<String>,
    pub token: Option<Secret>,
    pub any_certificate: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// What this server says about itself to another one.
    Describe,
    /// Asks a server that is not linked.
    Look(Target),
    Link {
        alias: String,
        target: Target,
    },
    Change {
        alias: String,
        changes: Changes,
    },
    Unlink {
        alias: String,
        /// The token on the other server ends after a day.
        expire: bool,
    },
    List,
    Get {
        alias: String,
    },
    /// Servers that get this one's settings.
    Members,
    AddMember {
        name: String,
        user: String,
        key: Secret,
        /// Of a server that no authority vouches for.
        fingerprint: Option<String>,
    },
    ChangeMember {
        name: String,
        user: Option<String>,
        key: Option<Secret>,
        fingerprint: Option<String>,
    },
    RemoveMember {
        name: String,
    },
    /// Sends the settings to one member, or to all.
    Push {
        name: Option<String>,
    },
    // Accounts here with their mail on a linked server.
    /// Moves an account's mail to a linked server. Without one, to where the account's reseller has its own, if anywhere.
    Distribute {
        account: String,
        alias: Option<String>,
    },
    /// Brings an account's mail back.
    Return {
        account: String,
    },
    /// Forgets the linked server for these accounts. Their messages there are lost to this server.
    Abandon {
        alias: String,
        accounts: Vec<String>,
    },
    Distributed,
    // What a server asks the one that keeps mail for it.
    /// Accounts of other servers whose mail is here.
    Kept,
    /// Takes over the settings of an account.
    Keep {
        from: Parent,
        /// Undocumented form, read by the broker alone. It holds hashes of passwords.
        record: Secret,
        new: bool,
    },
    /// An operation on the account's mail that needs the messages themselves.
    Ask {
        from: Parent,
        account: String,
        op: Box<mail::Op>,
    },
    /// Forgets the account and its mail. One that is not here is no error.
    Drop {
        from: Parent,
        account: String,
    },
    /// The answer comes with the end of a pipe for the account's mail folder.
    Stream {
        from: Parent,
        account: String,
        /// Chosen by the caller, for the receipt.
        id: String,
        direction: Direction,
    },
    Receipt {
        from: Parent,
        id: String,
    },
}

/// A server that has its accounts' mail here, as it names itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Parent {
    pub id: String,
    pub host: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// To the server that keeps the mail.
    There,
    Back,
}

/// How the mail folder went through.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Receipt {
    pub ended: bool,
    pub problem: String,
    pub bytes: u64,
    pub sha256: String,
    /// Files that changed while a mailbox in use was read.
    pub left_out: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Its mail is on its way to the other server. Until it is there, everything counts here.
    Going,
    #[default]
    There,
    /// On its way back. Until it is here, everything counts there.
    Coming,
    /// It could not go, and stays here. Only in answers.
    Failed,
}

/// An account here with its mail on a linked server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Distributed {
    pub account: String,
    pub alias: String,
    pub stage: Stage,
    /// Why the other server does not have the latest settings.
    pub problem: String,
}

/// An account of another server with its mail here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kept {
    pub account: String,
    pub domain: String,
    pub host: String,
}

/// What a server says about itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct About {
    /// The same in every answer of one server, and says nothing else about it.
    pub id: String,
    /// Of the panel.
    pub version: String,
    /// The compatibility level that `version` answers.
    pub level: String,
    /// The code of its profile.
    pub profile: String,
    pub services: Vec<String>,
    /// Settings by module that matter to a server that uses this one.
    pub settings: BTreeMap<String, BTreeMap<String, i64>>,
    /// Whether it can keep the mail of accounts.
    pub mail: bool,
    /// What its mail server shows. Public.
    pub certificate: String,
    /// Servers that work for this one.
    pub links: Vec<Node>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub alias: String,
    pub host: String,
    pub user: String,
    /// Whether an authority vouches for its certificate.
    pub verified: bool,
    pub last_check: i64,
    /// Why the last question got no answer.
    pub problem: String,
    pub version: String,
    pub services: Vec<String>,
    pub settings: BTreeMap<String, BTreeMap<String, i64>>,
    pub mail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub user: String,
    /// Tells two keys apart without showing either.
    pub signature: String,
}

/// What became of the settings at one member.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pushed {
    pub name: String,
    pub problem: String,
    pub changed: Vec<String>,
    /// Settings that the other server did not take.
    pub unknown: Vec<String>,
}

/// Settings on their way to another server.
pub type Sent = Vec<(Module, String, String)>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    About(Box<About>),
    Looked {
        about: Box<About>,
        verified: bool,
    },
    Node(Box<Node>),
    Nodes(Vec<Node>),
    Member(Member),
    Members(Vec<Member>),
    Pushed(Vec<Pushed>),
    /// The work takes longer. It goes on.
    Working,
    Distributed(Vec<Distributed>),
    Kept(Vec<Kept>),
    Mail(Box<mail::Reply>),
    /// Open the file that comes with this.
    Stream,
    Receipt(Receipt),
}
