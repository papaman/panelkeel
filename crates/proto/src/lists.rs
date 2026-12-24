//! Operations on mailing lists. A list is named by its address, `news@example.com`.

use crate::Secret;
use serde::{Deserialize, Serialize};

/// `account` is the account that must own the list.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Only the addresses, which is much faster.
    Names {
        account: String,
    },
    List {
        account: String,
    },
    Create {
        account: String,
        list: String,
        settings: Change,
    },
    Delete {
        account: String,
        list: String,
    },
    Change {
        account: String,
        list: String,
        settings: Change,
    },
    Members {
        account: String,
        list: String,
        role: Role,
        /// Part of an address.
        search: String,
        /// Pages start at 1.
        page: u32,
        count: u32,
    },
    AddMembers {
        account: String,
        list: String,
        role: Role,
        addresses: Vec<String>,
        how: Joining,
    },
    RemoveMember {
        account: String,
        list: String,
        role: Role,
        address: String,
    },
    SetMember {
        account: String,
        list: String,
        address: String,
        change: MemberChange,
    },
    /// Posts and people that wait for a decision.
    Waiting {
        account: String,
        list: String,
    },
    DecidePost {
        account: String,
        list: String,
        id: u64,
        decision: Decision,
    },
    DecideMember {
        account: String,
        list: String,
        token: String,
        decision: Decision,
    },
    /// The mailboxes that look after a list in webmail.
    Delegates {
        account: String,
        list: String,
    },
    ChangeDelegates {
        account: String,
        list: String,
        add: Vec<String>,
        remove: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    /// Gets the list's notices.
    Owner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Joining {
    /// At once and without a word.
    Silent,
    /// At once, with the list's welcome message.
    Welcome,
    /// Only after the person agrees by mail.
    Invite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Posts {
    Accept,
    Hold,
    Reject,
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberChange {
    /// What happens with this member's posts. None: what happens with those of all members.
    Posts(Option<Posts>),
    /// Sends mail to it again.
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Joins {
    /// After the person agrees by mail.
    Confirm,
    /// After somebody here agrees.
    Approve,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Accept,
    /// Tells the sender.
    Reject,
    Discard,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub title: String,
    pub description: String,
    pub subject_prefix: String,
    /// Whether other people may learn that the list exists.
    pub advertised: bool,
    pub joins: Joins,
    pub members_posts: Posts,
    pub others_posts: Posts,
    pub reply_to_list: bool,
    pub welcome: bool,
    /// In KB.
    pub largest_post: u64,
}

/// What is None stays as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub title: Option<String>,
    pub description: Option<String>,
    pub subject_prefix: Option<String>,
    pub advertised: Option<bool>,
    pub joins: Option<Joins>,
    pub members_posts: Option<Posts>,
    pub others_posts: Option<Posts>,
    pub reply_to_list: Option<bool>,
    pub welcome: Option<bool>,
    pub largest_post: Option<u64>,
    /// A post with the header `Approved:` and this password needs no other permission.
    pub password: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct List {
    pub address: String,
    pub members: u64,
    /// When the last post went out.
    pub last_post: Option<i64>,
    /// None: the list program does not have this list any more.
    pub settings: Option<Settings>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub address: String,
    pub posts: Option<Posts>,
    /// Its mail came back too often, so it gets none.
    pub stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Post {
    pub id: u64,
    pub sender: String,
    pub subject: String,
    pub reason: String,
    pub at: i64,
    /// The start of the message as it came.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Applicant {
    pub token: String,
    pub address: String,
    pub at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Names(Vec<String>),
    Lists(Vec<List>),
    Members {
        total: u64,
        members: Vec<Member>,
    },
    /// The addresses that were not added, and why.
    Refused(Vec<(String, String)>),
    Waiting {
        posts: Vec<Post>,
        /// There can be more posts than the answer has.
        total: u64,
        applicants: Vec<Applicant>,
    },
}

impl Op {
    pub fn account(&self) -> &str {
        match self {
            Self::Names { account }
            | Self::List { account }
            | Self::Create { account, .. }
            | Self::Delete { account, .. }
            | Self::Change { account, .. }
            | Self::Members { account, .. }
            | Self::AddMembers { account, .. }
            | Self::RemoveMember { account, .. }
            | Self::SetMember { account, .. }
            | Self::Waiting { account, .. }
            | Self::DecidePost { account, .. }
            | Self::DecideMember { account, .. }
            | Self::Delegates { account, .. }
            | Self::ChangeDelegates { account, .. } => account,
        }
    }
}
