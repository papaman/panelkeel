//! Operations on the further users of an account: subaccounts, which share one
//! password over email, FTP and web disk, and team users, who can also sign in
//! to the panel.
//!
//! `login` is a complete name, `name@domain`. A team user's domain is the
//! account's main domain.

use crate::{Secret, mail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Database,
    Email,
    Web,
}

impl Role {
    pub const ALL: [Self; 4] = [Self::Admin, Self::Database, Self::Email, Self::Web];

    pub fn name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Database => "database",
            Self::Email => "email",
            Self::Web => "web",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.name() == name)
    }
}

/// What a login can be for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Email,
    Ftp,
    Webdisk,
}

impl Service {
    pub const ALL: [Self; 3] = [Self::Email, Self::Ftp, Self::Webdisk];

    pub fn name(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Ftp => "ftp",
            Self::Webdisk => "webdisk",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// Changes to the services of a user. What is missing stays as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Services {
    pub email: Option<bool>,
    pub email_quota: Option<mail::Quota>,
    pub ftp: Option<bool>,
    pub ftp_dir: Option<String>,
    pub webdisk: Option<bool>,
    pub webdisk_dir: Option<String>,
    pub webdisk_read_only: Option<bool>,
    pub webdisk_private: Option<bool>,
    /// Needs the password in the same operation.
    pub webdisk_digest: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expiry {
    /// Takes the reason away too.
    Never,
    At(i64),
}

/// Changes to a team user. What is missing stays as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Change {
    pub contact: Option<String>,
    pub second_contact: Option<String>,
    pub roles: Option<BTreeSet<Role>>,
    pub add_roles: BTreeSet<Role>,
    pub remove_roles: BTreeSet<Role>,
    pub notes: Option<String>,
    pub locale: Option<String>,
    pub expires: Option<Expiry>,
    pub expire_reason: Option<String>,
    pub password: Option<Secret>,
    pub services: Services,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Team {
        account: String,
    },
    AddMember {
        account: String,
        /// Without the domain.
        name: String,
        /// Sends a link instead, with which the user sets a password.
        invite: bool,
        change: Box<Change>,
    },
    ChangeMember {
        account: String,
        name: String,
        change: Box<Change>,
    },
    RemoveMember {
        account: String,
        name: String,
    },
    /// Without a reason, ends a suspension or an expiry.
    SuspendMember {
        account: String,
        name: String,
        reason: Option<String>,
    },
    /// Sends a link with which the user sets a new password.
    SendLink {
        account: String,
        login: String,
    },
    /// What team users did, the newest first.
    History {
        account: String,
    },
    /// The team user who asks. Nothing for the account's own user.
    Me,
    /// What a team user may change about themselves.
    ChangeMe {
        locale: Option<String>,
        contact: Option<String>,
        second_contact: Option<String>,
    },

    /// What each role opens.
    Roles,

    /// Every subaccount and every login of a service that belongs to none.
    Users {
        account: String,
    },
    AddUser {
        account: String,
        login: String,
        password: Secret,
        real_name: String,
        alternate_email: String,
        invite: bool,
        welcome: bool,
        services: Box<Services>,
    },
    ChangeUser {
        account: String,
        login: String,
        password: Option<Secret>,
        real_name: Option<String>,
        alternate_email: Option<String>,
        services: Box<Services>,
    },
    RemoveUser {
        account: String,
        login: String,
    },
    /// Makes logins of services a part of the subaccount, which is made if there is none.
    Link {
        account: String,
        login: String,
        services: BTreeSet<Service>,
    },
    Unlink {
        account: String,
        login: String,
        service: Service,
        dismiss: bool,
    },
    /// Offers these logins no longer for linking.
    Dismiss {
        account: String,
        login: String,
        services: BTreeSet<Service>,
    },

    /// Whose link this is. For somebody who is not signed in.
    WhoseLink {
        login: String,
        code: Secret,
    },
    UseLink {
        login: String,
        code: Secret,
        password: Secret,
    },
}

impl Op {
    pub fn only_reads(&self) -> bool {
        matches!(
            self,
            Self::Team { .. }
                | Self::History { .. }
                | Self::Me
                | Self::Roles
                | Self::Users { .. }
                | Self::WhoseLink { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub login: String,
    pub contact: String,
    pub second_contact: String,
    pub roles: BTreeSet<Role>,
    pub notes: String,
    pub locale: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub expire_reason: String,
    pub suspended_at: Option<i64>,
    pub suspend_reason: String,
    pub last_sign_in: Option<i64>,
    pub has_password: bool,
    pub has_second_factor: bool,
    pub services: Logins,
}

/// The logins that belong to a user.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Logins {
    pub email: Option<Email>,
    pub ftp: Option<Ftp>,
    pub webdisk: Option<WebDisk>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Email {
    /// Nothing means unlimited.
    pub quota_mb: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ftp {
    pub dir: String,
    /// 0 means unlimited.
    pub quota_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebDisk {
    pub dir: String,
    pub read_only: bool,
    pub private: bool,
    pub digest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub login: String,
    /// Nothing if there is no subaccount with this name, only services.
    pub own: Option<Own>,
    pub linked: Logins,
    /// Logins of the same name that could be linked, and those that are not offered any more.
    pub free: Logins,
    pub dismissed: Logins,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Own {
    pub real_name: String,
    pub alternate_email: String,
    pub guid: String,
    pub created_at: i64,
    /// Whether every linked service has the password of the subaccount.
    pub same_password: bool,
    /// Until when the link that was sent works.
    pub invited_until: Option<i64>,
    pub team: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub at: i64,
    pub login: String,
    /// 2 or 3: the version of the API.
    pub version: u8,
    pub call: String,
    /// From a program with a token, not from the screens.
    pub by_token: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Team {
        most: u64,
        used: u64,
        members: Vec<Member>,
    },
    Me(Option<Box<Member>>),
    Users(Vec<User>),
    History {
        /// Whether calls are noted at all.
        on: bool,
        events: Vec<Event>,
    },
    /// The user was made, but the message with the link was not sent.
    NotSent(String),
    /// The account's user name for a good link.
    Link {
        team: bool,
    },
    /// By role, the features that it opens.
    Roles(BTreeMap<Role, Vec<String>>),
}
