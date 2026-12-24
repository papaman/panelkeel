//! Operations on sign-in, sessions and single sign-on.

use crate::{AccountInfo, Secret};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// What a session is for, by the names that `create_user_session` documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Customer,
    Admin,
    /// The webmail of one mailbox. Its users are mailboxes, never accounts.
    Mail,
}

/// Where the webmail program waits for requests.
pub const WEBMAIL_SOCKET: &str = "/run/panelkeel-webmail/php.sock";

/// A session is named `user:random`, as documented.
pub fn user_of(id: &str) -> &str {
    id.split_once(':').map_or("?", |(user, _)| user)
}

/// Whether the text has the documented form `cpsess##########`.
pub fn is_security_token(text: &str) -> bool {
    text.strip_prefix("cpsess").is_some_and(|n| n.len() == 10 && n.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The caller's own user name.
    WhoAmI,
    Account {
        user: String,
    },
    /// Opens a session for a caller with a password or a sign-in address.
    SignIn,
    /// Ends the caller's own session.
    SignOut,
    /// A customer's own change, which needs the current password too.
    ChangePassword {
        user: String,
        old: Secret,
        new: Secret,
    },
    /// Makes a single-use sign-in address.
    CreateAddress {
        user: String,
        service: Service,
        security_token: Option<Secret>,
    },
    /// Makes a single-use address that opens the webmail of a mailbox.
    CreateMailAddress {
        /// Without one, the caller needs the privilege to open anybody's sessions.
        account: Option<String>,
        /// The mailbox's address, or the account's name for its own mailbox.
        login: String,
        /// Checked first if given, like a sign-in.
        password: Option<Secret>,
        /// The address works only from here.
        ip: Option<IpAddr>,
        security_token: Option<Secret>,
    },
    /// What the webmail program needs to open the mailbox of the caller's session.
    Webmail,
    /// Whether this server has a webmail program.
    HasWebmail,
    ListSessions {
        user: String,
    },
    CreateToken {
        user: String,
        name: String,
        expires_at: Option<i64>,
        read_only: bool,
    },
    ListTokens {
        user: String,
    },
    RenameToken {
        user: String,
        name: String,
        new_name: String,
    },
    RevokeToken {
        user: String,
        name: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionInfo {
    pub ip: String,
    pub last_active: i64,
    pub current: bool,
    /// Opened by an administrator or a billing system, not with the password.
    pub by_operator: bool,
    /// Who signed in: the account's own user, or a team user.
    pub login: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Webmail {
    pub login: String,
    pub account: String,
    /// The sender of new messages.
    pub address: String,
    /// The file that keeps this mailbox's contacts and settings.
    pub store: String,
    /// Opens this mailbox on the mail server, from this machine only.
    pub secret: Secret,
    /// So long the mail server may not know the secret yet.
    pub ready_in_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountTokenInfo {
    pub name: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub read_only: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    User(String),
    Account {
        info: Box<AccountInfo>,
        gid: u32,
    },
    /// A new session or sign-in address.
    Session {
        id: Secret,
        security_token: Secret,
        expires_at: i64,
    },
    /// The password was right, and this user has two-factor sign-in.
    NeedsCode {
        ticket: Secret,
    },
    Webmail(Webmail),
    HasWebmail(bool),
    Sessions(Vec<SessionInfo>),
    Token {
        created_at: i64,
        token: Secret,
    },
    Tokens(Vec<AccountTokenInfo>),
}
