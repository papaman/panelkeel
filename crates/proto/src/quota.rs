//! Operations on disk limits, and on the settings of one account.

use crate::{AccountInfo, Limits};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Whether the kernel enforces disk limits here.
    Status,
    /// Megabytes. `None` means unlimited.
    Set { user: String, quota_mb: Option<u64> },
    /// An account's settings, for `Modify`.
    Read { user: String },
    Modify {
        user: String,
        limits: Box<Limits>,
        contact_email: String,
        /// Another day as the first one of the account.
        created_at: Option<i64>,
    },
    /// What an account uses, as the kernel or the files say.
    Usage { account: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Nothing means that limits are enforced. Otherwise the reason why not.
    Status(Option<String>),
    Account(Box<AccountInfo>),
    Usage {
        bytes: u64,
        files: u64,
        limit_mb: Option<u64>,
        unenforced: Option<String>,
    },
}
