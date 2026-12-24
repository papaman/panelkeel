//! What the owner of a mailbox does without the account around it: their own
//! password, second factor and contact addresses. They sign in to webmail.

use crate::Secret;
use serde::{Deserialize, Serialize};

/// The mailbox is always the caller's own, except where an account is named.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Me,
    /// Whether signing in leads to the messages at once.
    OpenInbox(bool),
    ChangePassword {
        old: Secret,
        new: Secret,
    },
    /// Needs the password of the mailbox.
    SetContacts {
        password: Secret,
        addresses: Vec<String>,
        notices: Notices,
    },
    /// A new secret for an app. Nothing changes before `SetFactor`.
    NewFactor,
    /// Needs the password of the mailbox, and a code to prove that the app works.
    SetFactor {
        password: Secret,
        secret: Secret,
        code: String,
    },
    /// Needs a code of the app.
    RemoveFactor {
        code: String,
    },

    // ---- for the account ----
    /// The mailboxes with a second factor.
    Factors {
        account: String,
    },
    /// For an owner who lost the app.
    ForgetFactor {
        account: String,
        address: String,
    },
}

/// Which sign-ins the owner hears about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Notices {
    pub sign_in: bool,
    /// Also from a network that signed in before.
    pub known_network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    /// The name that signs in: an address, or the account's name for its main mailbox.
    pub login: String,
    /// The same, with a domain in any case.
    pub address: String,
    /// The name of this server for mail programs.
    pub host: String,
    /// The folder of the messages, below the account's home directory.
    pub folder: String,
    pub uuid: String,
    pub open_inbox: bool,
    pub contacts: Vec<String>,
    pub notices: Notices,
    /// Whether signing in needs a code, and since when.
    pub two_factor: Option<i64>,
    /// Whether the server lets anybody have a second factor.
    pub two_factor_possible: bool,
    /// Whether mail to `name+folder@domain` creates the folder.
    pub auto_create: bool,
    /// Mailing lists that the owner of the account handed over.
    pub lists: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Me(Box<Me>),
    Factor {
        secret: Secret,
        /// What the picture for the app says.
        address: Secret,
    },
    Factors(Vec<String>),
}
