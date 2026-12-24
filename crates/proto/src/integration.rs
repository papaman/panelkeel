//! Links in a customer's menu to other programs, such as a billing system, and
//! what the server remembers for applications that connect to it.

use crate::Secret;
use serde::{Deserialize, Serialize};

/// The documented address of a link, inside the folder of the theme.
pub const PAGE: &str = "integration/index.html";
/// Documented: how often another program may ask for another try, and how long each wait can be.
pub const MOST_TRIES: u32 = 3;
pub const LONGEST_WAIT: u32 = 60;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Replaces an older link of the same application.
    SetLink {
        user: String,
        app: String,
        link: Box<Link>,
    },
    SetToken {
        user: String,
        app: String,
        token: Secret,
    },
    Link {
        user: String,
        app: String,
    },
    Links {
        user: String,
    },
    RemoveLink {
        user: String,
        app: String,
    },
    SetGroup {
        user: String,
        id: String,
        group: Group,
    },
    Groups {
        user: String,
    },
    RemoveGroup {
        user: String,
        id: String,
    },
    /// The customer opens a link. Sessions only, like the picture.
    Open {
        app: String,
        context: Option<String>,
        /// Counts from 1.
        attempt: u32,
    },
    Icon {
        app: String,
    },
    /// Everything about an application is one JSON object, which only its owner reads.
    SaveApplication {
        name: String,
        data: Secret,
    },
    Application {
        name: String,
    },
    Applications,
    RemoveApplication {
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// What the link does, for programs: `billing`, `support` and so on.
    pub implements: String,
    pub label: String,
    /// How the other program calls the customer.
    pub subscriber: String,
    /// What the other program knows this server by. Leaves the broker only for the other program.
    pub token: Secret,
    /// Asked for the address of a page where the customer is signed in.
    pub sign_in_url: Option<String>,
    pub url: Option<String>,
    /// A PNG in base64.
    pub picture: Option<String>,
    pub group: Option<String>,
    pub hidden: bool,
    pub order: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub label: String,
    pub order: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// Without the token.
    Link(Box<Link>),
    Names(Vec<String>),
    /// Send the browser there.
    Go(String),
    /// Ask again after so many seconds.
    Wait(u32),
    /// A PNG in base64.
    Icon(String),
    Application(Secret),
    /// Name and data.
    Applications(Vec<(String, Secret)>),
}
