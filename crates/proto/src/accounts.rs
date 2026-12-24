//! Operations on accounts and packages beyond the everyday ones: account
//! enhancements, package extensions, forced password changes, the look of the
//! customers' screens, saved preferences, and moving a home directory.

use crate::{Secret, TokenInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    // ---- account enhancements ----
    Enhancements,
    AddEnhancement {
        name: String,
        id: String,
    },
    /// A new id for the enhancement.
    ChangeEnhancement {
        name: String,
        id: String,
    },
    RemoveEnhancement {
        name: String,
    },
    /// The enhancements of one account.
    EnhancementsOf {
        account: String,
    },
    Assign {
        account: String,
        name: String,
    },
    Unassign {
        account: String,
        name: String,
    },
    /// Exactly these.
    SetEnhancements {
        account: String,
        names: BTreeSet<String>,
    },
    EnhancementLimits {
        reseller: String,
    },
    /// How many accounts of a reseller may have it. `None` means as many as it likes.
    SetEnhancementLimit {
        reseller: String,
        id: String,
        most: Option<u64>,
    },

    // ---- package extensions ----
    /// Those that other programs installed here.
    Extensions,

    // ---- passwords and tokens ----
    /// Accounts whose password must be changed at the next sign-in.
    MustChange,
    SetMustChange {
        account: String,
        must: bool,
    },
    /// Replaces everything about a token of the caller except its secret.
    UpdateToken {
        name: String,
        new_name: Option<String>,
        /// Empty for all of the caller's privileges.
        acls: BTreeSet<String>,
        expires_at: Option<i64>,
        allowed_ips: Vec<String>,
    },
    /// Which of the caller's tokens this is.
    FindToken {
        token: Secret,
    },

    // ---- the look of the customers' screens ----
    /// The caller's own settings.
    Brand {
        application: Application,
        theme: String,
    },
    SetBrand {
        application: Application,
        theme: String,
        brand: Box<Brand>,
    },
    /// Without a path, all of it.
    DeleteBrand {
        application: Application,
        theme: String,
        path: Option<String>,
    },
    /// What the customers of an account's owner see. For the account itself.
    BrandFor {
        account: String,
    },
    PublicContact,
    /// What is left out stays.
    SetPublicContact {
        name: Option<String>,
        url: Option<String>,
    },
    News,
    SetNews(News),

    // ---- saved preferences of who uses server management ----
    Saved {
        store: String,
    },
    Save {
        store: String,
        values: BTreeMap<String, serde_json::Value>,
    },

    // ---- numbers and home directories ----
    /// Lets a user number that a removed account had be given again, if somebody asks for it by name.
    FreeNumber {
        number: u32,
        check_exists: bool,
        check_files: bool,
        protect_system: bool,
    },
    HomeRoots,
    /// Moves a home directory to another disk. Takes as long as the copy.
    Move {
        account: String,
        root: String,
    },
    /// Gives the account another main domain, another user name, or both.
    Rename {
        account: String,
        user: Option<String>,
        domain: Option<String>,
        /// Databases and their users get the new name in front, too.
        databases: bool,
    },
    /// Whether the account has a file with sign-in data for database programs.
    HasDatabaseFile {
        account: String,
    },

    // ---- tools of the administrator ----
    /// Accounts that only show the panel.
    Demos,
    SetDemo {
        account: String,
        demo: bool,
    },
    /// Accounts whose websites are closed because their traffic is used up.
    OverTraffic,
    /// Opens those websites for the rest of the day.
    ReopenWebsites,
    LogRetention,
    /// The log of an account's visitors, compressed, through a pipe.
    Log {
        account: String,
        what: Log,
    },
    /// Sends one message to many people, or only says who they are.
    WriteTo {
        to: Readers,
        letter: Box<Letter>,
        send: bool,
    },
    /// The caller's own pages for websites that show nothing else.
    Notices,
    /// Without a text, the panel's own page comes back.
    SetNotice {
        notice: Notice,
        text: Option<String>,
    },
    SetRootPassword {
        password: Secret,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Log {
    /// The web server's, of one website.
    Visits { domain: String },
    /// Files that went over FTP.
    Ftp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readers {
    /// Accounts that the caller owns.
    Own,
    /// Also those of resellers.
    All,
    Resellers,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Letter {
    pub sender_name: String,
    pub sender: String,
    pub subject: String,
    pub text: String,
}

/// What a website shows instead of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Notice {
    /// For names that no account of this server has.
    Default,
    Suspended,
    Traffic,
}

impl Notice {
    pub const ALL: [Self; 3] = [Self::Default, Self::Suspended, Self::Traffic];

    pub fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Suspended => "suspended",
            Self::Traffic => "traffic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoticeText {
    pub notice: Notice,
    pub text: String,
    /// It is the panel's own.
    pub original: bool,
    /// As a visitor of an encrypted website sees it.
    pub page: String,
}

/// How long archives of an account's logs stay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Retention {
    pub user: String,
    pub domain: String,
    /// `None` for the server's own number. Zero means for ever.
    pub days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reader {
    pub user: String,
    /// Empty if there is none, so that this one gets no message.
    pub address: String,
    /// The mail server took the message.
    pub sent: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enhancement {
    pub name: String,
    /// What the plugin looks for. Several enhancements can have the same.
    pub id: String,
}

/// What a program put into the folder for package extensions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Extension {
    /// How people call it.
    pub label: String,
    pub defaults: BTreeMap<String, String>,
    /// The form for its settings, in the template language of the program that made it.
    pub form: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Application {
    Cpanel,
    Webmail,
}

/// Empty texts mean that nothing is set. The structure is that of `update_customizations`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Brand {
    pub brand: Look,
    pub documentation: Address,
    pub help: Address,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Look {
    pub colors: Colors,
    /// Base64.
    pub favicon: String,
    pub logo: Logo,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Colors {
    pub accent: String,
    pub link: String,
    pub primary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Logo {
    pub description: String,
    /// SVG in base64.
    pub for_dark_background: String,
    pub for_light_background: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Address {
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Contact {
    pub name: String,
    pub url: String,
}

/// Plain texts for the customers' first screen, and for those of resellers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct News {
    pub customers: String,
    /// Only root writes this one.
    pub resellers: String,
}

/// What an account sees of the one that it belongs to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Shown {
    pub brand: Brand,
    pub contact: Contact,
    pub news: String,
    /// The account must choose a new password before anything else.
    pub must_change: bool,
    /// The account shows the panel and changes nothing.
    pub demo: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// Whether this password also opens the panel. It does not if the panel has one of its own for root.
    RootPassword {
        opens_panel: bool,
    },
    Names(BTreeSet<String>),
    Enhancements(Vec<Enhancement>),
    Limits(BTreeMap<String, Option<u64>>),
    Extensions(BTreeMap<String, Extension>),
    Token(Option<TokenInfo>),
    Brand(Box<Brand>),
    Shown(Box<Shown>),
    Contact(Contact),
    News(News),
    Saved(BTreeMap<String, serde_json::Value>),
    /// The one with the most free space first.
    HomeRoots(Vec<HomeRoot>),
    Moved {
        home: String,
        /// What the administrator should know about the new place.
        notes: Vec<String>,
    },
    Renamed {
        user: String,
        domain: String,
        /// What changed besides, and what the customer has to do.
        notes: Vec<String>,
    },
    Yes(bool),
    Retention {
        default_days: u32,
        accounts: Vec<Retention>,
    },
    /// The log follows in a pipe.
    Log,
    Readers(Vec<Reader>),
    Notices(Vec<NoticeText>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeRoot {
    pub path: String,
    pub free_mb: u64,
    pub total_mb: u64,
    pub accounts: u64,
}

/// Whether a folder may hold home directories: `/home`, and disks mounted beside it, such as `/home2`.
pub fn is_home_root(path: &str) -> bool {
    let rest = path.strip_prefix("/home");
    rest.is_some_and(|r| r.len() <= 32 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
}

/// Whether this can be the home directory of an account.
pub fn is_home(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(root, name)| is_home_root(root) && !name.is_empty() && !name.starts_with('.'))
}
