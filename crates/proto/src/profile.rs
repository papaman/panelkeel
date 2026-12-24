//! What this server does: everything, or one task for other servers.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    Standard,
    Mail,
    Dns,
    Database,
}

/// Something that a server can do for accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Calendars,
    Dns,
    Files,
    Ftp,
    LocalMail,
    MySql,
    PostgreSql,
    ReceiveMail,
    RelayMail,
    SendMail,
    SpamFilter,
    WebDisk,
    Webmail,
    WebServer,
}

impl Role {
    pub const ALL: [Self; 14] = [
        Self::Calendars,
        Self::Dns,
        Self::Files,
        Self::Ftp,
        Self::LocalMail,
        Self::MySql,
        Self::PostgreSql,
        Self::ReceiveMail,
        Self::RelayMail,
        Self::SendMail,
        Self::SpamFilter,
        Self::WebDisk,
        Self::Webmail,
        Self::WebServer,
    ];

    /// The published names of what this role stands for.
    pub fn modules(self) -> &'static [&'static str] {
        match self {
            Self::Calendars => &["CalendarContact"],
            Self::Dns => &["DNS"],
            Self::Files => &["FileStorage"],
            Self::Ftp => &["FTP"],
            Self::LocalMail => &["MailLocal"],
            Self::MySql => &["MySQL", "MySQLClient"],
            Self::PostgreSql => &["Postgres", "PostgresClient"],
            Self::ReceiveMail => &["MailReceive"],
            Self::RelayMail => &["MailRelay"],
            Self::SendMail => &["MailSend"],
            Self::SpamFilter => &["SpamFilter"],
            Self::WebDisk => &["WebDisk"],
            Self::Webmail => &["Webmail"],
            Self::WebServer => &["WebServer"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    On,
    Off,
    /// Off, unless the administrator wants it.
    Optional,
}

impl Profile {
    pub const ALL: [Self; 4] = [Self::Standard, Self::Mail, Self::Dns, Self::Database];

    /// The documented table.
    pub fn part(self, role: Role) -> Part {
        use Part::{Off, On, Optional};
        use Role::*;
        let [standard, dns, mail, database] = match role {
            LocalMail | SendMail => [On, On, On, On],
            Calendars | ReceiveMail | Webmail => [On, Off, On, Off],
            Dns => [On, On, Optional, Off],
            Files | Ftp | WebDisk | WebServer => [On, Off, Off, Off],
            MySql => [On, Optional, Optional, On],
            PostgreSql => [On, Off, Optional, Optional],
            RelayMail => [On, Optional, On, Off],
            SpamFilter => [On, Off, Optional, Off],
        };
        match self {
            Self::Standard => standard,
            Self::Dns => dns,
            Self::Mail => mail,
            Self::Database => database,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Read,
    /// What accounts would lose with this profile.
    Losses {
        profile: Profile,
        optional: BTreeMap<Role, bool>,
    },
    Activate {
        profile: Profile,
        optional: BTreeMap<Role, bool>,
    },
    /// Without an id, the last activation.
    Progress {
        id: Option<String>,
    },
}

/// How many of something that accounts have would stop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loss {
    pub role: Role,
    pub accounts: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Current {
        profile: Profile,
        off: BTreeSet<Role>,
        /// Their programs are not installed.
        missing: BTreeSet<Role>,
    },
    Losses(Vec<Loss>),
    Started(String),
    Progress {
        id: String,
        lines: Vec<String>,
        running: bool,
        /// Why it did not work.
        problem: String,
    },
}
