//! Turning an addon domain into an account of its own. The work takes long, so it is a job.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The addon domains of all accounts that the caller manages.
    Domains,
    Details {
        domain: String,
    },
    Start(Box<Start>),
    /// All conversions, or those with these numbers.
    Jobs {
        ids: Vec<u64>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Start {
    pub domain: String,
    /// The new account.
    pub username: String,
    pub package: String,
    /// The name in the old account, and the one for the copy.
    pub copy_databases: Vec<(String, String)>,
    /// These keep their names, so that websites find them.
    pub move_databases: Vec<String>,
    pub move_users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddonDomain {
    pub domain: String,
    pub account: String,
    /// Of the account.
    pub owner: String,
    /// The subdomain that carries the website.
    pub subdomain: String,
    pub docroot: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Details {
    pub addon: AddonDomain,
    /// A certificate that somebody has issued, not the temporary one that every website gets.
    pub certificate: bool,
    pub shared_ip: bool,
    pub mailboxes: u64,
    pub forwarders: u64,
    pub domain_forwarders: u64,
    pub responders: u64,
    /// Why it cannot be converted now. Empty if it can.
    pub obstacle: String,
    /// What the old account has, to choose from.
    pub databases: Vec<String>,
    pub database_users: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    #[default]
    Queued,
    Running,
    Done,
    /// It ended well, but something was left out.
    Skipped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub name: String,
    pub started: i64,
    pub finished: i64,
    pub stage: Stage,
    /// What the administrator should know, one line each.
    pub warnings: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Conversion {
    pub id: u64,
    pub domain: String,
    pub source: String,
    pub target: String,
    pub stage: Stage,
    pub started: i64,
    pub finished: i64,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Domains(Vec<AddonDomain>),
    Details(Box<Details>),
    Started(u64),
    /// The oldest first.
    Conversions(Vec<Conversion>),
}
