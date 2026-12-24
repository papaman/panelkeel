//! Resellers: accounts that manage accounts of their own.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What can be chosen for a new account alone.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct More {
    /// Fields of `Limits` that differ from the package's.
    pub limits: BTreeMap<String, serde_json::Value>,
    /// The number of the user and of its group. Only for administrators, as `home`.
    pub uid: Option<u32>,
    pub home: Option<String>,
    pub ip: Option<String>,
    /// Makes a package of the account's settings. Without a name, it is called like the account.
    pub save_package: bool,
    pub package_name: Option<String>,
    /// Replaces a DNS zone for the domain that belongs to no account.
    pub replace_zone: bool,
    /// Names or ids of account enhancements.
    pub enhancements: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// `CreateAccount` with an owner, and with reseller status if asked for.
    CreateAccount {
        user: String,
        domain: String,
        password: Option<Secret>,
        contact_email: String,
        package: String,
        owner: Option<String>,
        reseller: bool,
        /// Instead of the package's.
        feature_list: Option<String>,
        more: Box<More>,
    },
    SetOwner {
        user: String,
        owner: String,
    },
    List,
    /// None: the caller. For root that is an entry without limits.
    Read {
        user: Option<String>,
    },
    /// Gives an account reseller status. `own_itself` also makes it its own owner.
    Add {
        user: String,
        own_itself: bool,
    },
    /// The account and those it owns stay.
    Remove {
        user: String,
    },
    SetPrivileges {
        user: String,
        acls: BTreeSet<String>,
    },
    /// The privileges of a saved list, as they are now.
    UseList {
        user: String,
        name: String,
    },
    SetLimits {
        user: String,
        limits: Limits,
    },
    /// Counts only while the limits say so.
    SetPackage {
        user: String,
        package: String,
        rule: PackageRule,
    },
    /// Empty: those of the server.
    SetNameServers {
        user: String,
        names: Vec<String>,
    },
    /// None: every address of the server.
    SetAddresses {
        user: String,
        addresses: Option<Vec<String>>,
    },
    SetMainAddress {
        user: String,
        address: String,
    },
    /// The accounts that an account owns as a reseller. The customer's own question.
    Owned {
        account: String,
    },
    SavedLists,
    SaveList {
        name: String,
        acls: BTreeSet<String>,
    },
}

/// What a reseller may give to its accounts, in total.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub accounts: Option<u64>,
    pub resources: Option<Resources>,
    /// Only packages that are allowed one by one, and the reseller's own.
    pub by_package: bool,
    /// The highest number of accounts per package counts.
    pub package_numbers: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resources {
    pub disk_mb: u64,
    pub bandwidth_mb: u64,
    /// Actual use counts instead of what was promised to the accounts.
    pub oversell_disk: bool,
    pub oversell_bandwidth: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PackageRule {
    pub allowed: bool,
    /// The highest number of accounts with this package.
    pub most: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reseller {
    pub user: String,
    pub acls: BTreeSet<String>,
    pub limits: Limits,
    pub packages: BTreeMap<String, PackageRule>,
    pub name_servers: Vec<String>,
    /// None: every address of the server.
    pub addresses: Option<Vec<String>>,
    pub main_address: String,
    /// Accounts it owns.
    pub accounts: Vec<String>,
    pub suspended_accounts: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Names(Vec<String>),
    /// User name, then main domain.
    Owned(BTreeMap<String, String>),
    Reseller(Box<Reseller>),
    Lists(BTreeMap<String, BTreeSet<String>>),
}
