//! Operations on IPv6: ranges of addresses, and the address of each account.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

/// The documented name of the address that accounts can share. No range may have it.
pub const SHARED: &str = "SHARED";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Ranges,
    AddRange {
        name: String,
        /// Such as `2001:db8:1::/64`.
        range: String,
        /// Whether accounts can get its addresses. Otherwise no account gets one, whatever other range holds it.
        available: bool,
        note: String,
    },
    EditRange {
        name: String,
        new_name: Option<String>,
        note: Option<String>,
    },
    RemoveRange {
        name: String,
    },
    Usage {
        name: String,
    },
    /// Gives each account an address of the range, or the shared one.
    Enable {
        users: Vec<String>,
        range: String,
    },
    Disable {
        users: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Range {
    pub name: String,
    pub range: String,
    pub first: Ipv6Addr,
    pub last: Ipv6Addr,
    pub available: bool,
    pub note: String,
    /// The address that an account got last.
    pub latest: Option<Ipv6Addr>,
    pub users: Vec<String>,
    /// Addresses that accounts had and gave back.
    pub reclaimed: Vec<Ipv6Addr>,
}

/// How many addresses. Large numbers end at `i64::MAX`, because many programs cannot read more.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub used: u64,
    pub forbidden: u64,
    pub free: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Ranges(Vec<Range>),
    Usage(Usage),
    Enabled {
        /// Every account that has an address now.
        addresses: BTreeMap<String, Ipv6Addr>,
        /// Those of them that had one before, and keep it.
        kept: Vec<String>,
        /// Account, and why it got none.
        failures: BTreeMap<String, String>,
    },
    Disabled {
        failures: BTreeMap<String, String>,
    },
}
