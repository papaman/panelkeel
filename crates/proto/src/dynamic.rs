//! Names in DNS whose address follows the place that calls a secret web address.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// The first part of the secret address. Documented; devices have it stored.
pub const PATH: &str = "cpanelwebcall";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    List {
        account: String,
    },
    Create {
        account: String,
        domain: String,
        description: String,
    },
    Delete {
        account: String,
        id: Secret,
    },
    /// Makes a new secret, and the old one useless.
    Renew {
        account: String,
        id: Secret,
    },
    Describe {
        account: String,
        id: Secret,
        description: String,
    },
    /// The name points to where the call comes from. Only for `Auth::WebCall`.
    Call,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Name {
    pub id: Secret,
    pub domain: String,
    pub description: String,
    pub created: i64,
    /// The latest calls, newest first.
    pub calls: Vec<i64>,
    /// When a call last changed the address.
    pub changed: Option<i64>,
    /// What the zone here says.
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Names(Vec<Name>),
    /// `replaces` holds addresses that the name has already, until the first call.
    Made {
        id: Secret,
        created: i64,
        replaces: Vec<IpAddr>,
    },
    Renewed {
        id: Secret,
    },
    Deleted(bool),
    Described,
    Called {
        domain: String,
        address: IpAddr,
        changed: bool,
        served: bool,
    },
}
