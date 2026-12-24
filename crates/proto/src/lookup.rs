//! Questions to public DNS, for people who want to know where a name leads.

use crate::watch::{Hop, Looked};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The addresses of any name, and with `mail` also where its mail goes.
    Name { name: String, mail: bool },
    /// For each domain, what is wrong if it does not lead to this server alone.
    Local { account: String, domains: Vec<String> },
    /// For each domain, what is wrong if it does not use this server's name servers.
    NameServers { account: String, domains: Vec<String> },
    /// The names of the addresses that these domains send mail from. For an account, only its own domains.
    Pointers { account: Option<String>, domains: Vec<String> },
    /// Looks up the name of each of this server's addresses and remembers it.
    RememberPointers,
    /// What keeps this server from asking other name servers.
    Obstacles,
    /// The way to the computer of the person who asks, and to no other.
    Route { account: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Name(Looked),
    /// In the order of the question. Nothing is wrong where there is no text.
    Local(Vec<Option<String>>),
    NameServers(Vec<Option<NotOurs>>),
    Pointers(Vec<PointerCheck>),
    Remembered,
    Route {
        to: IpAddr,
        hops: Vec<Hop>,
        reached: bool,
    },
    Obstacles {
        ipv6: bool,
        udp: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotOurs {
    /// Nobody has registered the domain. Otherwise it uses other name servers.
    pub unregistered: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PointerCheck {
    pub domain: String,
    /// How this server introduces itself to other mail servers.
    pub helo: String,
    pub address: IpAddr,
    /// The internet never sees it, so nothing was looked up.
    pub private: bool,
    /// The address as a name.
    pub arpa: String,
    pub nameservers: Vec<String>,
    pub pointers: Vec<Pointer>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pointer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

impl Pointer {
    /// In the documented words.
    pub fn state(&self, address: IpAddr) -> &'static str {
        if self.addresses.is_empty() {
            "MISSING_FWD"
        } else if self.addresses.contains(&address) {
            "VALID"
        } else {
            "FWD_MISMATCH"
        }
    }
}

impl PointerCheck {
    /// In the documented words.
    pub fn state(&self) -> &'static str {
        if self.error.is_some() {
            "ERROR"
        } else if self.private {
            "IP_IS_PRIVATE"
        } else if self.pointers.is_empty() {
            "MISSING_PTR"
        } else if self.pointers.iter().all(|p| p.state(self.address) == "VALID") {
            "VALID"
        } else {
            "PTR_MISMATCH"
        }
    }
}
