//! What the broker asks the program that sees the network. That program runs
//! without privileges; the broker has no network.

use crate::{Secret, protection::RuleSetAbout};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

pub const SOCKET: &str = "/run/panelkeel-watch.sock";
/// Another one: it takes an email address, and answers with what `exim4 -bt` prints.
pub const ROUTER_SOCKET: &str = "/run/panelkeel-mailroute.sock";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Question {
    Addresses,
    /// The ways out of this network over IPv6. No account may get such an address.
    Gateways,
    /// Whether these services answer on their usual ports of this server. Others are left out.
    Services(Vec<String>),
    /// Whether the name servers of the system's own configuration answer.
    Resolvers,
    /// Whether each of these pages has the text that it should have. Only
    /// public addresses are contacted, and those of `own`.
    Fetch {
        pages: Vec<Page>,
        agent: String,
        /// The most to follow.
        redirects: u32,
        own: Vec<Own>,
    },
    /// Whether the name servers of each zone have the text record that they should have.
    Texts {
        texts: Vec<Text>,
        own: Vec<Own>,
    },
    /// The networks that these domains' SPF records name as their mail servers.
    Senders(Vec<String>),
    /// What a provider of firewall rules publishes at this address, with or without the rules.
    RuleSet {
        url: String,
        rules: bool,
    },
    /// Sends a report about a rule, as JSON.
    Report {
        url: String,
        report: serde_json::Value,
    },
    /// The public DNS records of one name, found from the root down, never from
    /// this server's own name server. `server_addresses` are this server's own
    /// public addresses (it may be behind NAT, so they are on no interface);
    /// the resolver does not read record data from them.
    Records {
        name: String,
        server_addresses: Vec<IpAddr>,
    },
    /// What public DNS says about each of these names, for people to read. Never
    /// a proof of anything: this server's own name server answers here too.
    /// `own` are this server's addresses as the internet sees them, and where
    /// each is reached from here, which differs behind NAT. At most
    /// `MOST_NAMES` names.
    Lookup {
        names: Vec<Wanted>,
        own: Vec<(IpAddr, IpAddr)>,
    },
    /// What keeps this server from asking other name servers.
    Obstacles,
    /// The stations on the way to this address.
    Route(IpAddr),
    /// One request to a program that an administrator or reseller named. Redirects are not followed.
    Web(Box<Web>),
}

/// A station that said nothing has no address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub address: Option<IpAddr>,
    pub milliseconds: f64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web {
    pub url: String,
    /// Sent as a form. Without one, the page is only read.
    pub form: Option<Vec<(String, Secret)>>,
    /// Name and password.
    pub basic: Option<(String, Secret)>,
    /// Only public addresses are contacted, and those of this list on the ports of websites. Without a
    /// list, any address, and only with HTTPS.
    pub only: Option<Vec<Own>>,
}

/// They are looked up side by side.
pub const MOST_NAMES: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Wanted {
    pub name: String,
    pub kinds: Vec<Kind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ipv4,
    Ipv6,
    Mail,
    Pointer,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Looked {
    /// Where the name led to, step by step. The records are those of the last one.
    pub aliases: Vec<String>,
    /// The zone that the name itself is in, and its name servers as the zone above gives them.
    pub zone: String,
    pub nameservers: Vec<String>,
    pub nameserver_addresses: Vec<IpAddr>,
    /// They did not answer, so there may be a zone further down.
    pub silent: bool,
    pub addresses: Vec<IpAddr>,
    /// Priority and server.
    pub mail: Vec<(u16, String)>,
    pub pointers: Vec<String>,
}

/// How many pages or texts one question can have.
pub const MOST_AT_ONCE: usize = 10;

/// An address of this server as others see it, and how it is reached from here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Own {
    pub public: IpAddr,
    pub local: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page {
    /// Begins with `http://`.
    pub url: String,
    pub wanted: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Text {
    pub zone: String,
    pub name: String,
    pub wanted: String,
    /// Every name server that answers must have it, because an authority may ask any of them.
    pub everywhere: bool,
}

/// One answer of a web server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub url: String,
    pub protocol: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    /// The beginning.
    pub content: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Fetched {
    pub steps: Vec<Step>,
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub about: RuleSetAbout,
    /// Path inside the set, and text.
    pub files: Vec<(String, String)>,
}

/// What public DNS holds for one name. Only the records the broker needs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Records {
    /// The A and AAAA addresses of the name.
    pub addresses: Vec<IpAddr>,
    /// The names of the authoritative name servers for the name's zone.
    pub nameservers: Vec<String>,
    /// The TXT strings of the name.
    pub txt: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    pub address: IpAddr,
    pub prefix: u8,
    /// For IPv4 also its label, such as `eth0:pk`.
    pub interface: String,
    /// `false` also for an IPv6 address that the kernel does not use, because another machine has it.
    pub up: bool,
    /// The way to other networks leads through it.
    pub outward: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Addresses(Vec<Found>),
    Gateways(Vec<Ipv6Addr>),
    /// Name, and what was wrong. Nothing was if that is empty.
    Services(Vec<(String, String)>),
    /// Name server, and what was wrong.
    Resolvers(Vec<(String, String)>),
    /// In the same order as the pages.
    Fetched(Vec<Fetched>),
    /// What the servers have, and what is wrong with that, in the same order as asked.
    Texts(Vec<(Vec<String>, Option<String>)>),
    Senders(Vec<(String, Result<Vec<IpNet>, String>)>),
    RuleSet(Result<Box<RuleSet>, String>),
    Report(Result<(), String>),
    /// The records found, or nothing if the name could not be resolved from the
    /// public hierarchy. Nothing must count as no proof of ownership.
    Records(Option<Records>),
    /// In the order of the question. Nothing where the name servers gave no answer.
    Lookup(Vec<Option<Looked>>),
    Obstacles {
        /// This system has no IPv6.
        ipv6: bool,
        /// No answer over UDP came from any of the servers at the top of DNS.
        udp: bool,
    },
    /// The stations, and whether the last one is the address itself.
    Route(Vec<Hop>, bool),
    /// Status and content of any answer, or why there is none. The content can hold secrets.
    Web(Result<(u16, Secret), String>),
}
