//! Operations on the server itself: its services, health, name, time,
//! addresses, messages to the administrator, and the panel's log.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Services by their documented names. Without one, all.
    Services {
        name: Option<String>,
    },
    Restart {
        name: String,
        /// Answers at once, and restarts it a moment later.
        later: bool,
    },
    Configure {
        name: String,
        enabled: Option<bool>,
        monitored: Option<bool>,
    },
    /// Watches every service that is enabled.
    MonitorAll,
    /// The services, load, memory and disks, for everyone who has an account.
    Overview {
        account: String,
    },
    Health,
    Disks,
    NeedsReboot,
    Reboot {
        force: bool,
    },
    Identity,
    SetHostname {
        name: String,
    },
    SetTimeZone {
        zone: String,
    },
    SetResolvers {
        servers: Vec<IpAddr>,
    },
    Addresses,
    AddAddresses {
        addresses: Vec<Ipv4Addr>,
        prefix: u8,
    },
    RemoveAddress {
        address: Ipv4Addr,
        interface: Option<String>,
        /// Refuses if the interface is down.
        only_if_up: bool,
    },
    /// The address from outside of one of the server's own.
    SetPublicAddress {
        local: Ipv4Addr,
        public: Ipv4Addr,
    },
    /// Gives an account another of the server's addresses.
    MoveAccount {
        account: String,
        address: Ipv4Addr,
    },
    /// The address that new accounts of this reseller get, or of root.
    SharedAddress {
        user: String,
    },
    Events,
    SetImportance {
        app: String,
        /// Without one, every event of the app.
        event: Option<String>,
        importance: Importance,
    },
    /// Sends a message to the administrator, to see whether it arrives.
    TestMessage,
    Log {
        text: Option<String>,
        problems: bool,
        /// How far back, in seconds.
        seconds: u64,
        last: usize,
    },
    /// Detailed notes in the log.
    SetDebugLog {
        on: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub title: String,
    pub installed: bool,
    pub enabled: bool,
    pub monitored: bool,
    pub running: bool,
    /// What was wrong when it was last asked over the network. Empty if nothing was, and
    /// missing if it was not asked.
    pub problem: Option<String>,
    /// Another documented name for the same program: what is done to one is done to both.
    pub shares_with: Vec<String>,
    /// `Configure` cannot switch it off.
    pub fixed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Disk {
    pub device: String,
    pub mount: String,
    pub kind: String,
    /// In kilobytes.
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub inodes: u64,
    pub inodes_used: u64,
}

impl Disk {
    /// As `df` counts: of what accounts can use. Rounded up.
    pub fn percent(&self) -> u64 {
        (self.used * 100).div_ceil((self.used + self.available).max(1))
    }

    pub fn inode_percent(&self) -> u64 {
        (self.inodes_used * 100).div_ceil(self.inodes.max(1))
    }
}

/// In kilobytes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub total: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub user: String,
    /// The short name. Arguments stay out: they can hold passwords.
    pub name: String,
    /// Of one processor.
    pub cpu_percent: f64,
    pub memory_kb: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub load: [f64; 3],
    pub processors: u32,
    pub memory: Memory,
    pub uptime: u64,
    pub process_count: u32,
    /// How often the kernel ended a program since the start, because memory was full.
    pub out_of_memory: u64,
    /// Those that use most of the processor or the memory now.
    pub processes: Vec<Process>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NeedsReboot {
    /// The kernel that runs, and the newest one that is installed.
    pub kernel: Option<(String, String)>,
    /// Packages with their versions.
    pub packages: Vec<(String, String)>,
    /// The system asks for it without a reason.
    pub other: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub hostname: String,
    pub time: i64,
    pub zone: String,
    pub zones: Vec<String>,
    /// Whether the clock follows time servers. Not known without systemd.
    pub time_synchronised: Option<bool>,
    pub resolvers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Address {
    pub address: IpAddr,
    pub prefix: u8,
    pub interface: String,
    pub up: bool,
    /// The one that new accounts share.
    pub main: bool,
    /// The panel added it, so it can remove it.
    pub ours: bool,
    /// What the internet sees, behind address translation.
    pub public: IpAddr,
    /// What public DNS called it when somebody last looked.
    pub name: Option<String>,
    pub accounts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Importance {
    Disabled,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub app: String,
    pub event: String,
    pub importance: Importance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// Done, and something that the caller should know.
    Note(String),
    Services(Vec<Service>),
    Restarted {
        name: String,
        output: String,
    },
    Overview {
        services: Vec<Service>,
        load: [f64; 3],
        processors: u32,
        memory: Memory,
        disks: Vec<Disk>,
    },
    Health(Health),
    Disks(Vec<Disk>),
    NeedsReboot(NeedsReboot),
    Identity(Identity),
    Addresses(Vec<Address>),
    /// One line for each address.
    Messages(Vec<String>),
    SharedAddress(String),
    Events(Vec<Event>),
    Log {
        entries: Vec<Map<String, Value>>,
        /// What was not read, and why.
        left_out: Vec<String>,
        /// Older entries that also fit.
        more: usize,
        debug: bool,
    },
}
