//! Protection of sign-ins, second factors, rules for passwords, blocked
//! visitors, the shell of accounts and the web application firewall.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Where `panelkeel-login-guard` asks about sign-ins over SSH and to mailboxes.
pub const GUARD_SOCKET: &str = "/run/panelkeel/guard.sock";

/// Shows a customer only their own files. Needs bubblewrap.
pub const RESTRICTED_SHELL: &str = "/usr/libexec/panelkeel/jailshell";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Guard(GuardOp),
    TwoFactor(TwoFactorOp),
    Strength(StrengthOp),
    Waf(WafOp),
    /// Visitors that an account keeps away from its websites.
    Block {
        user: String,
        change: Option<(Change, String)>,
    },
    Shell {
        user: String,
        /// What the shell should become, or nothing to only read it.
        set: Option<Shell>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Add,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shell {
    None,
    /// Sees only the account's own files.
    Restricted,
    Full,
}

// ---- sign-ins ----

/// The settings that callers can change, with their documented defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardSettings {
    pub enabled: bool,
    pub by_user: bool,
    /// Attempts from outside for root count too.
    pub root: bool,
    /// Only attempts from this server itself count for a user name.
    pub local_only: bool,
    pub user_minutes: u32,
    pub user_failures: u32,
    pub by_address: bool,
    pub address_minutes: u32,
    pub address_failures: u32,
    /// Failures within `history_minutes` that block an address for a day.
    pub day_failures: u32,
    pub history_minutes: u32,
    pub firewall: bool,
    pub firewall_day: bool,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            by_user: true,
            root: false,
            local_only: true,
            user_minutes: 5,
            user_failures: 15,
            by_address: true,
            address_minutes: 15,
            address_failures: 5,
            day_failures: 30,
            history_minutes: 360,
            firewall: false,
            firewall_day: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum List {
    /// Never blocked.
    Allow,
    /// Always refused.
    Deny,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GuardOp {
    /// `from` is where the caller is.
    Read {
        from: Option<IpAddr>,
    },
    Save {
        settings: GuardSettings,
        from: Option<IpAddr>,
    },
    /// `from` is where the caller is, so that nobody locks themselves out.
    AddRecords {
        list: List,
        /// Address or range, and a comment.
        records: Vec<(String, String)>,
        from: Option<IpAddr>,
    },
    RemoveRecords {
        list: List,
        records: Vec<String>,
    },
    History,
    /// Forgets failures and lifts blocks: of these addresses, or all.
    Forget {
        addresses: Option<Vec<String>>,
    },
    /// Counts an attempt as failed until `Succeeded` follows, and says whether
    /// it may go on. For `panelkeel-login-guard` only, like the next one. The
    /// password is needed to count the same wrong one once. It is not kept.
    Begin {
        service: Service,
        user: String,
        ip: IpAddr,
        password: Secret,
    },
    Succeeded {
        service: Service,
        user: String,
        ip: IpAddr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Panel,
    Mail,
    Ftp,
    Ssh,
    /// Also calendars.
    WebDisk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub user: String,
    pub ip: String,
    pub service: Service,
    pub at: i64,
    pub until: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct History {
    pub failures: Vec<Attempt>,
    pub users: Vec<Attempt>,
    pub addresses: Vec<Attempt>,
    pub days: Vec<Attempt>,
}

// ---- second factor ----

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TwoFactorOp {
    Policy,
    SetPolicy(bool),
    Issuer,
    SetIssuer(String),
    /// A new secret for the caller, or for this account. Nothing is saved.
    Generate {
        user: Option<String>,
    },
    /// Turns it on, if the code shows that the secret arrived.
    Set {
        user: Option<String>,
        secret: Secret,
        code: String,
    },
    Remove {
        users: Vec<String>,
    },
    /// An account turns off its own.
    RemoveOwn {
        user: String,
    },
    /// Who has one: everyone, or this account.
    List {
        user: Option<String>,
    },
}

// ---- strength of passwords ----

/// What a password is for, with its documented name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Use {
    Createacct,
    Ftp,
    List,
    Mysql,
    Passwd,
    Pop,
    Postgres,
    Sshkey,
    Virtual,
    Webdisk,
    Htaccess,
}

impl Use {
    pub const ALL: [(&str, Use); 11] = [
        ("createacct", Self::Createacct),
        ("ftp", Self::Ftp),
        ("htaccess", Self::Htaccess),
        ("list", Self::List),
        ("mysql", Self::Mysql),
        ("passwd", Self::Passwd),
        ("pop", Self::Pop),
        ("postgres", Self::Postgres),
        ("sshkey", Self::Sshkey),
        ("virtual", Self::Virtual),
        ("webdisk", Self::Webdisk),
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, u)| *u)
    }

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(_, u)| *u == self).map_or("", |(n, _)| n)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StrengthOp {
    Measure(Secret),
    Read,
    /// `None` as a use is the default for the rest, `None` as a value goes back to that default.
    Set(Vec<(Option<Use>, Option<u8>)>),
}

// ---- web application firewall ----

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WafOp {
    Installed,
    Settings,
    /// Setting number and its new value. An empty value removes it.
    Set(Vec<(u8, String)>),
    Files,
    /// The rules of these files, with changes that are not in use yet.
    Rules {
        files: Vec<String>,
    },
    /// Files of rules in use or not.
    Activate {
        files: Vec<String>,
        on: bool,
    },
    /// The whole set of rules, whatever its files say.
    ActivateVendor {
        vendor: String,
        on: bool,
    },
    /// Whether this text is one valid rule.
    Check(String),
    Text(String),
    AddRule {
        file: String,
        rule: String,
    },
    EditRule {
        file: String,
        id: u64,
        rule: Option<String>,
    },
    CloneRule {
        file: String,
        id: u64,
    },
    SwitchRule {
        file: String,
        id: u64,
        on: bool,
    },
    /// Long texts come in parts. The first one replaces what was there.
    SetText {
        file: String,
        text: String,
        first: bool,
        last: bool,
    },
    /// Puts waiting changes into use, or throws them away.
    Deploy(String),
    Discard(String),
    Log,
    /// Whether the firewall works for the websites of an account.
    Domains {
        user: String,
    },
    SetDomains {
        user: String,
        /// `None` means every website.
        domains: Option<Vec<String>>,
        on: bool,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WafFile {
    pub file: String,
    pub vendor: String,
    pub active: bool,
    pub waiting: bool,
    /// The set of rules it belongs to is in use.
    pub vendor_active: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WafRule {
    pub file: String,
    pub id: Option<u64>,
    pub message: String,
    pub text: String,
    pub disabled: bool,
    pub waiting: bool,
    /// Not a rule: a comment or another directive.
    pub other: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WafHit {
    pub at: String,
    pub ip: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub version: String,
    pub status: u16,
    pub action: String,
    pub reason: String,
    pub file: String,
    pub line: u32,
    pub id: u64,
    pub message: String,
    pub data: String,
    pub severity: String,
    pub offset_minutes: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WafDomain {
    pub domain: String,
    pub main: bool,
    pub aliases: Vec<String>,
    pub on: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Guard {
        settings: GuardSettings,
        firewall_works: bool,
        allow: BTreeMap<String, String>,
        deny: BTreeMap<String, String>,
        /// The caller's address is never blocked.
        from_allowed: bool,
    },
    /// Records that were added or removed, those that were not and why, and how many blocks ended.
    Records {
        done: Vec<String>,
        failed: BTreeMap<String, String>,
        lifted: u64,
    },
    History(History),
    Forgotten {
        failures: u64,
        firewall: u64,
    },
    /// The answer to `Begin`. `false` refuses the attempt.
    MayTry(bool),
    On(bool),
    Issuer {
        issuer: String,
        everywhere: String,
    },
    Generated {
        secret: Secret,
        address: Secret,
    },
    Removed {
        done: Vec<String>,
        failed: BTreeMap<String, String>,
    },
    /// User names, and when it was turned on.
    Users(BTreeMap<String, i64>),
    Strength(u8),
    Strengths {
        everything: u8,
        uses: BTreeMap<String, u8>,
    },
    Settings(BTreeMap<u8, String>),
    Files(Vec<WafFile>),
    Rules(Vec<WafRule>),
    Text(String),
    Problem(Option<String>),
    Log(Vec<WafHit>),
    Domains(Vec<WafDomain>),
    /// Blocked networks of an account, in CIDR format, and those that this request changed.
    Blocked {
        all: Vec<String>,
        changed: Vec<String>,
    },
    Shell(Shell),
}
