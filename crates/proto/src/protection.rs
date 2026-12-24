//! Greylisting, viruses, advice, and settings that make the server harder to attack.

use crate::files::Cure;
use crate::greylist::{Entries, Times};
use crate::security::WafHit;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    // Mail from unknown servers waits.
    Greylist,
    SetGreylist(GreylistChange),
    /// The newest triplets that the program remembers.
    GreylistEntries,
    TrustHosts {
        /// Address or range, and a comment.
        hosts: Vec<(String, String)>,
    },
    DistrustHosts {
        hosts: Vec<String>,
    },
    /// Large mail providers: whether they are trusted, and follow their own lists of servers.
    SetProviders {
        trust: BTreeMap<String, bool>,
        update: BTreeMap<String, bool>,
        /// What holds for providers that come with a later version of the panel.
        trust_new: Option<bool>,
    },
    GreylistDomains {
        account: String,
    },
    SetGreylistDomains {
        account: String,
        /// `None` means every domain.
        domains: Option<Vec<String>>,
        on: bool,
    },
    // The virus scanner.
    Viruses,
    SetViruses {
        mail: Option<bool>,
        areas: Option<BTreeSet<Area>>,
    },
    /// `None` means what holds for every account.
    SetScanAreas {
        account: String,
        areas: Option<BTreeSet<Area>>,
    },
    ScanAreas {
        account: String,
    },
    StartScan {
        account: String,
        area: Area,
    },
    StopScan {
        account: String,
    },
    ScanStatus {
        account: String,
    },
    Disinfect {
        account: String,
        /// Only files that the last scan found count.
        actions: BTreeMap<String, Cure>,
    },
    // Mail from unknown senders waits until they confirm it. A mailbox is an address, or the account's name.
    WaitingBoxes {
        account: String,
    },
    SetWaiting {
        account: String,
        address: String,
        on: bool,
    },
    Waiting {
        account: String,
        address: String,
        work: crate::verify::Work,
    },
    // Rules of other providers for the web application firewall.
    RuleSets,
    PreviewRuleSet {
        url: String,
    },
    AddRuleSet {
        url: String,
        on: bool,
    },
    UpdateRuleSet {
        url: String,
    },
    RemoveRuleSet {
        id: String,
    },
    /// Whether it is updated every day.
    FollowRuleSet {
        id: String,
        on: bool,
    },
    /// Tells the provider about a rule that stops what it should not.
    ReportRule {
        /// Numbers of entries in the firewall's log.
        rows: Vec<u64>,
        email: String,
        kind: String,
        message: String,
        /// Otherwise it only shows what would be sent.
        send: bool,
    },
    // The server's own settings.
    Advice,
    /// Addresses and networks from which root may sign in to the panel with a password.
    RestrictRoot {
        from: Vec<String>,
    },
    AllowRoot,
    Hardening,
    Harden {
        change: HardeningChange,
        /// Also if nobody can sign in over SSH afterwards.
        force: bool,
    },
    /// Users of the system who can become root.
    SetAdministrator {
        user: String,
        on: bool,
        force: bool,
    },
    PortRules,
    /// All of them, in this order. The first one that fits decides.
    SetPortRules {
        rules: Vec<PortRule>,
        /// Also if the caller cannot reach the server afterwards.
        force: bool,
    },
}

/// What is `None` stays as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HardeningChange {
    /// Every account can run compilers.
    pub compilers: Option<bool>,
    /// Accounts that can run them in any case.
    pub compiler_users: Option<BTreeSet<String>>,
    pub traceroute: Option<bool>,
    /// Limits for processes and memory of customers' shells.
    pub shell_limits: Option<bool>,
    pub ssh_passwords: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hardening {
    /// Empty means from everywhere.
    pub root_from: Vec<String>,
    pub compilers: bool,
    pub compiler_users: BTreeSet<String>,
    pub traceroute: bool,
    pub shell_limits: bool,
    /// There is an SSH server.
    pub ssh: bool,
    pub ssh_passwords: bool,
    /// Root can sign in with a key.
    pub root_key: bool,
    pub administrator_group: Option<String>,
    pub administrators: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Accept,
    /// Without an answer.
    Drop,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRule {
    pub port: u16,
    pub protocol: String,
    /// `None` means from everywhere.
    pub from: Option<IpNet>,
    pub action: Action,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Good,
    Info,
    Warn,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advice {
    pub module: String,
    pub key: String,
    pub level: Level,
    pub summary: String,
    pub suggestion: Option<String>,
}

/// What is `None` stays as it is.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GreylistChange {
    pub enabled: Option<bool>,
    pub spf: Option<bool>,
    pub initial: Option<u32>,
    pub must_try: Option<u32>,
    pub remember: Option<u32>,
    pub purge: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Greylist {
    pub enabled: bool,
    /// There is a mail server.
    pub mail: bool,
    /// Mail that its sender's domain allows from this server does not wait.
    pub spf: bool,
    pub times: Times,
    pub trusted: Vec<TrustedHost>,
    pub providers: Vec<Provider>,
    pub trust_new: bool,
    /// The networks around this server's own addresses, and whether they are trusted.
    pub neighbours: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrustedHost {
    pub id: u64,
    pub host: String,
    pub comment: String,
    pub created: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provider {
    pub key: String,
    pub name: String,
    pub trusted: bool,
    pub update: bool,
    /// Its networks, as it publishes them. Empty until they were looked up.
    pub hosts: Vec<String>,
    /// When they were.
    pub updated: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailDomain {
    pub domain: String,
    pub main: bool,
    pub on: bool,
}

/// What a customer can scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    #[default]
    Home,
    Mail,
    PublicHtml,
    PublicFtp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Viruses {
    pub installed: bool,
    pub running: bool,
    /// Mail with viruses is refused.
    pub mail: bool,
    pub areas: BTreeSet<Area>,
    pub own: BTreeMap<String, BTreeSet<Area>>,
}

/// The last scan of an account.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scan {
    pub area: Area,
    pub started: i64,
    pub ended: Option<i64>,
    pub total_files: u64,
    pub total_bytes: u64,
    pub files: u64,
    pub bytes: u64,
    /// Files that the scanner did not see: too large, or closed for their owner.
    pub skipped: u64,
    pub current: String,
    /// Path, and the name of the virus.
    pub found: Vec<(String, String)>,
    /// Why it ended early.
    pub problem: String,
    /// What was done afterwards: path, documented name of the result, and why not.
    pub cured: Vec<(String, String, String)>,
    /// The file in the home that says the same.
    pub log: String,
}

/// An entry of the firewall's log, as documented for the function that lists them and for reports.
pub fn shown_hit(id: u64, h: &WafHit, reportable: bool) -> Value {
    json!({
        "id": id, "timestamp": h.at, "timezone": h.offset_minutes, "ip": h.ip, "host": h.host,
        "http_method": h.method, "http_status": h.status, "http_version": h.version, "path": h.path,
        "action_desc": h.action, "justification": h.reason, "handler": null, "reportable": reportable as u8,
        "file_exists": !h.file.is_empty() as u8, "meta_file": h.file, "meta_line": h.line, "meta_id": h.id,
        "meta_msg": h.message, "meta_logdata": h.data, "meta_severity": h.severity, "meta_uri": h.path,
        "meta_offset": 0, "meta_rev": 0,
    })
}

/// Where the broker keeps the rules of other providers: `ID/VERSION/PATH`.
pub const RULE_SETS: &str = "/etc/panelkeel-waf/providers";

/// A set of rules, as its provider describes it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSetAbout {
    pub id: String,
    pub name: String,
    pub description: String,
    pub homepage: String,
    /// Empty if the provider takes no reports.
    pub report_url: String,
    /// Where this description came from.
    pub url: String,
    pub archive: String,
    pub version: String,
    pub md5: String,
    pub sha512: String,
    /// The versions of ModSecurity that it has rules for.
    pub supported: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleSetState {
    pub about: RuleSetAbout,
    pub on: bool,
    pub follow: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Every mailbox, and whether mail waits there.
    WaitingBoxes(Vec<(String, bool)>),
    Waiting(crate::verify::Reply),
    Done,
    Viruses(Viruses),
    Areas(BTreeSet<Area>),
    Scan(Option<Box<Scan>>),
    /// The path of the file that says what was done.
    Log(String),
    RuleSets(Vec<RuleSetState>),
    RuleSet {
        about: Box<RuleSetAbout>,
        installed: bool,
        on: bool,
    },
    RuleSetUpdated {
        now: Box<RuleSetState>,
        /// Names of files, before and after. The firewall's own list has the details.
        before: Vec<String>,
        after: Vec<String>,
    },
    Report(Value),
    Advice(Vec<Advice>),
    Networks(Vec<String>),
    Hardening(Box<Hardening>),
    PortRules(Vec<PortRule>),
    Greylist(Box<Greylist>),
    Entries {
        entries: Entries,
        /// The server's time zone, and how many minutes it is east of UTC.
        zone: String,
        offset: i32,
    },
    /// What was added or removed, and what was not and why.
    Hosts {
        done: Vec<TrustedHost>,
        failed: BTreeMap<String, String>,
    },
    MailDomains {
        /// Whether the server lets mail wait at all.
        server: bool,
        domains: Vec<MailDomain>,
    },
}
