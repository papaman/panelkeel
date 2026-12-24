//! Node.js applications that come from an archive or from Git, are built here
//! and run behind a domain of their own.
//!
//! [`Op`] is what callers ask the broker. [`Job`] is what `panelkeel-apps`
//! does for it as the customer.

use crate::Secret;
use crate::apps::Environment;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The only runtime. The documentation has a place for others.
pub const RUNTIME: &str = "nodejs";
/// The port that applications are told to use. Nothing listens on it: the
/// application gets a socket of its own instead.
pub const PORT: u16 = 3000;
/// The folder in the home directory with one folder for each application.
pub const FOLDER: &str = ".webapps";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Own {
        account: String,
        work: Work,
    },
    /// For the administrator. Without an account, all that have one deployed.
    All {
        account: Option<String>,
    },
    Versions,
    SetVersions {
        /// Empty for the server's own choice.
        default: Option<String>,
        disallowed: Option<BTreeSet<String>>,
    },
    Health,
    SetHealth(HealthChange),
    Flapping {
        days: u32,
        limit: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Work {
    Available,
    HasFeature,
    Domains,
    List,
    Stage(Box<Stage>),
    Configure {
        name: String,
        change: Box<Change>,
    },
    Deploy {
        name: String,
        /// Fetches the newest commits first.
        pull: bool,
        passphrase: Option<Secret>,
    },
    Turn {
        name: String,
        to: Turn,
    },
    SetMode {
        name: String,
        production: bool,
    },
    Delete {
        name: String,
        /// Must be said if the application made its database.
        database: Option<bool>,
    },
    Log {
        name: String,
        which: Log,
        lines: usize,
    },
    Diagnose {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Turn {
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Log {
    App,
    /// Of one deploy, or of the last one.
    Build(Option<String>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub name: String,
    pub source: Source,
    pub appdir: Option<String>,
    /// The domain above the application's own.
    pub parent: Option<String>,
    pub production: bool,
    pub passphrase: Option<Secret>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A file in the home directory.
    Archive { path: String },
    Git {
        url: String,
        branch: Option<String>,
        /// A file in `.ssh`.
        key: Option<String>,
    },
}

impl std::fmt::Debug for Source {
    /// People put passwords into addresses, and the log keeps every request.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Archive { path } => write!(f, "Archive({path:?})"),
            Self::Git { url, branch, .. } => {
                let place = url.rsplit_once('@').map_or(url.as_str(), |p| p.1);
                write!(f, "Git({place:?}, {branch:?})")
            }
        }
    }
}

/// Only what is there changes. An empty text goes back to what fits the source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub appdir: Option<String>,
    /// The outer value says whether it changes. Without the inner one, the server's setting counts.
    pub auto_recovery: Option<Option<bool>>,
    pub build_command: Option<String>,
    pub startup_command: Option<String>,
    pub output_dir: Option<String>,
    pub database: Option<DatabaseChange>,
    pub deployname: Option<String>,
    pub domain: Option<String>,
    pub use_existing_domain: Option<bool>,
    /// All variables. Others are removed.
    pub environment: Option<Environment>,
    pub production: Option<bool>,
    pub package_manager: Option<String>,
    pub runtime_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseChange {
    Create(Engine),
    Link(Engine, String),
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Mysql,
    Postgresql,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Available(Available),
    HasFeature(bool),
    Domains(Vec<String>),
    Apps {
        apps: Vec<WebApp>,
        warnings: Vec<String>,
    },
    App {
        app: Box<WebApp>,
        /// After a look at the source.
        suggested: Option<Suggested>,
        warnings: Vec<String>,
    },
    Deploying {
        deploy_id: String,
        job: u64,
        warnings: Vec<String>,
    },
    Status {
        status: Status,
        warnings: Vec<String>,
    },
    Mode {
        production: bool,
        restarted: bool,
        warnings: Vec<String>,
    },
    Deleted {
        database_removed: bool,
        warnings: Vec<String>,
    },
    Lines(Vec<String>),
    Diagnosis(Box<Diagnosis>),
    /// Refused for a reason that has a published name.
    Refused {
        category: String,
        message: String,
    },
    All {
        accounts: Vec<AccountApps>,
        versions: Versions,
    },
    Versions(Versions),
    Health(HealthSettings),
    Flapping(Vec<Flapping>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Available {
    pub limit: usize,
    pub used: usize,
    pub default_tag: String,
    /// Versions, with their package managers.
    pub tags: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Files that the web server shows.
    Static,
    /// A program that keeps running.
    Server,
    #[default]
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Low,
    #[default]
    None,
}

/// What an application's source looks like. The customer's files say it, so it is only a suggestion.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Detected {
    pub framework: Option<String>,
    pub category: Category,
    pub confidence: Confidence,
    pub build_command: Option<String>,
    pub startup_command: Option<String>,
    pub output_dir: Option<String>,
    pub package_manager: String,
    /// From `engines.node`.
    pub range: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suggested {
    pub confidence: Confidence,
    pub build_command: Option<String>,
    pub startup_command: Option<String>,
    pub output_dir: Option<String>,
    pub runtime_tag: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Created,
    Deploying,
    Running,
    Stopped,
    Errored,
}

/// Whether the variables can be kept in the source, where a repository could publish them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvStatus {
    #[default]
    Ok,
    Tracked,
    NotIgnored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebApp {
    pub name: String,
    pub domain: String,
    pub use_existing_domain: bool,
    /// Whether its address begins with `https`.
    pub secure: bool,
    pub source: Source,
    pub appdir: String,
    pub framework: Option<String>,
    pub category: Category,
    pub build_command: Option<String>,
    pub startup_command: Option<String>,
    pub output_dir: Option<String>,
    pub package_manager: String,
    pub runtime_tag: String,
    pub runtime_range: Option<String>,
    pub production: bool,
    pub auto_recovery: Option<bool>,
    pub deployname: Option<String>,
    /// Names the deployed application on the whole server.
    pub instance: Option<String>,
    pub database: Option<Database>,
    pub deployed: bool,
    pub status: Status,
    pub environment: Environment,
    pub env_status: EnvStatus,
    pub health: Option<Health>,
    pub last_deploy: Option<LastDeploy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Database {
    pub engine: Engine,
    pub name: String,
    pub host: String,
    pub port: u16,
    /// Otherwise it was there before, and only has a user for the application.
    pub created: bool,
    pub variables: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastDeploy {
    pub deploy_id: String,
    pub at: i64,
    pub error: Option<DeployError>,
}

/// Why a deploy failed. The names are published ones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeployError {
    pub category: String,
    pub phase: String,
    pub reason: String,
    pub detail: String,
    pub needs: Option<NeedsVersion>,
}

impl DeployError {
    pub fn new(category: &str, phase: &str, reason: &str, detail: impl Into<String>) -> Self {
        let own = str::to_owned;
        Self { category: own(category), phase: own(phase), reason: own(reason), detail: detail.into(), needs: None }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NeedsVersion {
    /// Nothing if the application itself says it.
    pub package: Option<String>,
    pub range: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Healthy,
    StoppedByUser,
    Deploying,
    NeverDeployed,
    OutOfMemory,
    CrashOnBoot,
    Dead,
    Wedged,
    MissingInclude,
    PublicUnreachable,
    AppError,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Healthy,
    Stopped,
    Pending,
    Recovering,
    NeedsAttention,
    Unreachable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    None,
    Restart,
    Notify,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub state: State,
    pub cause: Cause,
    pub action: Action,
    pub checked_at: i64,
    pub healthy_at: Option<i64>,
    pub restarts: Option<u32>,
    /// Of the last 24 hours.
    pub incidents: usize,
    pub memory_incidents: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnosis {
    pub name: String,
    pub domain: String,
    pub secure: bool,
    pub health: Health,
    /// Nothing for an application without a program.
    pub program: Option<Report>,
    pub probe: Option<Probe>,
}

/// What is known about an application's program.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    /// The number of the start that this is about.
    pub generation: u64,
    pub status: crate::apps::AppStatus,
    /// How often it ended by itself since then.
    pub restarts: u32,
    /// Whether it has answered since then.
    pub answered: bool,
    /// Of its last end.
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    /// Processes of the account that were ended because its memory was used up, since then.
    pub out_of_memory: Option<u64>,
}

/// What a visitor would see.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Probe {
    /// Whether the program takes a connection. Nothing without one.
    pub listening: Option<bool>,
    pub status: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountApps {
    pub account: String,
    pub apps: Vec<DeployedApp>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployedApp {
    pub name: String,
    pub domain: String,
    pub status: Status,
    pub health: Option<Health>,
    /// Started again since the last check, which found it stopped.
    pub outdated: bool,
    pub deployed_at: Option<i64>,
    pub runtime_tag: String,
    pub running_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Versions {
    /// The one that the server would choose.
    pub own_default: String,
    /// The administrator's choice. Empty without one.
    pub configured: String,
    /// The one in use.
    pub default: String,
    /// All that are installed, the newest first, and whether new applications may use them.
    pub tags: Vec<(String, bool)>,
    /// The settings turn off all of them, so they do not count.
    pub ignored: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthSettings {
    pub auto_recovery: bool,
    pub cooldown: u32,
    pub daily_cap: u32,
    pub notify_admin: bool,
    /// An account or an email address. Empty for the administrator.
    pub notify_target: String,
    pub sweep_interval: u32,
}

impl Default for HealthSettings {
    fn default() -> Self {
        Self {
            // The description of `flapping_apps` says so.
            auto_recovery: false,
            cooldown: 600,
            daily_cap: 10,
            notify_admin: false,
            notify_target: String::new(),
            sweep_interval: 300,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthChange {
    pub auto_recovery: Option<bool>,
    pub cooldown: Option<u32>,
    pub daily_cap: Option<u32>,
    pub notify_admin: Option<bool>,
    pub notify_target: Option<String>,
    pub sweep_interval: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flapping {
    pub account: String,
    pub app: String,
    pub domain: String,
    pub incidents: usize,
    pub restarts_recommended: usize,
    pub causes: BTreeMap<Cause, usize>,
    pub last_cause: Cause,
    pub last_seen: i64,
    /// Older ones have been forgotten.
    pub truncated: bool,
}

// ---- between the broker and panelkeel-apps ----

/// What an application needs beside the fields that all apps have.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Program {
    pub command: String,
    pub tag: String,
    /// Complete. The application opens it, and only its owner can reach it.
    pub socket: String,
}

/// `dir` is the application's own folder, a complete path. The source is in `source`
/// below it, and `appdir` is relative to that.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    /// Puts the source in place, and looks at it.
    Stage {
        dir: String,
        source: Source,
        appdir: Option<String>,
        passphrase: Option<Secret>,
    },
    Detect {
        dir: String,
        appdir: String,
    },
    /// The variables of applications: their folder and `appdir`.
    Look(Vec<(String, String)>),
    SetEnvironment {
        dir: String,
        appdir: String,
        environment: Environment,
    },
    Pull {
        dir: String,
        source: Source,
        passphrase: Option<Secret>,
    },
    Build(Box<Build>),
    /// Moves the folder aside.
    Remove {
        dir: String,
    },
    Tail {
        path: String,
        lines: usize,
    },
    /// Addresses, with the socket of the program if there is one.
    Probe(Vec<(String, Option<String>)>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Build {
    pub dir: String,
    pub appdir: String,
    /// Fetches it again first.
    pub pull: Option<Source>,
    pub manager: String,
    /// Whether the customer chose the manager. Otherwise the source does, also after a change.
    pub manager_chosen: bool,
    pub tag: String,
    pub command: Option<String>,
    /// Shown by the web server, instead of a program.
    pub output: Option<String>,
    pub environment: Environment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    Staged {
        appdir: String,
        branch: Option<String>,
        detected: Detected,
        look: Look,
    },
    /// The source could not be used. The first text is a published name.
    BadSource {
        category: String,
        message: String,
    },
    Detected {
        detected: Detected,
        look: Look,
    },
    Look(Vec<Option<Look>>),
    Set,
    NotEditable(EnvStatus),
    Built,
    NotBuilt(Box<DeployError>),
    Removed,
    Lines(Vec<String>),
    Probes(Vec<Probe>),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Look {
    pub environment: BTreeMap<String, String>,
    pub env_status: EnvStatus,
    pub range: Option<String>,
}

/// The variables in the text of a `.env` file, as the documentation describes it:
/// no quotes, no trimming after the first character, and the last one counts.
pub fn variables(text: &str) -> Result<Environment, String> {
    let mut all = Environment::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(format!("Line {} has no “=”.", number + 1));
        };
        all.insert(name.into(), Secret(value.into()));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_are_read_as_documented() {
        let all = variables("  # note\n\n  A=\"b\" \nB=1=2\r\nA=c \n").unwrap();
        let all: Vec<(&str, &str)> = all.iter().map(|(n, v)| (n.as_str(), v.0.as_str())).collect();
        assert_eq!(all, [("A", "c "), ("B", "1=2")]);
        assert!(variables("A=1\nHOME\n").unwrap_err().contains("Line 2"));
    }
}
