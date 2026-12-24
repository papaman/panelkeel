//! Operations on backups of accounts, on the places they are sent to, and on restoring them.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Socket for the program that carries backups to other servers. Only its user can open it.
pub const TRANSPORT_SOCKET: &str = "/run/panelkeel/transport.sock";
/// How dates of backups are written.
pub const DATE: &str = "%Y-%m-%d";

/// `account` is set where a customer's own data is meant. Everything else is for administrators.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Settings,
    ChangeSettings(Box<Settings>),
    /// Starts a scheduled backup now. Without `force`, only if one is due today.
    Run {
        force: bool,
    },
    /// Which accounts take part in scheduled backups.
    Accounts,
    /// Without a user, all accounts. Without a state, the other one than now.
    SetAccount {
        user: Option<String>,
        enabled: Option<bool>,
    },
    /// What is in the backup folder.
    Sets,

    Destinations,
    AddDestination(Box<Destination>),
    /// Empty secrets keep the stored ones.
    ChangeDestination(Box<Destination>),
    RemoveDestination {
        id: String,
    },
    /// Sends, reads and deletes a small file. Waits for the result.
    ValidateDestination {
        id: String,
        disable: bool,
    },
    /// Every transfer that is still remembered.
    Transfers,
    /// What the destinations hold, as far as this server knows.
    Sent,

    /// Makes an archive of one account in a folder that only root can write to.
    Pack {
        user: String,
        folder: Option<String>,
        compress: bool,
        skip: Skip,
    },
    QueueRestore(Restore),
    StartRestores,
    ClearRestores(Clear),
    /// Restores an archive from a folder that only root can write to.
    RestoreArchive {
        path: String,
        options: Options,
        delete: bool,
    },
    /// The work that was asked for, the newest last.
    Jobs {
        kinds: Vec<JobKind>,
    },
    /// The log of one job.
    Log {
        id: String,
    },

    // ---- for customers ----
    /// Archives in the account's home directory.
    Archives {
        account: String,
    },
    BackUpAccount {
        account: String,
        to: To,
        home: bool,
        email: String,
    },
    /// The last full backup that the account asked for.
    Progress {
        account: String,
    },
    ForgetProgress {
        account: String,
    },
    /// Restores a part from files in the home directory. Waits for the result.
    RestorePart {
        account: String,
        part: Part,
        /// The database or folder that it goes to. Otherwise the file's name decides.
        into: Option<String>,
        files: Vec<String>,
        timeout: u64,
    },
    /// Files in the backups that this server keeps.
    Folder {
        account: String,
        path: String,
    },
    Versions {
        account: String,
        path: String,
    },
    RestoreFile {
        account: String,
        path: String,
        set: String,
        overwrite: bool,
    },
    /// The answer comes with an open pipe to read from.
    Download {
        account: String,
        what: Download,
    },

    // ---- one website or one WordPress, for customers ----
    SiteBackups {
        account: String,
    },
    /// Saves the files, and the databases that are named. A WordPress brings its own database.
    BackUpSite {
        account: String,
        site: SiteName,
        databases: Vec<String>,
        email: String,
    },
    RestoreSite {
        account: String,
        site: SiteName,
        /// The backup's id.
        from: String,
        /// Deletes what the backup does not have.
        clean: bool,
        /// Nothing means all that the backup has.
        databases: Option<Vec<String>>,
    },
    /// Unpacks a backup into a folder of the home directory. Replaces nothing.
    ExtractSite {
        account: String,
        from: String,
        path: String,
    },
    DeleteSiteBackups {
        account: String,
        ids: Vec<String>,
    },
    SiteSpace {
        account: String,
        site: SiteName,
    },
    /// The last backups and restores of websites, the newest last.
    SiteJobs {
        account: String,
    },
    /// Not for a restore, which could leave a broken site.
    StopSiteJob {
        account: String,
        id: String,
    },
    ForgetSiteJobs {
        account: String,
        ids: Vec<String>,
    },

    /// Accepted only from the user that carries backups.
    /// Turning addon domains into accounts, which copies like a restore.
    Convert(crate::convert::Op),
    Agent(AgentOp),
}

/// The names of the published settings, with their documented defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub accounts: bool,
    pub suspended_accounts: bool,
    pub compress: bool,
    pub folder: String,
    pub staging: String,
    pub keep_local: bool,
    pub index: bool,
    pub daily: Schedule,
    pub weekly: Schedule,
    pub monthly: Schedule,
    pub databases: bool,
    pub check_space: bool,
    pub min_free: u64,
    pub min_free_percent: bool,
    /// Seconds.
    pub backup_timeout: u64,
    pub restore_timeout: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    pub enabled: bool,
    /// Weekdays from 0, which is Sunday, or days of the month from 1.
    pub days: Vec<u32>,
    pub keep: u32,
    /// Deletes old backups even if the new one failed.
    pub strict: bool,
}

impl Default for Settings {
    fn default() -> Self {
        let schedule = |enabled, days: &[u32], keep| Schedule { enabled, days: days.into(), keep, strict: false };
        Self {
            enabled: false,
            accounts: true,
            suspended_accounts: false,
            compress: true,
            folder: "/backup".into(),
            staging: "/backup".into(),
            keep_local: true,
            index: true,
            daily: schedule(true, &[0, 2, 4, 6], 5),
            weekly: schedule(false, &[0], 4),
            monthly: schedule(false, &[1], 1),
            databases: true,
            check_space: true,
            min_free: 5,
            min_free_percent: true,
            backup_timeout: 7200,
            restore_timeout: 21600,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Daily,
    Weekly,
    Monthly,
}

/// One date's backups of one kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Set {
    pub period: Period,
    pub date: String,
    pub started: i64,
    pub compressed: bool,
    pub users: Vec<String>,
    /// Whether every account that should be in it is.
    pub complete: bool,
}

impl Set {
    /// `2026-12-31` for a daily one, otherwise `weekly/2026-12-31`.
    pub fn id(&self) -> String {
        match self.period {
            Period::Daily => self.date.clone(),
            Period::Weekly => format!("weekly/{}", self.date),
            Period::Monthly => format!("monthly/{}", self.date),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destination {
    /// Given by the server.
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    /// Why the server switched it off.
    #[serde(default)]
    pub reason: String,
    pub place: Place,
    /// Seconds that one connection may stand still.
    pub timeout: u64,
    /// The key that the server showed first. Another one later is refused.
    #[serde(default)]
    pub host_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// Another folder on this server.
    Local {
        path: String,
    },
    Ftp {
        host: String,
        port: u16,
        user: String,
        password: Secret,
        path: String,
        passive: bool,
    },
    Sftp {
        host: String,
        port: u16,
        user: String,
        path: String,
        login: Login,
    },
    WebDav {
        host: String,
        port: u16,
        tls: bool,
        user: String,
        password: Secret,
        path: String,
    },
    /// Without a host, Amazon's own service.
    S3 {
        host: Option<String>,
        bucket: String,
        key_id: String,
        secret: Secret,
        path: String,
    },
    /// A program of the administrator, which runs as the transport's user.
    Program {
        script: String,
        host: String,
        user: String,
        password: Secret,
        path: String,
    },
    /// Another server with this panel, which accounts come from. Never a place for backups.
    Panel {
        host: String,
        port: u16,
        /// Nobody signs in if there is no login.
        user: String,
        login: Option<crate::transfer::Login>,
        /// The port is the one for administrators.
        admin: bool,
        /// The only public key that is accepted, whoever vouches for it.
        fingerprint: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    Password(Secret),
    /// `key` is read from `file` by the broker and goes only to the transport.
    Key {
        file: String,
        passphrase: Secret,
        key: Option<Secret>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Pending,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transfer {
    pub id: u64,
    pub destination: String,
    /// The destination's name, or the host of a customer's own.
    pub name: String,
    pub user: String,
    pub date: String,
    pub stage: Stage,
    pub started: i64,
    pub finished: i64,
    pub problem: String,
}

/// What an archive leaves out.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Skip {
    pub home: bool,
    pub databases: bool,
    pub dns: bool,
    pub shell: bool,
    pub mail: bool,
    pub ssl: bool,
    pub domains: bool,
    pub password: bool,
    pub ftp: bool,
    pub cron: bool,
}

/// Which backup to restore an account from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Restore {
    pub user: String,
    /// As [`Set::id`] writes it.
    pub set: String,
    /// `local`, or a destination.
    pub from: String,
    pub options: Options,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Another name for the account.
    pub user: Option<String>,
    pub overwrite: bool,
    /// Refuses to create the account.
    pub existing_only: bool,
    /// The archive is from somebody else: this server's limits count, and nothing gives a shell.
    pub restricted: bool,
    pub mail: bool,
    pub databases: bool,
    pub subdomains: bool,
    /// Only the records that the panel makes itself get the new address.
    pub only_own_records: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            user: None,
            overwrite: false,
            existing_only: false,
            restricted: false,
            mail: true,
            databases: true,
            subdomains: true,
            only_own_records: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Clear {
    All,
    Pending,
    Completed,
    Failed,
    PendingOf(String),
    CompletedOf { user: String, started: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// All accounts, by the schedule.
    Scheduled,
    /// One archive in a folder of root's.
    Pack,
    /// A full backup that a customer asked for.
    Customer,
    /// From the queue of restores.
    Queued,
    /// From an archive that was named.
    Archive,
    /// One website or WordPress.
    Site,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub kind: JobKind,
    pub user: String,
    pub stage: Stage,
    pub created: i64,
    pub started: i64,
    pub finished: i64,
    /// Bytes read so far, and how many there may be.
    pub bytes: u64,
    pub expected: u64,
    pub restore: Option<Restore>,
    /// For restores: what became of each part.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// The archive that was made or read.
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub problem: String,
    #[serde(default)]
    pub site: Option<SiteJob>,
}

/// A website by its domain, or a WordPress by its number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteName {
    Website(String),
    WordPress(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteWork {
    Create,
    Restore,
    Extract,
}

/// What a job does to one website.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteJob {
    pub work: SiteWork,
    /// The domain, for a WordPress also the folder after it.
    pub site: String,
    pub wordpress: bool,
    /// The backup's id.
    pub backup: String,
    /// Where it is unpacked.
    pub path: String,
    /// What it does at the moment. Only while it runs.
    #[serde(default)]
    pub step: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteBackup {
    pub id: String,
    pub site: String,
    pub wordpress: bool,
    pub bytes: u64,
    /// Milliseconds.
    pub made: i64,
    /// From the home directory.
    pub path: String,
    /// Every website whose files are in it.
    pub sites: Vec<String>,
    pub databases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// The published name of the part, such as `Mysql`.
    pub module: String,
    pub result: Outcome,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Restored,
    /// Restored, but not as it was.
    Altered,
    /// Left out, because it is not wanted or not possible here.
    Skipped,
    /// Left out, because it could harm the server or other accounts.
    Dangerous,
    Failed,
}

/// Where a customer's full backup goes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum To {
    Home,
    Place(Box<Place>),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Files,
    Databases,
    Forwarders,
    Filters,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Download {
    /// A full backup in the home directory.
    Archive(String),
    Home,
    Database(String),
    /// The forwarders of one domain.
    Forwarders(String),
    Filters,
    /// The backup of one website or WordPress.
    Site(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Archive {
    pub name: String,
    pub bytes: u64,
    pub time: i64,
    /// Set while it is being written.
    pub started: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Dir,
    File,
    Symlink,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    pub name: String,
    pub kind: FileKind,
    /// What is there now.
    pub now: Option<FileKind>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Version {
    pub set: Set,
    pub kind: FileKind,
    pub bytes: u64,
    pub time: i64,
    pub exists: bool,
}

/// What the program that carries backups may ask for.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentOp {
    /// The program has just started, so whatever an earlier one was given is lost.
    Hello,
    /// Also tells the broker that the program runs. The answer comes with the open file.
    Next,
    Finished {
        id: u64,
        problem: Option<String>,
        host_key: Option<String>,
    },
}

/// Something to do at a destination. Paths are relative to the destination's folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Work {
    pub id: u64,
    pub destination: Destination,
    pub action: Action,
    /// The place was chosen by a customer: nothing on this server or in private networks.
    pub untrusted: bool,
    /// Seconds for the whole of it.
    pub limit: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Put {
        path: String,
        size: u64,
    },
    Get {
        path: String,
    },
    Delete {
        path: String,
        folder: bool,
    },
    Validate,
    /// Calls a function of another panel. The answer goes to the file. Unlike an
    /// address, a form does not reach the logs of the other server.
    Ask {
        path: String,
        form: Vec<(String, crate::Secret)>,
    },
    /// Asks another panel who it is. The answer comes as the host key: a
    /// certificate if no known authority vouches for it, or else nothing.
    Identify,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Settings(Box<Settings>),
    /// Every account, and whether it takes part.
    Accounts(BTreeMap<String, bool>),
    Sets(Vec<Set>),
    Destinations(Vec<Destination>),
    /// Of a new job, destination or task.
    Id(String),
    Transfers(Vec<Transfer>),
    /// Destination, account, and the sets that it holds.
    Sent(BTreeMap<String, BTreeMap<String, Vec<String>>>),
    Jobs(Vec<Job>),
    Log(String),
    Archives(Vec<Archive>),
    Progress(Option<Box<Job>>),
    /// What was done, one line each.
    Restored {
        job: String,
        messages: Vec<String>,
    },
    Folder(Vec<Found>),
    Versions(Vec<Version>),
    /// The name to save it under. The content comes with the answer.
    Download {
        name: String,
    },
    Work(Option<Box<Work>>),
    SiteBackups(Vec<SiteBackup>),
    /// Each id, and why it could not be deleted.
    Deleted(Vec<(String, Option<String>)>),
    /// In bytes. Without a limit, all is nothing.
    Space {
        available: Option<u64>,
        estimated: u64,
    },
    Convert(crate::convert::Reply),
}
