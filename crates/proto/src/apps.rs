//! What customers run: WordPress, Git repositories, Node.js and Python apps.
//!
//! [`Op`] is what callers ask the broker. [`Ask`] is what the broker asks
//! `panelkeel-apps`, the program that starts everything as the customer's user.

use crate::{Secret, keyring, webapps};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Only root can connect.
pub const RUNNER_SOCKET: &str = "/run/panelkeel-apps/runner.sock";
/// One socket per app, opened by `panelkeel-apps`. Accounts cannot enter this folder.
pub const SITE_SOCKETS: &str = "/run/panelkeel-apps/sites";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Sites {
        account: String,
    },
    /// Looks for WordPress in the folders of the account's websites, and adds what it finds.
    FindSites {
        account: String,
    },
    InstallSite {
        account: String,
        domain: String,
        /// Below the website's folder. Empty for the website itself.
        folder: String,
        title: String,
        user: String,
        password: Secret,
        email: String,
        language: String,
        /// Whether its address begins with `https`. Left out, the certificate decides.
        secure: Option<bool>,
    },
    /// Versions, updates and administrators, asked of the site itself.
    InspectSite {
        account: String,
        id: u64,
    },
    UpdateSite {
        account: String,
        id: u64,
        what: Updates,
    },
    /// An address that signs in once. Without a name, the first administrator.
    SignInToSite {
        account: String,
        id: u64,
        user: Option<String>,
    },
    CopySite {
        account: String,
        id: u64,
        domain: String,
        folder: String,
        secure: Option<bool>,
    },
    /// Deletes files and database, or only stops managing the site.
    RemoveSite {
        account: String,
        id: u64,
        keep: bool,
    },

    Repositories {
        account: String,
    },
    CreateRepository {
        account: String,
        root: String,
        name: String,
        source: Option<Source>,
    },
    UpdateRepository {
        account: String,
        root: String,
        name: Option<String>,
        /// Also fetches from the source.
        branch: Option<String>,
        source_name: Option<String>,
    },
    /// What is in it, and what was there before.
    ReadRepository {
        account: String,
        root: String,
        ask: Read,
    },
    /// Stops managing it. The files stay.
    ForgetRepository {
        account: String,
        root: String,
    },
    Deploy {
        account: String,
        root: String,
    },
    Deployments {
        account: String,
    },
    /// Ends a job, or takes it out of the list if it has ended.
    CancelJob {
        account: String,
        id: u64,
    },

    Apps {
        account: String,
    },
    RegisterApp {
        account: String,
        app: App,
    },
    EditApp {
        account: String,
        name: String,
        change: Change,
    },
    UnregisterApp {
        account: String,
        name: String,
    },
    RestartApp {
        account: String,
        name: String,
    },
    InstallPackages {
        account: String,
        path: String,
        kind: Packages,
    },
    AppLog {
        account: String,
        name: String,
    },
    /// What the account installed for its own programs.
    Libraries {
        account: String,
        language: Language,
    },
    FindLibraries {
        account: String,
        language: Language,
        text: String,
    },
    /// Installs the newest version, also over an older one.
    InstallLibrary {
        account: String,
        language: Language,
        name: String,
    },
    RemoveLibrary {
        account: String,
        language: Language,
        name: String,
    },

    Jobs {
        account: String,
    },
    JobLog {
        account: String,
        id: u64,
    },
    /// The customer's keys for messages, and the known SSH servers.
    Keys {
        account: String,
        work: keyring::Work,
    },
}

impl Op {
    pub fn account(&self) -> &str {
        match self {
            Self::Sites { account }
            | Self::FindSites { account }
            | Self::InstallSite { account, .. }
            | Self::InspectSite { account, .. }
            | Self::UpdateSite { account, .. }
            | Self::SignInToSite { account, .. }
            | Self::CopySite { account, .. }
            | Self::RemoveSite { account, .. }
            | Self::Repositories { account }
            | Self::CreateRepository { account, .. }
            | Self::UpdateRepository { account, .. }
            | Self::ReadRepository { account, .. }
            | Self::Libraries { account, .. }
            | Self::FindLibraries { account, .. }
            | Self::InstallLibrary { account, .. }
            | Self::RemoveLibrary { account, .. }
            | Self::ForgetRepository { account, .. }
            | Self::Deploy { account, .. }
            | Self::Deployments { account }
            | Self::CancelJob { account, .. }
            | Self::Apps { account }
            | Self::RegisterApp { account, .. }
            | Self::EditApp { account, .. }
            | Self::UnregisterApp { account, .. }
            | Self::RestartApp { account, .. }
            | Self::InstallPackages { account, .. }
            | Self::AppLog { account, .. }
            | Self::Jobs { account }
            | Self::JobLog { account, .. }
            | Self::Keys { account, .. } => account,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Updates {
    pub core: bool,
    pub plugins: bool,
    pub themes: bool,
}

/// Where a repository was cloned from.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub remote_name: String,
    pub url: String,
}

impl std::fmt::Debug for Source {
    /// People put passwords into addresses, and the log keeps every request.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let place = self.url.rsplit_once('@').map_or(self.url.as_str(), |p| p.1);
        write!(f, "Source({:?} at {place:?})", self.remote_name)
    }
}

/// Values can be passwords.
pub type Environment = BTreeMap<String, Secret>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub name: String,
    pub domain: String,
    /// Below the domain, beginning with a slash.
    pub base_uri: String,
    /// A complete path.
    pub path: String,
    pub production: bool,
    pub enabled: bool,
    pub environment: Environment,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub name: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub production: Option<bool>,
    pub enabled: Option<bool>,
    /// Whether the variables that it has go first.
    pub clear_environment: bool,
    /// Added, or changed.
    pub environment: Environment,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Packages {
    Npm,
    Pip,
}

/// Whose modules: those of CPAN, or those of PEAR.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Perl,
    Php,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Library {
    pub name: String,
    pub version: String,
    /// Only PEAR has one.
    pub about: String,
}

/// A question about a repository. `at` is a branch, a tag or a commit, and empty for what is checked out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    Names,
    /// The newest first. `path` and `find` leave out the commits that have nothing to do with them.
    Commits {
        at: String,
        path: String,
        find: String,
        skip: u32,
    },
    Commit {
        at: String,
    },
    Folder {
        at: String,
        path: String,
    },
    File {
        at: String,
        path: String,
    },
}

/// The answer. It is what a repository says, which can be anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum History {
    Names {
        branches: Vec<String>,
        tags: Vec<String>,
    },
    Commits {
        commits: Vec<Commit>,
        more: bool,
    },
    Commit {
        commit: Commit,
        parents: Vec<String>,
        /// What it changed, as Git writes it.
        changes: String,
        /// Whether there is more than that.
        cut: bool,
    },
    Folder(Vec<Entry>),
    File {
        size: u64,
        /// Nothing if it is not text, or too large.
        text: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Folder,
    File,
    Link,
    /// Another repository.
    Module,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Sites(Vec<Site>),
    /// Something that goes on in the background.
    Started(JobInfo),
    Inspected(Box<(Site, Details)>),
    Address(Secret),
    Repositories(Vec<Repository>),
    History(Box<History>),
    Libraries(Vec<Library>),
    Deployments(Vec<Deployment>),
    Apps(Vec<AppInfo>),
    Jobs(Vec<JobInfo>),
    Text(String),
    Keys(keyring::Found),
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Site {
    pub id: u64,
    pub domain: String,
    pub folder: String,
    pub path: String,
    pub secure: bool,
    /// Empty until the installation is finished.
    pub version: String,
    pub database: Option<String>,
    /// The site that this one is a test copy of.
    pub copy_of: Option<u64>,
    pub made_at: i64,
}

/// What a site says about itself. Its owner can make it say anything.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Details {
    pub title: String,
    pub address: String,
    pub version: String,
    /// The version it could be updated to.
    pub update: Option<String>,
    /// Whether wordpress.org said what is new. Otherwise there may be updates that are not listed.
    pub checked: bool,
    pub plugins: Vec<Extension>,
    pub themes: Vec<Extension>,
    pub administrators: Vec<String>,
    /// Whether search engines are asked to stay away.
    pub hidden: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extension {
    pub name: String,
    pub version: String,
    pub active: bool,
    pub update: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Commit {
    pub identifier: String,
    pub author: String,
    pub date: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repository {
    pub name: String,
    pub root: String,
    pub source: Option<Source>,
    /// Nothing while it is being cloned, or if it cannot be read.
    pub state: Option<RepositoryState>,
    pub last_deployment: Option<(i64, Commit)>,
    pub tasks: Vec<JobInfo>,
    /// Whether the account has a shell, which pushing needs.
    pub shell: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepositoryState {
    /// Nothing for a repository without a working folder.
    pub branches: Option<Vec<String>>,
    pub branch: Option<String>,
    pub head: Option<Commit>,
    pub deployable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deployment {
    pub job: JobInfo,
    pub root: String,
    pub branch: String,
    pub commit: Option<Commit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub app: App,
    pub status: AppStatus,
    /// Nothing if the folder could not be looked at.
    pub folder: Option<AppFolder>,
    pub log: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    #[default]
    Unknown,
    /// Disabled, suspended, or its domain is gone.
    Off,
    Starting,
    Running,
    /// Tried again after a while.
    Failed(String),
}

/// What an app's folder contains.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppFolder {
    /// `node` or `python`. Empty without a file to start.
    pub runtime: String,
    pub npm: bool,
    pub pip: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    InstallSite,
    UpdateSite,
    CopySite,
    RemoveSite,
    CreateRepository,
    UpdateRepository,
    Deploy,
    InstallPackages,
    InstallLibrary,
    RemoveLibrary,
    WebApp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInfo {
    pub id: u64,
    pub kind: JobKind,
    /// A path, or the name of what it works on.
    pub target: String,
    pub queued: f64,
    pub active: Option<f64>,
    pub ended: Option<f64>,
    pub outcome: Option<End>,
    /// What it is doing now, or why it failed.
    pub message: String,
    /// The file in the home directory with everything that it wrote.
    pub log: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Succeeded,
    Failed,
    Canceled,
}

// ---- between the broker and panelkeel-apps ----

/// The user that a job or an app runs as.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Who {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    /// Runs it now and waits. Refused if the user has been stopped at a later number.
    Run {
        epoch: u64,
        who: Who,
        job: Job,
    },
    /// Runs it after the user's other jobs.
    Start {
        id: u64,
        who: Who,
        log: String,
        job: Job,
    },
    Status {
        ids: Vec<u64>,
    },
    Cancel {
        id: u64,
    },
    /// All apps that should be running. Others are stopped.
    Apps(Vec<AppSpec>),
    /// The versions of Node.js that are installed.
    Runtimes,
    /// Ends every job and app of a user.
    Stop {
        epoch: u64,
        uid: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Done,
    Finished(Result<Found, String>),
    Status {
        /// Another one after a restart, when it knows no apps.
        instance: String,
        jobs: BTreeMap<u64, JobStatus>,
        apps: BTreeMap<u64, webapps::Report>,
    },
    /// Versions, with the package managers that each has.
    Runtimes(BTreeMap<String, Vec<String>>),
    Refused(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobStatus {
    pub active: Option<f64>,
    pub ended: Option<f64>,
    pub step: String,
    pub result: Option<Result<Found, String>>,
    pub canceled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSpec {
    pub id: u64,
    /// The name of its socket. Whoever knows it can reach the app through the web
    /// server, because RewriteRule in .htaccess can name any socket.
    pub socket: Secret,
    pub who: Who,
    pub path: String,
    pub base_uri: String,
    pub production: bool,
    pub environment: Environment,
    /// In the home directory.
    pub log: String,
    /// Another number asks for a restart.
    pub generation: u64,
    /// For an application that was built here.
    pub program: Option<webapps::Program>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Database {
    pub name: String,
    pub user: String,
    pub password: Secret,
    /// As WordPress writes it: `localhost`, or with the path of a socket.
    pub host: String,
}

/// Paths are complete, and have been checked to lie in the home directory by
/// name. Links in them lead only where the user may go.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    FindSites {
        folders: Vec<String>,
    },
    InstallSite {
        php: String,
        path: String,
        address: String,
        title: String,
        user: String,
        password: Secret,
        email: String,
        language: String,
        database: Database,
    },
    InspectSite {
        php: String,
        path: String,
    },
    UpdateSite {
        php: String,
        path: String,
        what: Updates,
    },
    /// Makes a file with this name that signs the user in and deletes itself.
    SignIn {
        php: String,
        path: String,
        user: Option<String>,
        file: String,
    },
    /// Deletes that file if nobody has used it.
    RemoveSignIn {
        file: String,
    },
    CopySite {
        php: String,
        from: String,
        to: String,
        address: String,
        database: Database,
        skip: Vec<String>,
    },
    RemoveSite {
        path: String,
    },
    CreateRepository {
        root: String,
        source: Option<Source>,
    },
    ReadRepositories {
        roots: Vec<String>,
    },
    UpdateRepository {
        root: String,
        branch: Option<String>,
        rename_source: Option<(String, String)>,
        source: Option<String>,
    },
    Deploy {
        root: String,
    },
    ReadRepository {
        root: String,
        ask: Read,
    },
    Libraries {
        language: Language,
    },
    FindLibraries {
        language: Language,
        text: String,
    },
    ChangeLibrary {
        language: Language,
        name: String,
        remove: bool,
    },
    LookAtApps {
        paths: Vec<String>,
    },
    InstallPackages {
        path: String,
        kind: Packages,
    },
    /// The end of a file.
    ReadLog {
        path: String,
    },
    Keys(keyring::Work),
    WebApp(webapps::Job),
}

/// A job that ran into its limit ends with this.
pub const TOO_LONG: &str = "The job took too long and was ended.";

/// The result of a job. It comes from a process of the customer, so it is only a claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    Nothing,
    /// Path and version.
    Sites(Vec<(String, String)>),
    Version(String),
    Details(Details),
    /// The address that the site has for itself.
    SignIn {
        address: String,
    },
    Repositories(Vec<Option<RepositoryState>>),
    History(Box<History>),
    Libraries(Vec<Library>),
    Deployed {
        branch: String,
        commit: Commit,
    },
    Apps(Vec<AppFolder>),
    Text(String),
    Keys(keyring::Found),
    WebApp(webapps::Found),
}
