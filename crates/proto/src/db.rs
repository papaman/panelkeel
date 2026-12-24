//! Operations on databases and database users.

use crate::{Secret, link};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// In every customer operation `account` is the account that must own what is named.
/// Operations with an optional account are for administrators, who may leave it out.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Every database and database user the panel manages. For administrators.
    Everything,
    /// The database server. An administrator may leave out the account.
    Server {
        account: Option<String>,
    },
    /// The databases of one account, for administrators who only need to look.
    Overview {
        account: String,
    },
    Restrictions {
        account: String,
    },
    /// Databases with their sizes.
    Databases {
        account: String,
    },
    Users {
        account: String,
    },
    CreateDatabase {
        account: String,
        name: String,
        prefix_size: u8,
    },
    DeleteDatabase {
        account: String,
        name: String,
    },
    RenameDatabase {
        account: Option<String>,
        from: String,
        to: String,
    },
    CreateUser {
        account: String,
        name: String,
        password: Secret,
        prefix_size: u8,
    },
    DeleteUser {
        account: String,
        name: String,
    },
    RenameUser {
        account: Option<String>,
        from: String,
        to: String,
    },
    SetPassword {
        account: Option<String>,
        name: String,
        password: Secret,
    },
    Privileges {
        account: String,
        database: String,
        user: String,
    },
    /// Replaces the user's privileges on the database. An empty list revokes them.
    SetPrivileges {
        account: String,
        database: String,
        user: String,
        privileges: Vec<String>,
    },
    /// Makes the server match the panel's record again.
    Reapply {
        account: String,
    },
    Check {
        account: String,
        name: String,
        repair: bool,
    },
    Routines {
        account: String,
        user: Option<String>,
    },
    DumpSchema {
        account: String,
        name: String,
    },
    /// Creates a randomly named database and user.
    Setup {
        account: String,
        prefix: String,
    },
    /// The other computers from which the account's database users may connect.
    Hosts {
        account: String,
    },
    AddHost {
        account: String,
        host: String,
    },
    SetHostNote {
        account: String,
        host: String,
        note: String,
    },
    RemoveHost {
        account: String,
        host: String,
    },
    /// Changes the panel's own settings file of the database server. No value removes a setting.
    ChangeSettings {
        settings: Vec<Setting>,
    },
    /// Lets the server's root user sign in with a password too.
    SetRootPassword {
        password: Secret,
    },
    /// Settings that would suit this server better.
    Advice,
    /// The settings that `ChangeSettings` can change, with their values now.
    Settings,
    /// Prepares a web tool for the account's databases and tells where it listens.
    OpenTool {
        account: String,
        tool: Tool,
    },
    /// Whether the caller may still use the account's web tools.
    ToolInUse {
        account: String,
    },
    /// The database servers that the panel knows, this machine's own included.
    Servers,
    AddServer {
        name: String,
        server: Server,
    },
    /// The same, with a user that the panel makes there over SSH.
    AddServerOverSsh {
        name: String,
        host: String,
        port: u16,
        user: String,
        login: SshLogin,
        root: Option<link::Root>,
    },
    /// What is left out stays.
    EditServer {
        name: String,
        host: Option<String>,
        port: Option<u16>,
        user: Option<String>,
        password: Option<Secret>,
        note: Option<String>,
    },
    RemoveServer {
        name: String,
    },
    /// Signs in there and looks whether the panel can use it.
    TestServer {
        name: String,
    },
    /// Tests it, and then makes all new databases there.
    UseServer {
        name: String,
    },
    /// The last or running change of the server.
    ServerChange,
    /// The versions of the database server that this machine can have.
    Versions,
    /// Without a version it only looks whether an upgrade would work.
    StartUpgrade {
        version: Option<String>,
    },
    UpgradeStatus {
        id: String,
    },
    /// What the server does now, for all accounts.
    Processes,
    /// Databases and users on the server that no account owns.
    Unowned,
    /// Gives some of them to an account.
    Adopt {
        account: String,
        databases: Vec<String>,
        users: Vec<String>,
    },
    /// Computers from which the users of every account may connect.
    CommonHosts,
    SetCommonHosts {
        hosts: Vec<String>,
    },
}

/// How to reach another database server, and its user with all privileges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Secret,
    /// Where the entry comes from, for people.
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshLogin {
    Password(Secret),
    /// A file on this machine that only root can change.
    Key {
        file: String,
        passphrase: Secret,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownServer {
    pub name: String,
    /// The one on this machine. It has no password.
    pub local: bool,
    pub active: bool,
    pub server: Server,
    /// As of the last test. Empty if there was none.
    pub version: String,
    pub supported: bool,
    /// Databases of accounts there.
    pub databases: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Progress {
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub name: String,
    pub started: i64,
    pub ended: Option<i64>,
    pub progress: Progress,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub server: String,
    pub started: i64,
    pub ended: Option<i64>,
    pub progress: Progress,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub id: u64,
    pub user: String,
    pub host: String,
    pub database: Option<String>,
    pub command: String,
    pub seconds: u64,
    pub state: Option<String>,
    pub statement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Database {
    pub name: String,
    pub owner: String,
    /// Only where the operation measures it.
    pub bytes: Option<u64>,
    /// Users with at least one privilege on it.
    pub users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseUser {
    pub name: String,
    pub owner: String,
    pub databases: Vec<String>,
}

/// One message of a table check or repair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableMessage {
    pub table: String,
    pub kind: String,
    pub text: String,
}

/// One line of the server's settings, as `update_sql_config` names its parts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub section: String,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub remove: bool,
}

/// Programs that show databases in a browser. Each knows one kind of server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    PhpMyAdmin,
    Adminer,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CurrentSetting {
    pub name: String,
    /// As the server gives it, sizes in bytes.
    pub value: String,
    /// Set through the panel.
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advice {
    pub name: String,
    pub value: String,
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// Hosts and their notes.
    Hosts(BTreeMap<String, String>),
    /// Whether the server listens on the network at all.
    HostAdded {
        open: bool,
    },
    /// Views, routines and similar that were made from the host and no longer work.
    HostRemoved {
        broken: u64,
    },
    /// Whether the server already uses the settings.
    SettingsChanged {
        in_use: bool,
    },
    Advice(Vec<Advice>),
    Settings(Vec<CurrentSetting>),
    /// The socket of the PHP processes that run the tool as the account's user.
    Tool {
        socket: String,
    },
    /// The active server, which is always MariaDB. The version is only the number, such as 10.11.14.
    Server {
        version: String,
        /// As programs name it, and whether it is another machine.
        host: String,
        remote: bool,
    },
    Servers(Vec<KnownServer>),
    /// One that was made over SSH, with the fingerprint of the other machine's key.
    ServerMade {
        server: KnownServer,
        fingerprint: String,
        /// The server there does not listen on the network yet.
        closed: bool,
    },
    ServerChange(Option<Change>),
    /// `major.minor`, the installed one first. `last` is the last upgrade or check.
    Versions {
        versions: Vec<String>,
        last: Option<String>,
    },
    UpgradeStarted {
        id: String,
        pid: u32,
    },
    Upgrade {
        progress: Progress,
        log: String,
        errors: String,
    },
    Processes(Vec<Process>),
    Unowned {
        databases: Vec<String>,
        users: Vec<String>,
    },
    Restrictions {
        prefix: String,
        database_length: u64,
        user_length: u64,
    },
    Everything {
        databases: Vec<Database>,
        users: Vec<DatabaseUser>,
    },
    Databases(Vec<Database>),
    Users(Vec<DatabaseUser>),
    Names(Vec<String>),
    Tables(Vec<TableMessage>),
    Text(String),
    Setup {
        database: String,
        user: String,
        password: Secret,
        port: u16,
    },
}
