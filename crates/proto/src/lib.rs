//! The messages between unprivileged programs and the root broker.
//!
//! One JSON line per direction and connection. The broker accepts only the
//! operations listed in [`Op`]: never a shell string, never a free path.

pub mod accounts;
pub mod apps;
pub mod backup;
pub mod calendars;
pub mod convert;
pub mod cron;
pub mod customer;
pub mod db;
pub mod delivery;
pub mod dns;
pub mod domains;
pub mod dynamic;
pub mod external;
pub mod features;
pub mod files;
pub mod ftp;
pub mod greylist;
pub mod hooks;
pub mod integration;
pub mod ipv6;
pub mod keyring;
pub mod leech;
pub mod link;
pub mod lists;
pub mod lookup;
pub mod mail;
pub mod mailbox;
pub mod mailserver;
pub mod nodes;
pub mod people;
pub mod personal;
pub mod pg;
pub mod plugins;
pub mod profile;
pub mod protection;
pub mod quota;
pub mod resellers;
pub mod security;
pub mod server;
pub mod session;
pub mod settings;
pub mod setup;
pub mod software;
pub mod ssl;
pub mod stats;
pub mod terminal;
pub mod transfer;
pub mod verify;
pub mod watch;
pub mod web;
pub mod webapps;
pub mod webdisk;
pub mod webserver;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_SOCKET: &str = "/run/panelkeel/broker.sock";
/// Open to every local user, and takes only [`customer::Ask`]. The broker acts
/// only for the account that the peer runs as.
pub const DEFAULT_USER_SOCKET: &str = "/run/panelkeel/user.sock";
pub const MAX_MESSAGE: u64 = 1 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub auth: Auth,
    pub op: Op,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Auth {
    /// Accepted only when the kernel reports that the peer process runs as root.
    LocalRoot,
    /// The account whose function is running. Set by the broker, never by a message.
    LocalUser,
    /// The program that requests certificates. Accepted only from its own user, on its own socket.
    AutoSsl,
    /// The program that asks about sign-ins to other services. Accepted only on its own socket.
    LoginGuard,
    /// The program that carries backups to other servers. Accepted only from its own user, on its own socket.
    Transport,
    /// An API token of the administrator.
    Token {
        user: String,
        token: String,
        ip: IpAddr,
    },
    /// An account's own API token.
    AccountToken {
        user: String,
        token: String,
        ip: IpAddr,
    },
    Password {
        user: String,
        password: String,
        service: session::Service,
        ip: IpAddr,
    },
    /// The second step of a sign-in: the code that belongs to `ticket`, which
    /// the right password gave. Good only for `session::Op::SignIn`.
    Code {
        ticket: String,
        code: String,
        service: session::Service,
        ip: IpAddr,
    },
    /// `security_token` is the `cpsess##########` part of the address.
    Session {
        id: String,
        security_token: String,
        service: session::Service,
        ip: IpAddr,
    },
    /// A login of the web disk or of calendars. Good only for `Op::Dav` and `calendars::Op::Mine`.
    Dav {
        user: String,
        proof: Proof,
        service: DavService,
        ip: IpAddr,
    },
    /// Somebody with a link from a message. Good only for that link.
    Nobody {
        ip: IpAddr,
    },
    /// A single-use sign-in address. Good only for `session::Op::SignIn`.
    SignInAddress {
        id: String,
        security_token: String,
        service: session::Service,
        ip: IpAddr,
    },
    /// An identity that another provider confirmed. Good only for `session::Op::SignIn`.
    External(external::Proven),
    /// The secret address of a dynamic name. Good only for `dynamic::Op::Call`.
    WebCall {
        id: Secret,
        ip: IpAddr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DavService {
    Disk,
    Calendars,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proof {
    Password(Secret),
    /// An answer to a question of the web server, as RFC 7616 describes it.
    Digest {
        question: String,
        answer: String,
    },
}

impl Auth {
    /// Where the request comes from, unless that is this server.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::LocalRoot | Self::LocalUser | Self::AutoSsl | Self::LoginGuard | Self::Transport => None,
            Self::Token { ip, .. }
            | Self::AccountToken { ip, .. }
            | Self::Password { ip, .. }
            | Self::Code { ip, .. }
            | Self::Session { ip, .. }
            | Self::Dav { ip, .. }
            | Self::Nobody { ip }
            | Self::WebCall { ip, .. }
            | Self::SignInAddress { ip, .. }
            | Self::External(external::Proven { ip, .. }) => Some(*ip),
        }
    }
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalRoot => f.write_str("LocalRoot"),
            Self::LocalUser => f.write_str("LocalUser"),
            Self::AutoSsl => f.write_str("AutoSsl"),
            Self::LoginGuard => f.write_str("LoginGuard"),
            Self::Code { ip, .. } => write!(f, "Code(from {ip})"),
            Self::Transport => f.write_str("Transport"),
            // Names are quoted, because a stranger can put line breaks in them.
            Self::Token { user, ip, .. } => write!(f, "Token({user:?} from {ip})"),
            Self::AccountToken { user, ip, .. } => write!(f, "AccountToken({user:?} from {ip})"),
            Self::Password { user, ip, .. } => write!(f, "Password({user:?} from {ip})"),
            Self::Session { id, ip, .. } => write!(f, "Session({:?} from {ip})", session::user_of(id)),
            Self::Dav { user, ip, service, .. } => write!(f, "Dav({user:?} for {service:?} from {ip})"),
            Self::External(p) => write!(f, "External({:?} from {})", p.login, p.ip),
            Self::Nobody { ip } => write!(f, "Nobody(from {ip})"),
            Self::WebCall { ip, .. } => write!(f, "WebCall(from {ip})"),
            Self::SignInAddress { id, ip, .. } => write!(f, "SignInAddress({:?} from {ip})", session::user_of(id)),
        }
    }
}

/// A password that cannot be printed by accident.
#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[hidden]")
    }
}

/// A numeric limit. `None` means unlimited.
pub type Limit = Option<u64>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    pub quota_mb: Limit,
    pub bandwidth_mb: Limit,
    pub addon_domains: Limit,
    pub ftp_accounts: Limit,
    pub mailing_lists: Limit,
    pub parked_domains: Limit,
    pub email_accounts: Limit,
    pub databases: Limit,
    pub subdomains: Limit,
    pub mailbox_quota_mb: Limit,
    pub email_per_hour: Limit,
    pub defer_fail_percentage: Limit,
    pub team_users: u64,
    pub shell: bool,
    pub cgi: bool,
    pub dedicated_ip: bool,
    pub digest_auth: bool,
    pub feature_list: String,
    pub theme: String,
    pub language: String,
    /// Settings that other programs added to packages: by package extension, then by variable.
    #[serde(default)]
    pub extensions: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for Limits {
    /// The documented defaults of `addpkg`.
    fn default() -> Self {
        Self {
            quota_mb: Some(10240),
            bandwidth_mb: Some(1048576),
            addon_domains: Some(0),
            ftp_accounts: None,
            mailing_lists: None,
            parked_domains: Some(0),
            email_accounts: None,
            databases: None,
            subdomains: None,
            mailbox_quota_mb: Some(1024),
            email_per_hour: None,
            defer_fail_percentage: None,
            team_users: 7,
            shell: false,
            cgi: true,
            dedicated_ip: false,
            digest_auth: false,
            feature_list: "default".into(),
            theme: "jupiter".into(),
            language: "en".into(),
            extensions: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchBy {
    User,
    Domain,
    Owner,
    Ip,
    Package,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Search {
    pub by: SearchBy,
    pub text: String,
    pub exact: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    ServerInfo,
    Privileges,
    ListAccounts {
        search: Option<Search>,
    },
    AccountSummary {
        search: Search,
    },
    CheckUsername {
        user: String,
    },
    CreateAccount {
        user: String,
        domain: String,
        password: Option<Secret>,
        contact_email: String,
        package: String,
    },
    SuspendAccount {
        user: String,
        reason: String,
        lock: bool,
        /// FTP goes on working.
        leave_ftp: bool,
    },
    UnsuspendAccount {
        user: String,
    },
    RemoveAccount {
        user: String,
        /// The DNS zones stay, and belong to root.
        keep_dns: bool,
    },
    SetPassword {
        user: String,
        password: Secret,
    },
    ChangePackage {
        user: String,
        package: String,
    },
    ListPackages,
    AddPackage {
        name: String,
        limits: Limits,
    },
    /// Also changes the accounts that have the package.
    EditPackage {
        name: String,
        limits: Limits,
    },
    RemovePackage {
        name: String,
    },
    CreateToken {
        name: String,
        acls: BTreeSet<String>,
        expires_at: Option<i64>,
        allowed_ips: Vec<String>,
    },
    ListTokens,
    RevokeTokens {
        names: Vec<String>,
    },
    Dns(dns::Op),
    Ssl(ssl::Op),
    Db(db::Op),
    Pg(pg::Op),
    Domains(domains::Op),
    Quota(quota::Op),
    Server(server::Op),
    Software(software::Op),
    WebServer(webserver::Op),
    Session(session::Op),
    Mail(mail::Op),
    Files(files::Op),
    Cron(cron::Op),
    Ftp(ftp::Op),
    SshPort,
    Security(security::Op),
    Backup(backup::Op),
    Resellers(resellers::Op),
    Features(features::Op),
    Web(web::Op),
    Stats(stats::Op),
    Accounts(accounts::Op),
    Delivery(delivery::Op),
    MailServer(mailserver::Op),
    Settings(settings::Op),
    Setup(setup::Op),
    Transfer(transfer::Op),
    Apps(apps::Op),
    WebApps(webapps::Op),
    Personal(personal::Op),
    Hooks(hooks::Op),
    Plugins(plugins::Op),
    People(people::Op),
    WebDisk(webdisk::Op),
    Calendars(calendars::Op),
    /// Work on the folder of the web disk or of the calendars that the caller signed in to.
    Dav {
        /// Whose calendars. Without a name, the caller's own.
        of: Option<String>,
        act: files::dav::Act,
    },
    Lists(lists::Op),
    Mailbox(mailbox::Op),
    Ipv6(ipv6::Op),
    Protection(protection::Op),
    Lookup(lookup::Op),
    Terminal(terminal::Op),
    Leech(leech::Op),
    Profile(profile::Op),
    Nodes(nodes::Op),
    External(external::Op),
    Integration(integration::Op),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub user: String,
    pub domain: String,
    pub owner: String,
    pub contact_email: String,
    pub package: String,
    pub limits: Limits,
    pub ip: String,
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub uid: u32,
    pub home: String,
    pub shell: String,
    pub created_at: i64,
    /// `created_at` in the server's time zone, as the API shows it.
    pub created_text: String,
    pub suspension: Option<Suspension>,
    pub outgoing_mail: mail::Outgoing,
    /// From how many messages that failed or wait their share of all counts.
    pub defer_fail_least: u64,
    /// Whether the account takes part in scheduled backups. They can still be off for the whole server.
    pub backup: bool,
    /// Whether a scheduled backup of it exists.
    pub has_backup: bool,
    pub disk_used_mb: u64,
    pub inodes_used: u64,
    /// Whether other accounts can have the same address.
    pub shares_ip: bool,
    /// The linked server that has its mail.
    pub mail_node: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suspension {
    pub reason: String,
    pub at: i64,
    pub locked: bool,
    /// FTP still works.
    #[serde(default)]
    pub ftp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    pub name: String,
    pub acls: BTreeSet<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    ServerInfo {
        hostname: String,
        load: [f64; 3],
    },
    Privileges(BTreeMap<String, bool>),
    Accounts(Vec<AccountInfo>),
    /// `generated_password` is set when the caller did not choose one.
    Created {
        account: Box<AccountInfo>,
        generated_password: Option<Secret>,
        site_published: bool,
        dns: dns::Created,
        /// Why the kernel does not enforce the disk limit.
        quota_problem: Option<String>,
    },
    Packages(BTreeMap<String, Limits>),
    /// The complete name of a new or changed package.
    Package(String),
    Token {
        info: TokenInfo,
        token: Secret,
    },
    Tokens(Vec<TokenInfo>),
    Dns(dns::Reply),
    Ssl(ssl::Reply),
    Db(db::Reply),
    Pg(pg::Reply),
    Domains(domains::Reply),
    Quota(quota::Reply),
    Server(server::Reply),
    Software(software::Reply),
    WebServer(webserver::Reply),
    Session(session::Reply),
    Mail(mail::Reply),
    Files(files::Reply),
    Cron(cron::Reply),
    Ftp(ftp::Reply),
    SshPort(Option<u16>),
    Security(security::Reply),
    Backup(backup::Reply),
    Resellers(resellers::Reply),
    Features(features::Reply),
    Web(web::Reply),
    Stats(stats::Reply),
    Leech(leech::Reply),
    AccountPart(accounts::Reply),
    Delivery(delivery::Reply),
    MailServer(mailserver::Reply),
    Settings(settings::Reply),
    Setup(setup::Reply),
    Transfer(transfer::Reply),
    Apps(apps::Reply),
    WebApps(webapps::Reply),
    Personal(personal::Reply),
    Hooks(hooks::Reply),
    Plugins(plugins::Reply),
    People(people::Reply),
    WebDisk(webdisk::Reply),
    Calendars(calendars::Reply),
    Lists(lists::Reply),
    Mailbox(mailbox::Reply),
    Ipv6(ipv6::Reply),
    Protection(protection::Reply),
    Lookup(lookup::Reply),
    Profile(profile::Reply),
    Nodes(nodes::Reply),
    External(external::Reply),
    Integration(integration::Reply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// Unknown, expired or wrongly used credentials.
    AccessDenied,
    /// Valid credentials without the needed privilege.
    MissingPrivilege(String),
    /// A message for the caller.
    Rejected(String),
}

pub type Outcome = Result<Reply, Failure>;

/// Anything that can carry a request to the broker.
pub trait Broker {
    fn call(&self, request: Request) -> io::Result<Outcome>;
}

pub struct SocketBroker<P>(pub P);

/// A request as it goes over the socket, for callers that do that themselves.
pub fn encode(request: &Request) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    write_message(&mut line, &Sent { request, log: panelkeel_log::current() })?;
    Ok(line)
}

/// The request, and what the log should call it.
#[derive(Serialize)]
struct Sent<'a> {
    #[serde(flatten)]
    request: &'a Request,
    log: Option<panelkeel_log::Context>,
}

/// Reads a request, and what its sender calls it in the log. Trust that name
/// only if the sender is one of the panel's own programs.
pub fn read_request(from: impl Read) -> io::Result<(Request, Option<panelkeel_log::Context>)> {
    #[derive(Deserialize)]
    struct Log {
        log: Option<panelkeel_log::Context>,
    }
    let line = read_line(from, MAX_MESSAGE)?;
    let name = serde_json::from_slice(&line).ok().and_then(|l: Log| l.log);
    Ok((serde_json::from_slice(&line)?, name))
}

impl<P: AsRef<Path>> Broker for SocketBroker<P> {
    fn call(&self, request: Request) -> io::Result<Outcome> {
        let mut stream = UnixStream::connect(self.0.as_ref())?;
        stream.set_read_timeout(Some(patience(&request.op)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(&encode(&request)?)?;
        read_message(&stream, 64 * MAX_MESSAGE)
    }
}

impl<P: AsRef<Path>> SocketBroker<P> {
    /// Like `call`, for operations whose answer comes with an open file.
    pub fn call_with_file(&self, request: Request) -> io::Result<(Outcome, Option<File>)> {
        let mut stream = UnixStream::connect(self.0.as_ref())?;
        stream.set_read_timeout(Some(patience(&request.op)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        write_message(&mut stream, &Sent { request: &request, log: panelkeel_log::current() })?;
        let mut start = [0; 4096];
        let mut space = [const { std::mem::MaybeUninit::uninit() }; rustix::cmsg_space!(ScmRights(1))];
        let mut extra = RecvAncillaryBuffer::new(&mut space);
        let got = recvmsg(&stream, &mut [IoSliceMut::new(&mut start)], &mut extra, RecvFlags::CMSG_CLOEXEC)?;
        let files = extra.drain().filter_map(|m| match m {
            RecvAncillaryMessage::ScmRights(files) => Some(files),
            _ => None,
        });
        let file = files.flatten().next().map(File::from);
        Ok((read_message(start[..got.bytes].chain(&stream), 64 * MAX_MESSAGE)?, file))
    }
}

/// How long an answer can take.
fn patience(op: &Op) -> Duration {
    use backup::Op::{RestoreFile, RestorePart, ValidateDestination};
    Duration::from_secs(match op {
        // The broker has its own limit, which is an administrator's choice.
        Op::Backup(RestoreFile { .. } | RestorePart { .. }) => 7 * 86400,
        Op::Backup(ValidateDestination { .. }) => 180,
        // These ask another server.
        Op::Transfer(
            transfer::Op::Identify { .. }
            | transfer::Op::Create(_)
            | transfer::Op::Try(_)
            | transfer::Op::Analyze { .. }
            | transfer::Op::SignIn { .. }
            | transfer::Op::Switch { .. },
        ) => 420,
        Op::Nodes(_) => 420,
        // Longer than the broker lets hooks run, before and after, so that it answers first.
        _ => 360,
    })
}

/// Writes a message, and hands an open file to the reader with its first byte.
pub fn write_with_file(mut to: &UnixStream, message: &impl Serialize, file: &File) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    let files = [file.as_fd()];
    let mut space = [const { std::mem::MaybeUninit::uninit() }; rustix::cmsg_space!(ScmRights(1))];
    let mut extra = SendAncillaryBuffer::new(&mut space);
    extra.push(SendAncillaryMessage::ScmRights(&files));
    let sent = sendmsg(to, &[IoSlice::new(&line)], &mut extra, SendFlags::NOSIGNAL)?;
    to.write_all(&line[sent..])
}

pub fn write_message(mut to: impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    to.write_all(&line)?;
    to.flush()
}

pub fn read_message<T: for<'a> Deserialize<'a>>(from: impl Read, limit: u64) -> io::Result<T> {
    Ok(serde_json::from_slice(&read_line(from, limit)?)?)
}

fn read_line(from: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    next_line(&mut BufReader::new(from), limit)
}

/// The next message of several.
pub fn next_message<T: for<'a> Deserialize<'a>>(from: &mut impl BufRead, limit: u64) -> io::Result<T> {
    Ok(serde_json::from_slice(&next_line(from, limit)?)?)
}

fn next_line(from: &mut impl BufRead, limit: u64) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    from.take(limit).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message is incomplete or too long"));
    }
    Ok(line)
}
