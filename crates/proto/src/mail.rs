//! Operations on mailboxes, forwarders, automatic answers, filters, spam
//! settings and the DNS records that prove who may send a domain's mail.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `account` is the account that must own what is named. Addresses are complete:
/// `box@domain`, or the account's name alone for its own main mailbox.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Everything that is stored about the account's mail, without secrets.
    Overview {
        account: String,
    },
    /// Measures mailboxes. The account's name is its main mailbox.
    Usage {
        account: String,
        addresses: Vec<String>,
    },
    AddMailbox {
        account: String,
        address: String,
        password: NewPassword,
        quota: Quota,
        /// Sends the settings for mail programs to the new mailbox.
        welcome: bool,
    },
    DeleteMailbox {
        account: String,
        address: String,
        keep_files: bool,
    },
    ChangeMailbox {
        account: String,
        address: String,
        change: Change,
    },
    CheckPassword {
        account: String,
        address: String,
        password: Secret,
    },
    /// Messages that wait because the mailbox's outgoing mail is on hold.
    Held {
        account: String,
        address: String,
        delete: bool,
    },
    AddForwarders {
        account: String,
        address: String,
        to: Vec<Target>,
    },
    DeleteForwarder {
        account: String,
        address: String,
        to: String,
    },
    /// Where mail for addresses that do not exist goes.
    SetDefault {
        account: String,
        domain: String,
        to: Target,
    },
    /// All mail for unknown addresses goes to the same name at another domain.
    ForwardDomain {
        account: String,
        domain: String,
        to: Option<String>,
    },
    SetResponder {
        account: String,
        address: String,
        responder: Option<Responder>,
    },
    StoreFilter {
        account: String,
        /// Without one, the filter works for the whole account.
        address: Option<String>,
        replaces: Option<String>,
        filter: Filter,
    },
    ChangeFilter {
        account: String,
        address: Option<String>,
        name: String,
        change: FilterChange,
    },
    /// These filters first, in this order.
    OrderFilters {
        account: String,
        address: String,
        names: Vec<String>,
    },
    /// Shows what the filters would do with a message.
    TryFilters {
        account: String,
        address: Option<String>,
        message: String,
    },
    SetSpam {
        account: String,
        change: SpamChange,
    },
    ClearSpam {
        account: String,
    },
    SetRouting {
        account: String,
        domain: String,
        routing: Routing,
    },
    /// Sends all mail of domains to other mail servers, whatever their DNS says. None ends that.
    /// Without an account it is the administrator's choice, for any domain.
    SetRedirects {
        account: Option<String>,
        redirects: Vec<(String, Option<String>)>,
    },
    /// Writes the mail server's files again, also those that somebody changed by hand.
    WriteFiles,
    Folders {
        account: String,
        address: String,
    },
    Expunge {
        account: String,
        address: String,
        folder: Folder,
        query: String,
    },
    EndSessions {
        account: String,
    },
    /// Sends the settings for mail programs.
    SendSettings {
        account: String,
        address: String,
        to: String,
    },
    /// The records and keys of domains. An administrator may leave out the account.
    Domains {
        account: Option<String>,
        /// None means all of the account.
        domains: Vec<String>,
        action: DomainAction,
    },
    CheckDomains {
        account: Option<String>,
        domains: Vec<String>,
    },

    /// What is kept of the mail that passes, for each domain.
    Archives {
        account: String,
    },
    /// A kind of mail that is not named stays as it is.
    SetArchives {
        account: String,
        /// None: what domains get that the account adds later.
        domains: Option<Vec<String>>,
        keep: BTreeMap<Stream, Option<i64>>,
    },
    /// What the spam filter looks for, with its usual scores.
    SpamTests {
        account: String,
    },

    // ---- for administrators ----
    SetAccountOutgoing {
        account: String,
        outgoing: Outgoing,
    },
    /// Where the mail of a system user goes instead of its own mailbox. None: back to it.
    ForwardUser {
        account: String,
        to: Vec<String>,
    },
    UserForward {
        account: String,
    },
    Queue,
    /// Writes the account's mail settings to the servers' files again.
    Reapply {
        account: String,
    },
    /// Makes the account's messages and folders its own again: nobody else may read them.
    RepairFiles {
        account: String,
    },
    DefaultDmarc,
    SetDefaultDmarc(Option<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Incoming,
    Outgoing,
    Lists,
}

impl Stream {
    pub const ALL: [Stream; 3] = [Stream::Incoming, Stream::Outgoing, Stream::Lists];

    /// The published name, also of the folders.
    pub fn name(self) -> &'static str {
        match self {
            Stream::Incoming => "incoming",
            Stream::Outgoing => "outgoing",
            Stream::Lists => "mailman",
        }
    }
}

/// For how many days each kind of mail is kept. 0 or less: forever. What is not in it is not kept.
pub type Archive = BTreeMap<Stream, i64>;

/// Where the archive of a domain is, below the home directory.
pub const ARCHIVES: &str = "mail/archive";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpamTest {
    pub name: String,
    /// `body`, `header` and so on, as the filter's own rules call it.
    pub kind: String,
    /// Whether a part of the program decides, and not a pattern.
    pub program: bool,
    pub score: f64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewPassword {
    Plain(Secret),
    Hash(Secret),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quota {
    Default,
    Unlimited,
    Mb(u64),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Password(Secret),
    Quota(Quota),
    /// Whether signing in is refused.
    SuspendLogin(bool),
    /// Whether new mail is refused.
    SuspendIncoming(bool),
    Outgoing(Outgoing),
    /// Whether mail to `box+folder@domain` creates the folder.
    AutoCreate(bool),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outgoing {
    #[default]
    Allowed,
    /// Accepted, and kept in the queue.
    Held,
    Refused,
}

/// Where a forwarder leads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Address(String),
    /// The main mailbox of the account.
    User(String),
    /// Refuse, with a message for the sender.
    Fail(String),
    Discard,
    /// A program in the account's home directory, with its arguments.
    Pipe(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Responder {
    pub from: String,
    pub subject: String,
    pub body: String,
    pub html: bool,
    /// Hours before the same person gets another answer. 0 answers every message.
    pub interval: u32,
    /// Unix times. 0 means no limit.
    pub start: i64,
    pub stop: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Filter {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<Rule>,
    pub actions: Vec<Action>,
}

/// The texts of the published API, such as `$header_from:` and `contains`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub part: String,
    #[serde(rename = "match")]
    pub operator: String,
    pub value: String,
    /// How the next rule is joined to this one: whether both must match.
    pub and: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Deliver(String),
    Save(String),
    Pipe(String),
    Fail,
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterChange {
    Enable,
    Disable,
    Delete,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpamChange {
    Enabled(bool),
    /// Whether spam goes to a folder of its own.
    Folder(bool),
    /// Delete spam from this score, in tenths. For the account, or for one mailbox.
    DeleteFrom {
        address: Option<String>,
        score: Option<u32>,
    },
    /// No values removes the setting.
    Preference {
        name: String,
        values: Vec<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Spam {
    pub enabled: bool,
    pub folder: bool,
    /// In tenths.
    pub delete_from: Option<u32>,
    pub preferences: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Routing {
    /// Follows the MX records of the domain's zone on this server.
    #[default]
    Auto,
    Local,
    Secondary,
    Remote,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Folder {
    Name(String),
    Guid(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainAction {
    /// Creates missing keys, without publishing them.
    EnsureKeys,
    /// Publishes the record of the key, and signs from then on.
    EnableDkim,
    DisableDkim,
    /// One key for each domain.
    InstallKeys(Vec<Secret>),
    Keys,
    /// One record for each domain.
    Spf(Vec<String>),
    /// The usual record, for domains that have none.
    UsualSpf,
    RemoveSpf,
    Dmarc(String),
    /// The server's record, for domains that have none.
    UsualDmarc,
    RemoveDmarc,
}

/// The SPF record of a domain whose mail only this server sends.
pub fn usual_spf(ip: impl std::fmt::Display) -> String {
    format!("v=spf1 +a +mx +ip4:{ip} ~all")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mailbox {
    pub address: String,
    /// None is unlimited.
    pub quota_mb: Option<u64>,
    pub login_suspended: bool,
    pub incoming_suspended: bool,
    pub outgoing: Outgoing,
    pub auto_create: bool,
    /// In tenths. None follows the account.
    pub delete_spam_from: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Domain {
    pub name: String,
    /// As the forwarding file has it: an address, a user, `:fail: text`, `:blackhole:` or `|program`.
    pub default: String,
    pub forward_to: Option<String>,
    pub routing: Routing,
    /// What the server does now. Never `Auto`.
    pub detected: Routing,
    /// Why the detection could not decide.
    pub warning: Option<String>,
    /// Whether the zone here has these records.
    pub dkim: bool,
    pub spf: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    /// The name that mail programs connect to. Empty: no mail server is set up.
    pub host: String,
    /// The account's own domain comes first.
    pub domains: Vec<Domain>,
    pub mailboxes: Vec<Mailbox>,
    /// Address and destination, one pair for each destination.
    pub forwarders: Vec<(String, String)>,
    pub responders: BTreeMap<String, Responder>,
    pub filters: Vec<Filter>,
    pub mailbox_filters: BTreeMap<String, Vec<Filter>>,
    pub spam: Spam,
    pub outgoing: Outgoing,
    /// In MB.
    pub default_quota: u64,
    pub largest_quota: u64,
    pub main_auto_create: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub address: String,
    pub bytes: u64,
    /// When a message last came or changed, as a Unix time. 0: never.
    pub changed: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FolderStatus {
    pub guid: String,
    pub name: String,
    pub messages: u64,
    pub bytes: u64,
}

/// What was done for one domain, or why not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainResult {
    pub domain: String,
    pub done: bool,
    pub message: String,
}

/// Judged by the domain's zone on this server only. The broker has no network to ask others.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainCheck {
    pub domain: String,
    /// Why nothing could be judged.
    pub error: Option<String>,
    /// The server's address for the domain's mail.
    pub ip: String,
    /// None: this server has no key.
    pub dkim_expected: Option<String>,
    pub dkim: Vec<String>,
    pub spf: Vec<SpfRecord>,
    pub spf_expected: String,
    pub dmarc: Vec<String>,
    pub dmarc_valid: bool,
    pub dmarc_suggested: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpfRecord {
    pub text: String,
    /// `PASS`, `FAIL` and so on, as in RFC 7208.
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Queued {
    pub id: String,
    pub frozen: bool,
    pub sender: String,
    pub recipients: Vec<String>,
    pub size: u64,
    pub time: i64,
    /// The account that sent it.
    pub account: Option<String>,
    /// The mailbox that signed in to send it.
    pub sign_in: Option<String>,
    /// Frozen because outgoing mail was on hold.
    pub held: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Overview(Box<Overview>),
    Usage(Vec<Usage>),
    Fits(bool),
    Count(u64),
    Folders(Vec<FolderStatus>),
    Domains(Vec<DomainResult>),
    /// Domain and private key.
    Keys(Vec<(String, Secret)>),
    Checks(Vec<DomainCheck>),
    Queue(Vec<Queued>),
    Archives {
        /// Domain, what is kept, and its size.
        domains: Vec<(String, Archive, u64)>,
        default: Archive,
        /// Whether this server has mailing lists.
        lists: bool,
    },
    SpamTests(Vec<SpamTest>),
    Repaired {
        changed: u64,
        /// What belongs to another user, which only that one can change.
        foreign: u64,
    },
    /// What Exim says about a test: the result, then its reasoning.
    Trial {
        result: String,
        reasoning: String,
    },
    /// Where the mail of each domain went before.
    Redirected(Vec<(String, Option<String>)>),
    /// Forward destinations of a system user, or the default DMARC record.
    Texts(Vec<String>),
}

impl DomainCheck {
    /// The published names: `VALID`, `MISSING` and so on.
    pub fn dkim_state(&self) -> &'static str {
        // Without the spaces that a record may have.
        let key = |text: &str| -> Option<String> {
            let value = text.split(';').filter_map(|t| t.split_once('=')).find(|(k, _)| k.trim() == "p")?.1;
            Some(value.split_whitespace().collect::<String>()).filter(|k| !k.is_empty())
        };
        match (&self.error, &self.dkim_expected, &self.dkim[..]) {
            (Some(_), ..) => "ERROR",
            (_, None, _) => "NOPUB",
            (_, _, []) => "MISSING",
            (_, Some(expected), [one]) => match key(one) {
                Some(k) if one.starts_with("v=DKIM1") => {
                    if key(expected) == Some(k) {
                        "VALID"
                    } else {
                        "MISMATCH"
                    }
                }
                _ => "MALFORMED",
            },
            _ => "MULTIPLE",
        }
    }

    pub fn spf_state(&self) -> &'static str {
        match (&self.error, &self.spf[..]) {
            (Some(_), _) => "ERROR",
            (_, []) => "MISSING",
            (_, [one]) => match one.result.as_str() {
                "PASS" => "VALID",
                // It depends on zones that are not here. That is not known to be wrong.
                "TEMPERROR" => "ERROR",
                _ => "MISMATCHED",
            },
            _ => "MULTIPLE",
        }
    }

    pub fn spf_error(&self) -> Option<&str> {
        let undecided = self.spf.first().filter(|_| self.spf_state() == "ERROR").and_then(|r| r.reason.as_deref());
        self.error.as_deref().or(undecided)
    }
}
