//! Operations on certificates of websites.
//!
//! `account` names the customer that an operation is for. Without it, the
//! operation covers the server and needs an administrator's privilege.

use crate::Secret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Socket for the program that requests certificates. Only its user can open it.
pub const AUTOSSL_SOCKET: &str = "/run/panelkeel/autossl.sock";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Without a key, one that the account already has is used.
    Install {
        account: Option<String>,
        domain: String,
        /// Must be the website's address, if given.
        ip: Option<String>,
        certificate: String,
        key: Option<Secret>,
        chain: String,
    },
    /// Removes the HTTPS site. The certificate stays in the account's storage.
    Uninstall {
        account: Option<String>,
        domain: String,
    },
    Hosts {
        account: Option<String>,
    },
    /// Certificates with their private keys, for the server's administrator.
    HostParts,
    Best {
        account: Option<String>,
        domain: Option<String>,
        certificate: Option<String>,
    },
    Certificates {
        account: Option<String>,
        /// Narrows an administrator's list to one account.
        user: Option<String>,
    },
    AddCertificate {
        account: String,
        name: String,
        certificate: String,
    },
    RemoveCertificate {
        account: String,
        which: Which,
    },
    Keys {
        account: String,
    },
    CreateKey {
        account: String,
        name: String,
        /// Without one, the kind that the account prefers.
        kind: Option<KeyKind>,
    },
    AddKey {
        account: String,
        name: String,
        key: Secret,
    },
    RemoveKey {
        account: String,
        which: Which,
    },
    Requests {
        account: String,
    },
    CreateRequest {
        account: String,
        name: String,
        key_id: String,
        subject: Subject,
    },
    RemoveRequest {
        account: String,
        which: Which,
    },
    /// A key, a request and a self-signed certificate in the server's own storage.
    Generate {
        subject: Subject,
        /// Without one, the server's own choice.
        kind: Option<KeyKind>,
        certificate: bool,
        /// Locks the key.
        passphrase: Option<Secret>,
    },
    AutoProvider,
    /// Asks for a check soon, of one account or all.
    AutoCheck {
        user: Option<String>,
    },
    AutoProblems {
        user: Option<String>,
        domain: Option<String>,
    },
    AutoExcluded {
        user: String,
    },
    AutoExclude {
        user: String,
        change: Change,
        domains: Vec<String>,
    },
    /// Whether the certificate of one name renews by itself.
    AutoStatus {
        user: String,
        domain: String,
    },
    /// Certificates with their keys and chains, and whether browsers accept them.
    Show {
        account: Option<String>,
        /// Narrows an administrator's search to one account.
        user: Option<String>,
        find: Find,
        /// Also in the words of OpenSSL.
        explain: bool,
    },
    ShowKey {
        account: String,
        which: Which,
    },
    ShowRequest {
        account: String,
        which: Which,
    },
    Rename {
        account: String,
        item: Item,
        which: Which,
        name: String,
    },
    /// A self-signed certificate for a key that the account has.
    SelfSign {
        account: String,
        name: String,
        key_id: String,
        subject: Subject,
    },
    /// The certificates of the authorities above this one, as far as the server knows them.
    Chain {
        account: String,
        certificate: String,
    },
    KeyType {
        account: String,
    },
    /// Nothing: what the server uses.
    SetKeyType {
        account: String,
        kind: Option<KeyKind>,
    },
    /// Everything that is stored, of all accounts and of the server itself.
    Items,
    /// Something in the server's own storage, where `Generate` puts it.
    ShowGenerated {
        item: Item,
        id: String,
    },
    RemoveGenerated {
        item: Item,
        id: String,
    },
    /// The name under which a service has the best certificate.
    ServiceName {
        account: Option<String>,
        service: ServiceKind,
        /// The domain that somebody would connect to.
        domain: Option<String>,
    },
    /// Writes the certificates of the mail servers again. Returns the files, for administrators.
    RebuildMail {
        account: Option<String>,
        reload: bool,
    },
    /// Which of these domains are not the account's, or nobody's that the caller sees.
    Foreign {
        account: Option<String>,
        domains: Vec<String>,
    },
    /// Whether an authority would find a file on these websites.
    CheckHttp {
        account: String,
        domains: Vec<String>,
        file: TestFile,
    },
    /// Whether an authority would find a new record in the DNS of these domains.
    CheckDns {
        account: String,
        domains: Vec<String>,
    },
    /// Certificates to install soon, one after the other.
    Enqueue(Vec<Deferred>),
    /// Whether automatic certificates work on this account now.
    AutoProgress {
        user: String,
    },
    AutoSchedule,
    AutoLogs,
    AutoLog {
        /// As `AutoLogs` gives it.
        start: String,
    },
    AutoOptions,
    SetAutoOptions {
        values: BTreeMap<String, bool>,
        /// Those that are not named go back to their defaults.
        reset: bool,
    },
    /// Registers with the authority again.
    AutoRegister {
        /// The name of the authority that is in use.
        provider: String,
    },
    /// Accepted only from the user that requests certificates.
    Agent(AgentOp),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Find {
    Which(Which),
    /// Every certificate that is valid for one of these.
    Domains(Vec<String>),
}

/// The kinds of things that are stored.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Item {
    Key,
    Request,
    Certificate,
}

impl Item {
    /// The documented names.
    pub fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Request => "csr",
            Self::Certificate => "crt",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Key, Self::Request, Self::Certificate].into_iter().find(|i| i.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Panel,
    Mail,
}

/// A certificate that waits for its installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deferred {
    pub user: String,
    pub site: String,
    pub certificate: String,
    pub key: Secret,
    pub chain: String,
}

/// What the program that requests certificates may ask for.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentOp {
    /// Sent before each round, so that the panel knows that automatic certificates work.
    Hello {
        directory: String,
        account: String,
        pid: u32,
    },
    NextWork,
    /// Makes a new key for these names and returns the signing request. The key stays with the broker.
    CreateRequest {
        user: String,
        site: String,
        names: Vec<String>,
    },
    PublishChallenge {
        token: String,
        response: String,
    },
    RemoveChallenge {
        token: String,
    },
    /// Adds the text record for a wildcard name, and waits until the domain's name servers have it.
    PublishRecord {
        user: String,
        site: String,
        /// With the `*.` at its beginning.
        name: String,
        value: String,
    },
    RemoveRecord {
        user: String,
        site: String,
    },
    /// Ends the work on one website. Without a certificate, the next try waits longer.
    Finished {
        user: String,
        site: String,
        certificate: Option<String>,
        problems: Vec<Problem>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    Rsa2048,
    Rsa4096,
    P256,
    P384,
}

impl KeyKind {
    /// The documented names.
    pub const NAMES: &[&str] = &["rsa-2048", "rsa-4096", "ecdsa-prime256v1", "ecdsa-secp384r1"];

    pub fn name(self) -> &'static str {
        Self::NAMES[self as usize]
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Rsa2048, Self::Rsa4096, Self::P256, Self::P384].into_iter().find(|k| k.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Add,
    Remove,
    Replace,
}

/// Names a stored item by its identifier or its friendly name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Which {
    Id(String),
    Name(String),
}

/// Who a certificate is for. Empty fields are left out.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Subject {
    pub domains: Vec<String>,
    pub country: String,
    pub state: String,
    pub locality: String,
    pub organization: String,
    pub unit: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicKey {
    /// Numbers in hexadecimal.
    Rsa { modulus: String, exponent: String, bits: u32 },
    /// The compressed point in hexadecimal.
    Ec { curve: String, point: String },
}

impl PublicKey {
    /// The documented fields that describe a key. The documentation gives null
    /// for the fields of the other algorithm.
    fn describe(&self) -> Vec<(&'static str, Value)> {
        let algorithm = |name: &str| vec![("key_algorithm", json!(name)), ("encryption_algorithm", json!(name))];
        match self {
            Self::Rsa { modulus, exponent, bits } => [
                algorithm("rsaEncryption"),
                vec![
                    ("modulus", json!(modulus)),
                    ("modulus_length", json!(bits)),
                    ("public_exponent", json!(exponent)),
                    ("ecdsa_curve_name", Value::Null),
                    ("ecdsa_public", Value::Null),
                ],
            ]
            .concat(),
            Self::Ec { curve, point } => [
                algorithm("id-ecPublicKey"),
                vec![
                    ("modulus", Value::Null),
                    ("modulus_length", Value::Null),
                    ("public_exponent", Value::Null),
                    ("ecdsa_curve_name", json!(curve)),
                    ("ecdsa_public", json!(point)),
                ],
            ]
            .concat(),
        }
    }
}

fn pick(all: Vec<(&'static str, Value)>, fields: &[&str]) -> Value {
    Value::Object(all.into_iter().filter(|(k, _)| fields.contains(k)).map(|(k, v)| (k.to_owned(), v)).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub user: String,
    pub id: String,
    pub name: String,
    pub created: i64,
    pub domains: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    pub serial: String,
    /// Names such as `commonName`, with their values.
    pub subject: Vec<(String, String)>,
    pub issuer: Vec<(String, String)>,
    pub signature_algorithm: String,
    /// `dv`, `ov` or `ev`, where the certificate says so.
    pub validation: Option<String>,
    pub key: PublicKey,
    pub installed: bool,
    pub automatic: bool,
}

fn attribute(name: &[(String, String)], wanted: &str) -> String {
    name.iter().find(|(k, _)| k == wanted).map(|(_, v)| v.clone()).unwrap_or_default()
}

fn lines(name: &[(String, String)]) -> String {
    name.iter().flat_map(|(k, v)| [k.as_str(), v.as_str()]).collect::<Vec<_>>().join("\n")
}

impl CertificateInfo {
    pub fn common_name(&self) -> String {
        attribute(&self.subject, "commonName")
    }

    /// An object with the given documented fields. Functions differ in which they have.
    pub fn describe(&self, fields: &[&str]) -> Value {
        let mut all = self.key.describe();
        all.extend([
            ("id", json!(self.id)),
            ("friendly_name", json!(self.name)),
            ("created", json!(self.created)),
            ("domain", json!(self.domains.first())),
            ("domains", json!(self.domains)),
            ("domain_owners", json!([self.user])),
            ("domain_is_configured", json!(self.installed as u8)),
            ("not_before", json!(self.not_before)),
            ("not_after", json!(self.not_after)),
            ("is_self_signed", json!(self.self_signed as u8)),
            ("registered", json!(!self.self_signed as u8)),
            ("serial", json!(self.serial)),
            ("subject.commonName", json!(self.common_name())),
            ("subject_text", json!(lines(&self.subject))),
            ("issuer.commonName", json!(attribute(&self.issuer, "commonName"))),
            ("issuer.organizationName", json!(attribute(&self.issuer, "organizationName"))),
            ("issuer_text", json!(lines(&self.issuer))),
            ("signature_algorithm", json!(self.signature_algorithm)),
            ("validation_type", json!(self.validation)),
            ("is_autossl", json!(self.automatic as u8)),
        ]);
        pick(all, fields)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub id: String,
    pub name: String,
    pub created: i64,
    pub key: PublicKey,
}

impl KeyInfo {
    pub fn describe(&self, fields: &[&str]) -> Value {
        let mut all = self.key.describe();
        all.extend([("id", json!(self.id)), ("friendly_name", json!(self.name)), ("created", json!(self.created))]);
        pick(all, fields)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestInfo {
    pub id: String,
    pub name: String,
    pub created: i64,
    pub domains: Vec<String>,
    pub key: PublicKey,
    pub text: String,
}

impl RequestInfo {
    pub fn describe(&self, fields: &[&str]) -> Value {
        let mut all = self.key.describe();
        all.extend([
            ("id", json!(self.id)),
            ("friendly_name", json!(self.name)),
            ("created", json!(self.created)),
            ("commonName", json!(self.domains.first())),
            ("domains", json!(self.domains)),
            ("text", json!(self.text)),
        ]);
        pick(all, fields)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installed {
    pub user: String,
    pub domain: String,
    pub ip: String,
    pub aliases: Vec<String>,
    pub certificate_id: String,
    pub key_id: String,
    /// The site's names that the certificate covers.
    pub covered: Vec<String>,
    pub uncovered: Vec<String>,
    /// Names in the certificate that are not names of the site.
    pub extra: Vec<String>,
    pub replaced: bool,
    pub notes: Vec<String>,
}

/// A website that answers over HTTPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub user: String,
    pub domain: String,
    pub names: Vec<String>,
    pub docroot: String,
    pub ip: String,
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub certificate: CertificateInfo,
    pub certificate_text: String,
}

/// A certificate with what belongs to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bundle {
    pub user: String,
    pub domain: String,
    pub ip: String,
    pub certificate_id: String,
    pub certificate: String,
    pub chain: String,
    pub key_id: String,
    /// Missing if the account holds no matching key.
    pub key: Option<Secret>,
}

/// One generated file and where it is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Generated {
    pub id: String,
    pub path: String,
    pub text: Secret,
}

/// A stored certificate with everything that belongs to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Shown {
    pub info: CertificateInfo,
    pub text: String,
    pub chain: String,
    /// Missing if the account does not have it.
    pub key: Option<Secret>,
    pub ip: String,
    /// Why browsers refuse it, in the words of OpenSSL's constants.
    pub problem: Option<String>,
    pub explained: String,
}

/// One line of the list of everything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredItem {
    /// `root` for the server's own storage.
    pub user: String,
    pub item: Item,
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub created: i64,
    /// Of certificates.
    pub not_after: Option<i64>,
    pub self_signed: bool,
    /// A website uses it.
    pub in_use: bool,
}

/// How well a name and the certificate of a service fit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Match {
    pub domain: String,
    /// The documented name of the way in which they fit, or `none`.
    pub method: String,
    pub not_after: i64,
    pub self_signed: bool,
    pub valid: bool,
    pub wildcard: bool,
}

impl Match {
    /// The documented fields.
    pub fn describe(&self) -> Value {
        json!({
            "cert_match_method": self.method, "cert_valid_not_after": self.not_after,
            "is_currently_valid": self.valid as u8, "is_self_signed": self.self_signed as u8,
            "is_wild_card": self.wildcard as u8, "ssldomain": self.domain,
            "ssldomain_matches_cert": (self.method != "none") as u8,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogHead {
    /// UTC, in ISO 8601, to the millisecond. Names the log.
    pub start: String,
    pub user: String,
    pub in_progress: bool,
    pub provider: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Out,
    Warn,
    Success,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogLine {
    pub at: String,
    pub text: String,
    pub indent: u32,
    pub tone: Tone,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    pub directory: String,
    pub account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Problem {
    pub domain: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatedProblem {
    pub domain: String,
    pub text: String,
    /// UTC, in ISO 8601.
    pub at: String,
    /// The start of the log that tells more.
    #[serde(default)]
    pub log: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AutoStatus {
    /// Whether automatic certificates run on this server.
    pub active: bool,
    pub excluded: bool,
    pub problems: bool,
    pub will_renew: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Work {
    pub user: String,
    /// The website's own name.
    pub site: String,
    pub names: Vec<String>,
    /// Those that the current certificate covers for long enough. A new one
    /// with nothing more than these would be a waste.
    pub covered: Vec<String>,
}

/// What the file is called that an authority looks for, and how it asks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestFile {
    pub characters: String,
    /// How many of them the name has.
    pub count: usize,
    /// Without a dot. Empty: none.
    pub extension: String,
    /// Below the website's folder.
    pub path: String,
    /// The most to follow.
    pub redirects: u32,
    pub agent: String,
}

/// The documented values. The documentation gives none for `redirects` and
/// `agent`, so those are ours.
impl Default for TestFile {
    fn default() -> Self {
        Self {
            characters: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
            count: 100,
            extension: String::new(),
            path: ".well-known/pki-validation".into(),
            redirects: 10,
            agent: "panelkeel-dcv".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpCheck {
    pub domain: String,
    /// Nothing if the file was found.
    pub problem: Option<String>,
    /// Every answer, the last one at the end.
    pub steps: Vec<crate::watch::Step>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsCheck {
    pub domain: String,
    /// Empty: this server has none for the domain.
    pub zone: String,
    /// The text of the test record.
    pub expected: String,
    pub found: Vec<String>,
    pub problem: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Installed(Box<Installed>),
    /// The removed site and its configuration.
    Uninstalled {
        host: Box<Host>,
        configuration: String,
    },
    Hosts(Vec<Host>),
    Bundles(Vec<Bundle>),
    Certificates(Vec<CertificateInfo>),
    Keys(Vec<KeyInfo>),
    KeyCreated {
        info: KeyInfo,
        text: Secret,
    },
    Requests(Vec<RequestInfo>),
    Generated {
        key: Generated,
        request: Generated,
        certificate: Option<Generated>,
        hostname: String,
    },
    /// Nothing if automatic certificates are not running.
    Provider(Option<Provider>),
    Started {
        pid: u32,
    },
    Problems(Vec<DatedProblem>),
    Domains(BTreeSet<String>),
    Status(AutoStatus),
    Work(Option<Work>),
    Request(String),
    Shown(Vec<Shown>),
    KeyShown {
        info: KeyInfo,
        text: Secret,
        explained: Secret,
    },
    RequestShown {
        info: RequestInfo,
        subject: Vec<(String, String)>,
        explained: String,
    },
    Chain {
        /// Of the authority that signed the certificate.
        name: String,
        chain: String,
        domain: String,
    },
    KeyType {
        /// What the account chose.
        own: Option<KeyKind>,
        server: KeyKind,
    },
    Items(Vec<StoredItem>),
    Text(Secret),
    Match(Match),
    Files(Vec<String>),
    HttpChecks(Vec<HttpCheck>),
    DnsChecks(Vec<DnsCheck>),
    Flag(bool),
    /// Seconds since 1970.
    Next(i64),
    Logs(Vec<LogHead>),
    Log(Vec<LogLine>),
    Options(BTreeMap<String, bool>),
    /// To the program that requests certificates: forget the account at the authority and register again.
    Register,
}
