//! Operations on DNS zones and records.

use crate::Secret;
use serde::{Deserialize, Deserializer, Serialize};

/// `account` is set for a customer call: then only that account's zones exist.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    ListZones,
    /// Creates a zone. `owner` is an account or root.
    AddZone {
        zone: String,
        ip: String,
        ipv6: Option<String>,
        template: Template,
        owner: Option<String>,
    },
    RemoveZone {
        zone: String,
    },
    /// Back to the default records. TXT records stay.
    ResetZone {
        zone: Option<String>,
        owner: Option<String>,
    },
    /// Every line of the zone, for `parse_dns_zone` and `DNS::parse_zone`.
    ParseZone {
        account: Option<String>,
        zone: String,
    },
    /// The records only, in plain text.
    Records {
        account: Option<String>,
        zone: String,
        only_mx: bool,
    },
    /// Line indexes count from 0 and all refer to the zone before the edit.
    EditZone {
        account: Option<String>,
        zone: String,
        /// Refused if the zone has another serial number. `None` skips the check.
        serial: Option<u64>,
        add: Vec<Record>,
        edit: Vec<Record>,
        remove: Vec<u32>,
    },
    /// Names whose address follows the one who calls.
    Dynamic(crate::dynamic::Op),
    /// `ResetZone` for a customer.
    ResetOwnZone {
        account: String,
        zone: String,
    },
    /// The zone file as it is.
    ZoneText {
        zone: String,
    },
    /// Which zone here has this name, and whether it is for this server to answer.
    Authority {
        account: Option<String>,
        name: String,
    },
    /// The names that the panel makes in a new zone.
    UsualNames {
        account: String,
        domain: String,
    },
    /// What new zones hold.
    Templates,
    /// Without a text, a template of your own goes, and one of ours is as it was.
    SetTemplate {
        name: String,
        text: Option<String>,
    },
    /// The time to live of every record in these zones.
    SetTtl {
        zones: Vec<String>,
        ttl: u32,
    },
    /// Writes the name server's files again where they differ, and removes those of zones that are gone.
    CleanUp,
    /// The name servers that the zones here name, and which zones name each.
    NameServerReport,
    /// Servers that copy zones from each other. Only for administrators.
    Partner(PartnerOp),
    NameServers,
    /// Changes the entries that are set.
    SetNameServers([Option<String>; 4]),
    /// How a zone is signed.
    Signing {
        account: Option<String>,
        zone: String,
    },
    ChangeSigning {
        account: Option<String>,
        zone: String,
        change: SigningChange,
    },
    /// Only for administrators.
    PrivateKey {
        account: Option<String>,
        zone: String,
        id: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PartnerOp {
    List,
    Zones {
        id: String,
    },
    Add {
        name: String,
        address: String,
        port: Option<u16>,
        /// The partner gets our zones.
        sends: bool,
        /// We take the partner's zones.
        receives: bool,
        /// The one that the partner showed. Without it, we make one for the partner.
        key: Option<Secret>,
    },
    /// Changes what is set.
    Change {
        id: String,
        name: Option<String>,
        address: Option<String>,
        port: Option<u16>,
        sends: Option<bool>,
        receives: Option<bool>,
    },
    Remove {
        id: String,
    },
    /// Looks for new zones now, and lists.
    Check,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartnerInfo {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub sends: bool,
    pub receives: bool,
    /// How many zones we have from there, and how many we did not take.
    pub zones: usize,
    pub refused: usize,
    /// When its list last changed here, in seconds since 1970. `None` if it never came.
    pub news: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SigningChange {
    /// New keys for a zone that has none.
    Start {
        keys: Vec<NewKey>,
        nsec3: Option<Nsec3>,
    },
    /// Removes all keys.
    Stop,
    Add(NewKey),
    Import {
        kind: KeyKind,
        key: Secret,
    },
    Activate {
        id: u32,
    },
    Deactivate {
        id: u32,
    },
    Remove {
        id: u32,
    },
    /// `None` is NSEC.
    Denial(Option<Nsec3>),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// Signs the keys. The parent zone has its digest.
    Ksk,
    /// Signs the records.
    Zsk,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    pub kind: KeyKind,
    /// The number of the algorithm.
    pub algorithm: u8,
    /// `None` is the usual size.
    pub bits: Option<u16>,
    pub active: bool,
}

/// How the name server proves that a name does not exist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nsec3 {
    pub iterations: u16,
    /// Hexadecimal. Empty for none.
    pub salt: String,
    pub narrow: bool,
    pub opt_out: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Signing {
    pub keys: Vec<Key>,
    /// `None` is NSEC.
    pub nsec3: Option<Nsec3>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Key {
    pub id: u32,
    /// CSK, KSK or ZSK. The name server says CSK if the key does the work of both.
    pub kind: String,
    pub flags: u16,
    pub tag: u16,
    pub algorithm: u8,
    pub bits: u16,
    pub active: bool,
    /// Seconds since 1970. 0 if the panel did not make the key.
    pub created: i64,
    /// The value of the DNSKEY record.
    pub dnskey: String,
    /// The algorithm and the digest of each DS record for the parent zone.
    pub digests: Vec<(u8, String)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    Standard,
    /// `standard`, with `ftp` on the server's shared address.
    StandardVirtualFtp,
    /// Only an address for the domain itself.
    Simple,
    /// One that the administrator made.
    Own(String),
}

impl Template {
    pub fn named(name: &str) -> Self {
        match name {
            "standard" => Self::Standard,
            "standardvirtualftp" => Self::StandardVirtualFtp,
            "simple" => Self::Simple,
            _ => Self::Own(name.into()),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Standard => "standard",
            Self::StandardVirtualFtp => "standardvirtualftp",
            Self::Simple => "simple",
            Self::Own(name) => name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateText {
    pub name: String,
    pub text: String,
    /// One that every server has.
    pub built_in: bool,
    /// The administrator wrote this text.
    pub changed: bool,
    /// How many zones return to it when they are reset.
    pub zones: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Authority {
    pub zone: String,
    /// As the zone names them.
    pub nameservers: Vec<String>,
    /// Whether one of them is this server, as far as its settings say.
    pub local: bool,
}

/// A record as a caller writes it. The field names are those of the mass edit functions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The record to replace. Only in edits.
    #[serde(default, deserialize_with = "maybe_number", skip_serializing_if = "Option::is_none")]
    pub line_index: Option<u32>,
    pub dname: String,
    #[serde(deserialize_with = "number")]
    pub ttl: u32,
    pub record_type: String,
    #[serde(deserialize_with = "texts")]
    pub data: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Number(u64),
    Text(String),
}

/// A number, or a number in quotes as many clients send it.
fn number<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    match Scalar::deserialize(d)? {
        Scalar::Number(n) => n.try_into().ok(),
        Scalar::Text(t) => t.parse().ok(),
    }
    .ok_or_else(|| serde::de::Error::custom("not a valid number"))
}

fn maybe_number<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    number(d).map(Some)
}

fn texts<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let all = Vec::<Scalar>::deserialize(d)?;
    Ok(all
        .into_iter()
        .map(|s| match s {
            Scalar::Number(n) => n.to_string(),
            Scalar::Text(t) => t,
        })
        .collect())
}

/// Reads the parameters shared by `mass_edit_dns_zone` and `DNS::mass_edit_zone`.
pub fn mass_edit(
    account: Option<String>,
    zone: &str,
    serial: &str,
    add: &[String],
    edit: &[String],
    remove: &[String],
) -> Result<Op, String> {
    fn items(name: &str, all: &[String]) -> Result<Vec<Record>, String> {
        let read = |text: &String| {
            // The documentation's own example has the shell's quotes in the URL.
            let bare = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')).unwrap_or(text);
            serde_json::from_str(bare).map_err(|e| format!("“{name}” is not a valid record: {e}"))
        };
        all.iter().map(read).collect()
    }
    Ok(Op::EditZone {
        account,
        zone: zone.into(),
        serial: Some(serial.parse().map_err(|_| "“serial” must be a whole number.")?),
        add: items("add", add)?,
        edit: items("edit", edit)?,
        remove: remove
            .iter()
            .map(|r| r.parse().map_err(|_| "“remove” must be a line index.".to_owned()))
            .collect::<Result<_, _>>()?,
    })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Zones(Vec<String>),
    /// `served` is false if no name server is running that could answer for the zone.
    Changed {
        serial: u32,
        served: bool,
    },
    Lines(Vec<Line>),
    Records {
        serial: u32,
        records: Vec<StoredRecord>,
    },
    NameServers([String; 4]),
    Cleaned {
        /// Zones whose files were missing or not as they should be.
        repaired: Vec<String>,
        /// Files that belonged to no zone.
        removed: Vec<String>,
        served: bool,
    },
    NameServerReport(Vec<NameServerUse>),
    Dynamic(crate::dynamic::Reply),
    /// In base64, like the lines, because a zone can hold any byte.
    Text(String),
    Authority(Authority),
    /// Without the final period.
    Names(Vec<String>),
    Templates(Vec<TemplateText>),
    /// `ready` is false if the name server is not set up for copying.
    Partners {
        ready: bool,
        partners: Vec<PartnerInfo>,
    },
    PartnerZones {
        zones: Vec<String>,
        /// With the reason.
        refused: Vec<(String, String)>,
    },
    /// The key is only here if we made it, and only this once.
    PartnerAdded {
        id: String,
        key: Option<Secret>,
    },
    Done,
    Signing(Signing),
    /// The new key, if there is one: the one that signs the keys if there are two.
    SigningChanged {
        key: Option<u32>,
    },
    PrivateKey(Secret),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameServerUse {
    pub name: String,
    /// As far as a zone on this server knows it.
    pub address: Option<String>,
    /// Whether new zones of this server get it.
    pub configured: bool,
    pub zones: Vec<String>,
}

/// One item of a zone file, serialised as the parse functions document it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Line {
    pub line_index: u32,
    #[serde(flatten)]
    pub kind: LineKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum LineKind {
    Record { dname_b64: String, ttl: u32, record_type: String, data_b64: Vec<String> },
    Control { text_b64: String },
    Comment { text_b64: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRecord {
    /// Counted from 0.
    pub line_index: u32,
    pub lines: u32,
    /// Complete, with the final period, like every host name in `data`.
    pub name: String,
    pub ttl: u32,
    pub record_type: String,
    /// Bytes that are not UTF-8 are replaced here. `Lines` has them all.
    pub data: Vec<String>,
}

/// What a new account learns about its DNS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Created {
    /// Name and address. The address is empty where it is not known.
    pub nameservers: [(String, String); 4],
    pub served: bool,
}
