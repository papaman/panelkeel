//! What became of messages: from the mail server's log, and by asking it where
//! an address leads.

use serde::{Deserialize, Serialize};

/// Without an account the question is about every account that the caller reaches.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Search {
        account: Option<String>,
        filter: Filter,
    },
    /// One row for each sender, of an account or of all.
    Senders {
        account: Option<String>,
        filter: Filter,
    },
    /// How many different addresses each sender wrote to.
    Recipients {
        account: String,
        start: i64,
        end: i64,
    },
    /// How many different pairs of sender and recipient each account had.
    Pairs {
        start: i64,
        end: i64,
    },
    /// The whole server at work.
    Summary {
        start: i64,
        end: i64,
    },
    /// Where a message to this address would go. An administrator may leave out the account.
    Trace {
        account: Option<String>,
        address: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Success,
    Defer,
    Failure,
    /// Accepted, and nothing has happened yet.
    InProgress,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Success, Kind::Defer, Kind::Failure, Kind::InProgress];

    /// The published name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Success => "success",
            Kind::Defer => "defer",
            Kind::Failure => "failure",
            Kind::InProgress => "inprogress",
        }
    }
}

/// Which deliveries count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Where {
    #[default]
    Everywhere,
    Remote,
    Local,
    /// All to other servers, and whatever did not work.
    RemoteOrFailed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Filter {
    /// Empty: all.
    pub kinds: Vec<Kind>,
    pub place: Where,
    /// The newest ones of each kind. 0: as many as there are.
    pub most: usize,
    /// Unix times. An end of 0 is now.
    pub start: i64,
    pub end: i64,
    /// Part of the text. The case does not matter.
    pub sender: String,
    pub recipient: String,
    /// The server that sent or received.
    pub host: String,
    pub id: String,
    /// The name of an account that sent or received. Complete.
    pub user: String,
}

/// One attempt to deliver a message to one address, or a message that was refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delivery {
    pub kind: Kind,
    pub time: i64,
    pub sent: i64,
    /// Empty: the server did not accept the message.
    pub id: String,
    pub sender: String,
    /// As the sender wrote it.
    pub recipient: String,
    /// Where forwarders led.
    pub delivered_to: String,
    /// The account that sent it. Empty: somebody elsewhere. `root`: the system itself.
    pub user: String,
    /// The account that the recipient's address belongs to, if any.
    pub delivery_user: String,
    /// How the sender proved to be allowed: a method of signing in, or `localuser` for a program.
    pub auth: String,
    /// The mailbox or account that signed in.
    pub sign_in: String,
    pub sender_host: String,
    pub sender_ip: String,
    pub host: String,
    pub ip: String,
    pub router: String,
    pub transport: String,
    pub remote: bool,
    pub message: String,
    pub size: u64,
    /// In tenths of a point.
    pub spam: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    /// Messages.
    pub sent: u64,
    /// The rest counts attempts, one for each recipient.
    pub success: u64,
    pub defer: u64,
    pub failure: u64,
    pub in_progress: u64,
    /// Of the messages.
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Sender {
    pub user: String,
    pub owner: String,
    pub main_domain: String,
    /// Of the sender's address.
    pub domain: String,
    pub counts: Counts,
    /// Whether the limit of messages per hour stopped some.
    pub reached_limit: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub received: Counts,
    pub refused: u64,
    /// How the messages went on: transport, deliveries and bytes.
    pub transports: Vec<(String, u64, u64)>,
    /// For each hour of the day in the server's time: received and delivered.
    pub hours: Vec<(u64, u64)>,
    /// Messages by how long they were here, at most so many seconds. The last is for all others.
    pub waiting: Vec<(u64, u64)>,
    /// Name, messages and bytes.
    pub senders: Vec<(String, u64, u64)>,
    pub sending_hosts: Vec<(String, u64, u64)>,
    pub destinations: Vec<(String, u64, u64)>,
    /// Text and how often.
    pub refusals: Vec<(String, u64)>,
    pub errors: Vec<(String, u64)>,
}

/// A step on the way of a message, and where it goes from there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub address: String,
    pub to: Vec<Place>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// A forwarder.
    Address(Step),
    /// The address of a mailbox here.
    Mailbox(String),
    File(String),
    Command(String),
    Discarded,
    /// Refused, with the text for the sender.
    Refused(String),
    /// It cannot be told now.
    Unknown(String),
    /// Servers to try, in this order: name, address and priority.
    Servers(Vec<(String, String, Option<u32>)>),
    /// It belongs to another account, so its owner alone may see how it goes on.
    Private,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Found {
        rows: Vec<Delivery>,
        /// Whether some were left out, because an answer has a largest size.
        cut: bool,
    },
    Senders(Vec<Sender>),
    /// Sender or account, and a number.
    Numbers(Vec<(String, u64)>),
    Summary(Box<Summary>),
    Route(Step),
}

/// Only what can stand for an address on its own: no option, no second address.
pub fn address(text: &str) -> Result<String, String> {
    let text = text.trim();
    let wrong = || format!("“{}” is not a complete email address.", text.escape_debug());
    let (name, domain) = text.rsplit_once('@').ok_or_else(wrong)?;
    let plain = |c: char| c.is_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c);
    let right =
        !name.is_empty() && name.len() <= 64 && name.chars().all(plain) && !name.starts_with(['-', '|', '/', '.']);
    let right = right && !domain.is_empty() && domain.len() <= 253 && !domain.starts_with(['-', '.']);
    if !right || !domain.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
        return Err(wrong());
    }
    Ok(text.to_owned())
}
