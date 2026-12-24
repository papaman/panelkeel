//! The open socket, where customers' commands ask for whole API functions,
//! and the conversation with the program that runs them.
//!
//! A customer never sends an operation. The broker starts a program without
//! rights for each function, and takes operations only from that program, in
//! the name of the account that the kernel reported.

use crate::Op;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// The name of that program. It lies beside the broker.
pub const PROGRAM: &str = "panelkeel-function";
/// For one function with all of its operations.
pub const TIME_LIMIT: Duration = Duration::from_secs(300);
pub const MAX_ANSWER: u64 = 64 << 20;

/// What a customer may send.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    WhoAmI,
    Function(Function),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    /// API 2 instead of UAPI.
    pub older: bool,
    pub module: String,
    pub function: String,
    pub params: Vec<(String, String)>,
}

impl fmt::Debug for Function {
    /// Without the parameters, which can hold passwords.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.module.escape_debug(), self.function.escape_debug())
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    AccessDenied,
    /// Nothing was done: this user has too many requests open.
    Busy,
    /// It is not known how much was done.
    Failed(String),
}

/// The account's name, or the function's answer.
pub type Answer = Result<serde_json::Value, Refusal>;

/// The first line to the program. After it come the outcomes of its operations.
#[derive(Debug, Serialize, Deserialize)]
pub struct Start {
    pub user: String,
    pub function: Function,
}

/// A line from the program.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// The broker answers with an [`crate::Outcome`].
    Run(Box<Op>),
    /// An [`Answer`] follows, for the customer.
    Done,
}
