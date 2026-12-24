//! A shell in the browser.
//!
//! [`Op`] is what the web service asks the broker. [`Ask`] is what the broker
//! asks `panelkeel-apps terminals`. After its answer, the same connection is
//! the terminal: the web service sends frames, and gets what programs print.

use crate::apps::Who;
use serde::{Deserialize, Serialize};

/// Only root can connect.
pub const SOCKET: &str = "/run/panelkeel-terminal/terminal.sock";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The connection comes with the answer.
    Open { account: String, size: Size },
    /// Whether an open one may go on. `used` says that somebody typed since the last time: only that keeps the
    /// session alive, not what programs print.
    StillOpen { account: String, used: bool },
}

impl Op {
    pub fn account(&self) -> &str {
        match self {
            Self::Open { account, .. } | Self::StillOpen { account, .. } => account,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Size {
    pub columns: u16,
    pub rows: u16,
}

impl Size {
    /// What programs can work with, whatever a browser says.
    pub fn sound(self) -> Self {
        Self { columns: self.columns.clamp(2, 500), rows: self.rows.clamp(1, 300) }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub who: Who,
    pub size: Size,
}

/// `Err` holds a reason for the customer.
pub type Answer = Result<(), String>;

/// A frame is one of these, the length of the rest in two bytes, and the rest.
pub const INPUT: u8 = 0;
/// Columns and rows, two bytes each.
pub const RESIZE: u8 = 1;

/// The longest rest of a frame that fits.
pub const MOST: usize = u16::MAX as usize;

/// A frame. Nothing if `rest` is too long.
pub fn frame(kind: u8, rest: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(rest.len()).ok()?.to_be_bytes();
    Some([&[kind], &length[..], rest].concat())
}

impl Size {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let [a, b, c, d] = *bytes else { return None };
        Some(Self { columns: u16::from_be_bytes([a, b]), rows: u16::from_be_bytes([c, d]) }.sound())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_have_a_length_and_sizes_have_limits() {
        assert_eq!(frame(INPUT, b"ab").unwrap(), [0, 0, 2, b'a', b'b']);
        assert_eq!(frame(INPUT, &[0; MOST + 1]), None);
        assert_eq!(Size::from_bytes(&[0, 80, 0, 24]), Some(Size { columns: 80, rows: 24 }));
        assert_eq!(Size::from_bytes(&[0, 0, 255, 255]), Some(Size { columns: 2, rows: 300 }));
        assert_eq!(Size::from_bytes(&[0, 80, 0]), None);
    }
}
