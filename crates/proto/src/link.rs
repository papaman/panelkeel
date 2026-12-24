//! What the broker asks the program that reaches other database servers. That
//! program runs without privileges; the broker has no network.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;

pub const SOCKET: &str = "/run/panelkeel-link.sock";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Errand {
    /// After the answer `Connected`, the socket is the connection.
    Connect {
        host: String,
        port: u16,
    },
    Ssh(Ssh),
}

/// One command on another server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub login: Login,
    /// How to become root there, unless the user is root.
    pub root: Option<Root>,
    /// The server's key from the command before. Another one is then refused.
    pub known: Option<String>,
    pub command: Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    Password(Secret),
    Key { key: Secret, passphrase: Secret },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Root {
    pub method: Method,
    pub password: Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Sudo,
    Su,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    /// The address that this server has over there.
    Address,
    /// Statements for the database server there, as its root user.
    Sql(Secret),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Connected,
    /// What went wrong, for the administrator.
    Problem(String),
    /// What the command printed, the server's key, and its fingerprint.
    Ran {
        output: Secret,
        key: String,
        fingerprint: String,
    },
}

/// One end of a connection that is passed on.
pub trait End: Sync {
    fn shut(&self, how: Shutdown) -> io::Result<()>;
}

impl End for TcpStream {
    fn shut(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl End for UnixStream {
    fn shut(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

/// Carries what `here` and `there` say to each other until `there` ends.
pub fn pass_on<A: End, B: End>(here: &A, there: &B)
where
    for<'a> &'a A: Read + Write,
    for<'a> &'a B: Read + Write,
{
    std::thread::scope(|s| {
        s.spawn(|| {
            let _ = io::copy(&mut &*here, &mut &*there);
            let _ = there.shut(Shutdown::Write);
        });
        let _ = io::copy(&mut &*there, &mut &*here);
        // Both ways: without the server, nothing more can come of it.
        let _ = here.shut(Shutdown::Both);
    });
}
