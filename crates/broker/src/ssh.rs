//! What customers need to know about the SSH server. Its settings are not made here.

use crate::{FakeSystem, record, system};
use std::io;
use std::process::{Command, Stdio};

pub trait System {
    /// Nothing without an SSH server.
    fn ssh_port(&self) -> io::Result<Option<u16>>;
}

impl System for system::Linux {
    fn ssh_port(&self) -> io::Result<Option<u16>> {
        // The server's own reading of its settings, with everything that they include.
        let note = record::Command::new("sshd", &["-T"]);
        let run = Command::new("/usr/sbin/sshd").arg("-T").env_clear().stdin(Stdio::null()).output();
        let out = match run {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            out => out?,
        };
        let why = String::from_utf8_lossy(&out.stderr);
        note.tool(out.status.success(), &why);
        if !out.status.success() {
            return Err(io::Error::other(why.trim().to_owned()));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().find_map(|l| l.strip_prefix("port ")?.trim().parse().ok()))
    }
}

impl System for FakeSystem {
    fn ssh_port(&self) -> io::Result<Option<u16>> {
        Ok(Some(22))
    }
}
