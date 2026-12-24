//! Tells the broker about sign-ins to services that have their own passwords.
//!
//! `begin` and `succeeded` run inside a sign-in over SSH (pam_exec). `serve`
//! answers Dovecot, which also checks the passwords for outgoing mail. If the
//! broker does not answer, the sign-in goes on as if this program did not
//! exist: a broken panel must never keep an administrator out.

mod policy;

use panelkeel_proto::security::{GUARD_SOCKET, GuardOp, Op, Reply, Service};
use panelkeel_proto::{Auth, Reply as AnyReply, Request, Secret, read_message, write_message};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(2);

/// `Some(false)` refuses the sign-in.
pub(crate) fn ask(op: GuardOp) -> io::Result<Option<bool>> {
    let path = std::env::var("PANELKEEL_GUARD_SOCKET").unwrap_or_else(|_| GUARD_SOCKET.into());
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    write_message(&mut stream, &Request { auth: Auth::LoginGuard, op: panelkeel_proto::Op::Security(Op::Guard(op)) })?;
    let outcome: panelkeel_proto::Outcome = read_message(&stream, 1 << 16)?;
    Ok(match outcome {
        Ok(AnyReply::Security(Reply::MayTry(yes))) => Some(yes),
        _ => None,
    })
}

/// Who signs in, as PAM says it.
fn visitor() -> Option<(String, IpAddr)> {
    let ip = std::env::var("PAM_RHOST").ok()?.parse().ok()?;
    Some((std::env::var("PAM_USER").ok()?, ip))
}

fn password() -> io::Result<Secret> {
    let mut bytes = Vec::new();
    io::stdin().lock().take(1024).read_to_end(&mut bytes)?;
    // PAM ends it with a zero.
    let text = bytes.split(|b| *b == 0).next().unwrap_or_default();
    Ok(Secret(String::from_utf8_lossy(text).into_owned()))
}

/// Success means "refuse", so that every kind of failure lets the sign-in go on.
fn begin() -> Option<ExitCode> {
    let (user, ip) = visitor()?;
    let password = password().ok()?;
    let answer = ask(GuardOp::Begin { service: Service::Ssh, user, ip, password }).ok()?;
    (answer == Some(false)).then_some(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("begin") => begin().unwrap_or(ExitCode::from(1)),
        Some("succeeded") => {
            if let Some((user, ip)) = visitor() {
                let _ = ask(GuardOp::Succeeded { service: Service::Ssh, user, ip });
            }
            ExitCode::SUCCESS
        }
        Some("serve") => {
            panelkeel_log::init("login-guard");
            match policy::serve() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    panelkeel_log::error!("stopped: {e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: panelkeel-login-guard begin|succeeded|serve\nPAM and systemd start this program.");
            ExitCode::from(2)
        }
    }
}
