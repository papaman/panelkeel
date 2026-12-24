//! Exim starts this as the account, with a message or for a recipient; the broker with a question. See the library.

use anyhow::{Context, Result, bail, ensure};
use panelkeel_proto::verify::{Reply, Work};
use panelkeel_verify::Mailbox;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

/// Exim tries again later, and does not tell the sender.
const LATER: u8 = 75;

fn var(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is missing"))
}

/// The router names the mailbox. `LOCAL_PART` is what the sender wrote, in any case of letters.
fn mailbox(queue_only: bool) -> Result<Mailbox> {
    let main = std::env::var("BOX_MAIN").is_ok_and(|v| v == "1");
    Mailbox::new(&PathBuf::from(var("HOME")?), &var("BOX")?, main, queue_only)
}

fn run() -> Result<()> {
    ensure!(!rustix::process::getuid().is_root(), "this is for accounts, not for root");
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    match std::env::args().nth(1).as_deref() {
        Some("receive") => mailbox(false)?.receive(
            &std::env::var("SENDER").unwrap_or_default(),
            &std::env::var("FOLDER").unwrap_or_default(),
            io::stdin().lock(),
        ),
        Some("learn") => mailbox(false)?.learn(&format!("{}@{}", var("LOCAL_PART")?, var("DOMAIN")?)),
        Some("work") => {
            let mut text = vec![];
            io::stdin().lock().take(4 << 20).read_to_end(&mut text)?;
            let work: Work = serde_json::from_slice(&text)?;
            let answer: std::result::Result<Reply, String> = mailbox(true)?.run(work);
            Ok(io::stdout().lock().write_all(&serde_json::to_vec(&answer)?)?)
        }
        _ => bail!("the mail server and the panel start this program"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("panelkeel-verify: {e:#}");
            ExitCode::from(LATER)
        }
    }
}
