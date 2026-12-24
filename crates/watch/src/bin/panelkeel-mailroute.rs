//! Asks Exim where an address leads, for the broker.
//!
//! The answer needs the DNS, and Exim's own way through its configuration. So
//! this runs with a network and as Exim's user, once for each question from
//! root on standard input, and can change nothing.

use panelkeel_proto::{delivery, read_message, write_message};
use std::io::{self, Read};
use std::process::{Command, Stdio};

fn main() -> anyhow::Result<()> {
    let question: String = read_message(io::stdin(), 1 << 12)?;
    let address = delivery::address(&question).map_err(anyhow::Error::msg)?;
    // Exim ends with 1 or 2 if the address leads nowhere, and says so in its answer.
    let mut exim = Command::new(panelkeel_places::here().exim)
        .args(["-bt", "--", &address])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut text = vec![];
    exim.stdout.take().expect("it is piped").take(1 << 19).read_to_end(&mut text)?;
    exim.wait()?;
    write_message(io::stdout(), &String::from_utf8_lossy(&text))?;
    Ok(())
}
