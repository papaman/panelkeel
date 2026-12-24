//! `panelkeel-log`: shows and searches the log of every part of the panel. Only for root.

use anyhow::{Context, bail};
use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use panelkeel_log::read::{Filter, Reader};
use panelkeel_log::{folders, set_debug, switch_file};
use std::io::{ErrorKind, Write};

const USAGE: &str = "Usage: panelkeel-log [OPTIONS] [TEXT]
Shows what the panel did, from all of its programs in the order of time. With TEXT, shows
every request that mentions it, from beginning to end: a user, a domain, an address, or
the number of a request.

  --problems      only requests that failed or were refused
  --since=TIME    30m, 12h or 7d ago, or a date such as 2026-12-31 or \"2026-12-31 18:00\"
                  in the server's time. Without it: the last day
  --last=NUMBER   how many entries, 0 for all. Without it: 200
  --follow        keeps showing new entries
  --json          the entries as they are stored
  --debug=on|off  writes detailed notes too, or stops that. Works at once, without a restart";

struct Options {
    text: Option<String>,
    problems: bool,
    since: DateTime<Utc>,
    last: usize,
    follow: bool,
    json: bool,
}

fn time(text: &str, now: DateTime<Utc>) -> anyhow::Result<DateTime<Utc>> {
    let ago = text.char_indices().last().and_then(|(at, unit)| {
        let number: i64 = text[..at].parse().ok().filter(|n| (0..100_000).contains(n))?;
        match unit {
            'm' => Some(Duration::minutes(number)),
            'h' => Some(Duration::hours(number)),
            'd' => Some(Duration::days(number)),
            _ => None,
        }
    });
    if let Some(ago) = ago {
        return Ok(now - ago);
    }
    let local = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M")
        .ok()
        .or_else(|| text.parse::<NaiveDate>().ok()?.and_hms_opt(0, 0, 0))
        .with_context(|| format!("“{text}” is not a time, see --help"))?;
    let local = Local.from_local_datetime(&local).earliest().context("this time does not exist here")?;
    Ok(local.with_timezone(&Utc))
}

fn switch(on: &str) -> anyhow::Result<()> {
    match on {
        "on" => set_debug(true)?,
        "off" => set_debug(false)?,
        _ => bail!("--debug is either on or off"),
    }
    println!("Detailed notes are {on}.");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let now = Utc::now();
    let mut options =
        Options { text: None, problems: false, since: now - Duration::days(1), last: 200, follow: false, json: false };
    let mut debug = None;
    for arg in std::env::args().skip(1) {
        match arg.split_once('=') {
            Some(("--since", t)) => options.since = time(t, now)?,
            Some(("--last", n)) => options.last = n.parse().context("--last needs a number")?,
            Some(("--debug", on)) => debug = Some(on.to_owned()),
            _ => match arg.as_str() {
                "--problems" => options.problems = true,
                "--follow" => options.follow = true,
                "--json" => options.json = true,
                "--help" => {
                    println!("{USAGE}");
                    return Ok(());
                }
                other if other.starts_with('-') => bail!("unknown option “{other}”, see --help"),
                _ if options.text.is_some() => bail!("put a text with spaces in quotes"),
                _ => options.text = Some(arg),
            },
        }
    }
    if !rustix::process::geteuid().is_root() {
        bail!("only root can read the panel's log");
    }
    if let Some(on) = debug {
        return switch(&on);
    }
    match show(&options) {
        // The reader, such as `head`, has seen enough.
        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::BrokenPipe) => Ok(()),
        other => other,
    }
}

fn show(options: &Options) -> anyhow::Result<()> {
    let (mut reader, folders) = (Reader::new(u64::MAX), folders());
    let mut filter = Filter::new(options.text.clone(), options.problems);
    let mut out = std::io::stdout().lock();
    let mut entries = reader.read(&folders, options.since)?;
    reader.left_out.iter().for_each(|l| eprintln!("{l}"));
    filter.learn(&entries);
    entries.retain(|e| filter.shows(e));
    let skipped = if options.last == 0 { 0 } else { entries.len().saturating_sub(options.last) };
    for e in &entries[skipped..] {
        writeln!(out, "{}", e.shown(options.json))?;
    }
    // Not between the entries, which another program may read.
    if entries.is_empty() {
        eprintln!("Nothing found since {}.", options.since.with_timezone(&Local).format("%Y-%m-%d %H:%M"));
    }
    if skipped > 0 {
        eprintln!("{skipped} older entries are not shown. Use --last=0 for all.");
    }
    if switch_file().exists() {
        eprintln!("Detailed notes are on. Turn them off with --debug=off when you are done.");
    }
    if !options.follow {
        return Ok(());
    }
    loop {
        out.flush()?;
        std::thread::sleep(std::time::Duration::from_millis(500));
        let new = reader.read(&folders, options.since)?;
        filter.learn(&new);
        for e in new.iter().filter(|e| filter.shows(e)) {
            writeln!(out, "{}", e.shown(options.json))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let now: DateTime<Utc> = "2026-12-31T12:00:00Z".parse().unwrap();
        assert_eq!(time("30m", now).unwrap(), now - Duration::minutes(30));
        assert_eq!(time("7d", now).unwrap(), now - Duration::days(7));
        assert!(time("2026-12-31", now).is_ok() && time("2026-12-31 18:00", now).is_ok());
        for bad in ["", "x", "7", "7y", "-1d", "99999999999d", "7é", "2026-13-01"] {
            assert!(time(bad, now).is_err(), "{bad}");
        }
    }
}
