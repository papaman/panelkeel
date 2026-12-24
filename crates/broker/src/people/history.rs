//! What was done in accounts that have team users: one file for each account,
//! in a folder that only root can read. Beside the state file, because every
//! call would otherwise write that one again.

use super::API_LOG;
use crate::{Caller, Inner, now, session::How, system};
use panelkeel_proto::people::Event;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

/// The older half goes when both files together are as long as this.
const LONGEST: u64 = 2 << 20;
/// The most that a screen shows.
const SHOWN: usize = 1000;

fn file<S>(p: &Inner<S>, account: &str, old: bool) -> PathBuf {
    // The name of an account has letters and digits only.
    p.store.folder().join("team").join(format!("{account}{}.log", if old { ".old" } else { "" }))
}

/// Notes a call of a function, if the administrator switched that on and the account has a team.
pub(crate) fn note<S: system::System>(p: &Inner<S>, caller: &Caller, account: &str, version: u8, call: &str) {
    let state = &p.store.state;
    let has_team = state.people.accounts.get(account).is_some_and(|m| m.users.values().any(|u| u.team.is_some()));
    if !has_team || !state.settings.flag(&API_LOG) {
        return;
    }
    let by_token = !matches!(caller.how, How::Session(_));
    let event = Event { at: now(), login: caller.name().into(), version, call: call.into(), by_token };
    if let Err(e) = append(file(p, account, false), file(p, account, true), &event) {
        panelkeel_log::error!("could not write the history of {account}: {e}");
    }
}

fn append(path: PathBuf, old: PathBuf, event: &Event) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    if fs::metadata(&path).is_ok_and(|m| m.len() >= LONGEST / 2) {
        fs::rename(&path, old)?;
    }
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    OpenOptions::new().append(true).create(true).mode(0o600).open(path)?.write_all(&line)
}

/// The newest first.
pub(super) fn read<S>(p: &Inner<S>, account: &str) -> io::Result<Vec<Event>> {
    let mut events = vec![];
    for old in [true, false] {
        let file = match fs::File::open(file(p, account, old)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            file => file?,
        };
        for line in BufReader::new(file).lines() {
            // A line that a full disk cut off says nothing.
            events.extend(serde_json::from_str::<Event>(&line?));
        }
    }
    let from = events.len().saturating_sub(SHOWN);
    let mut events = events.split_off(from);
    events.reverse();
    Ok(events)
}

/// Repeatable. A file of the new name can only be left over from an account that is gone.
pub(super) fn rename<S>(p: &Inner<S>, from: &str, to: &str) -> io::Result<()> {
    for old in [true, false] {
        match fs::rename(file(p, from, old), file(p, to, old)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn forget<S>(p: &Inner<S>, account: &str) -> io::Result<()> {
    for old in [true, false] {
        match fs::remove_file(file(p, account, old)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}
