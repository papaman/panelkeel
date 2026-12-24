//! The cron jobs of one account, for its backups.

use super::{MOST_COMMAND, MOST_LINES, What, understood};
use crate::backup::{Move, Notes};
use crate::{Inner, internal, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::Outcome;
use std::io;

const MODULE: &str = "Cron";

/// The text of the crontab, or nothing if there is none.
pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Result<Option<String>, String> {
    let text = match p.system.crontab(user) {
        // This server has no cron service.
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        text => text.map_err(|e| format!("cron jobs, which could not be read: {e}"))?,
    };
    text.map(String::from_utf8).transpose().map_err(|_| "cron jobs, because they are not written in UTF-8".into())
}

/// The jobs take the place of those that the account has. They run as its user, who could write them as well.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, text: &str, notes: &mut Notes) {
    let (new, moved) = in_new_home(text, to);
    let jobs = understood(&new).iter().filter(|l| matches!(l.what, What::Job(_) | What::Other(_))).count();
    if notes.failure(MODULE, "The cron jobs", install(p, &to.user, &new)).is_none() {
        return;
    }
    notes.add(MODULE, Outcome::Restored, format!("{jobs} cron jobs were restored."));
    if moved {
        let text = format!("The cron jobs named files in {} and now name them in {}.", to.old_home, to.home);
        notes.add(MODULE, Outcome::Altered, text);
    }
}

/// With the paths of files in the home directory as they are now.
pub(crate) fn in_new_home(text: &str, to: &Move) -> (String, bool) {
    let old = format!("{}/", to.old_home.trim_end_matches('/'));
    if old == "/" || to.old_home == to.home || !text.contains(&old) {
        return (text.into(), false);
    }
    (text.replace(&old, &format!("{}/", to.home)), true)
}

fn install<S: system::System>(p: &mut Inner<S>, user: &str, text: &str) -> Result<(), Failure> {
    // Times and names need some more room than the command.
    let long = |l: &str| l.len() > MOST_COMMAND * 2;
    if text.lines().count() > MOST_LINES || text.lines().any(long) || text.contains('\0') {
        return reject("The crontab is too long, or has characters that cannot be in it.");
    }
    p.account(user)?;
    let end = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    match p.system.set_crontab(user, &format!("{text}{end}")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => reject("This server has no cron service."),
        done => done.map_err(internal("install the cron jobs")),
    }
}
