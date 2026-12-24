//! What one account chose about saved logs, for its backups. The saved logs are part of the home directory.

use super::Archive;
use crate::backup::{Move, Notes};
use crate::{Inner, internal, reject, system};
use panelkeel_proto::backup::Outcome;

const MODULE: &str = "Logs";

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Option<Archive> {
    p.store.state.stats.archives.get(user).cloned()
}

pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, copy: Archive, notes: &mut Notes) {
    let done = if copy.days.is_some_and(|d| d > super::MOST_DAYS) {
        reject("The number of days is too high.")
    } else {
        p.store.update(|s| s.stats.archives.insert(to.user.clone(), copy)).map_err(internal("save the change"))
    };
    if notes.failure(MODULE, "The settings for saved logs", done).is_some() {
        notes.add(MODULE, Outcome::Restored, "The settings for saved logs were restored.");
    }
}
