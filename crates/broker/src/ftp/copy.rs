//! The FTP accounts of one account, for its backups. Their folders are part of the home directory.

use super::{Stored, check_login, clean, end};
use crate::backup::{Move, Notes};
use crate::mail::rules;
use crate::{Inner, internal, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::Outcome;
use std::collections::BTreeMap;

const MODULE: &str = "Ftp";
/// More than any account needs.
const MOST: usize = 10_000;

/// By login.
pub(crate) type Copy = BTreeMap<String, Stored>;

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    p.store.state.ftp.accounts.get(user).cloned().unwrap_or_default()
}

/// After the domains, because every login has one.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, copy: Copy, notes: &mut Notes) {
    let mut done = 0;
    for (login, stored) in copy.into_iter().take(MOST) {
        let what = format!("The FTP account “{}”", login.escape_debug());
        done += usize::from(notes.failure(MODULE, &what, one(p, to, login, stored)).is_some());
    }
    if done > 0 {
        notes.add(MODULE, Outcome::Restored, format!("{done} FTP accounts were restored with their passwords."));
    }
}

fn one<S: system::System>(p: &mut Inner<S>, to: &Move, login: String, stored: Stored) -> Result<(), Failure> {
    let owner = p.account(&to.user)?.clone();
    check_login(&p.store.state, &to.user, &login)?;
    rules::password_hash(&stored.hash.0).map_err(Failure::Rejected)?;
    let stored = Stored { dir: clean(&stored.dir, &to.old_home)?, ..stored };
    let mine = p.store.state.ftp.accounts.get(&to.user);
    let known = mine.is_some_and(|m| m.contains_key(&login));
    let count = mine.map_or(0, |m| m.len()) as u64;
    if !known && owner.limits.ftp_accounts.is_some_and(|most| count >= most) {
        return crate::reject("The account has reached its limit of FTP accounts.");
    }
    let user = to.user.clone();
    let name = login.clone();
    p.store
        .update(|s| s.ftp.accounts.entry(user).or_default().insert(name, stored))
        .map_err(internal("save the FTP account"))?;
    if known {
        // It can have another password and another folder now.
        end(p, &to.user, Some(&login))?;
    }
    Ok(())
}
