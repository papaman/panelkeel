//! Who may use whose calendars and address books. The files themselves are in
//! the home directory, and `dav` works on them.

use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, access, dav, hash, reject, store, system, validate};
use panelkeel_proto::Failure;
use panelkeel_proto::calendars::{CONTACTS, Op, Reply, Share, User};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

const MOST_SHARES: usize = 1000;
/// In MB. The range is ours.
const UPLOAD: Key = Key::main("cpdavd_caldav_upload_limit", KeyKind::Number(1, 1000), "10", "calendars");
pub const SETTINGS: &[Key] = &[UPLOAD];

/// By account. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, Shared>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Shared {
    shares: Vec<Share>,
    /// Every mailbox of the account may use the address book of the account's own user.
    common: bool,
}

#[cfg(test)]
impl State {
    pub(crate) fn is_unshared(&self, account: &str) -> bool {
        self.accounts.get(account).is_none_or(|a| a.shares.is_empty())
    }
}

/// What one user may do with a collection of another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Right {
    None,
    Read,
    Write,
}

/// Everyone who has calendars: the account's own user, and its mailboxes.
fn users(state: &store::State, account: &str) -> BTreeSet<String> {
    let boxes = state.mail.accounts.get(account).into_iter().flat_map(|m| m.boxes.keys().cloned());
    std::iter::once(account.to_owned()).chain(boxes).collect()
}

/// `collection` is empty for the list of all of them.
pub(crate) fn right(state: &store::State, account: &str, caller: &str, of: &str, collection: &str) -> Right {
    if caller == of {
        return Right::Write;
    }
    if !users(state, account).contains(of) {
        return Right::None;
    }
    let Some(shared) = state.calendars.accounts.get(account) else { return Right::None };
    let mine = shared.shares.iter().filter(|s| s.from == of && s.to == caller);
    let of_shares = mine
        .filter(|s| s.collection.as_deref().is_none_or(|c| c == collection))
        .map(|s| if s.read_only { Right::Read } else { Right::Write });
    // Undocumented whether the others may change it. They may not, so that no mailbox can empty it.
    let common = shared.common && of == account && collection == CONTACTS;
    of_shares.chain(common.then_some(Right::Read)).max().unwrap_or(Right::None)
}

/// The largest entry, in bytes.
pub(crate) fn upload_limit(state: &store::State) -> u64 {
    state.settings.number(&UPLOAD) << 20
}

/// The collections of another user that the caller may see. Nothing means all of them.
pub(crate) fn visible(state: &store::State, account: &str, caller: &str, of: &str) -> Option<BTreeSet<String>> {
    if right(state, account, caller, of, "") != Right::None {
        return None;
    }
    let shared = state.calendars.accounts.get(account).into_iter();
    let mine = shared.clone().flat_map(|a| &a.shares).filter(|s| s.from == of && s.to == caller);
    let common = shared.filter(|a| a.common && of == account).map(|_| CONTACTS.to_owned());
    // A mailbox that is gone has no shares either.
    Some(mine.filter_map(|s| s.collection.clone()).chain(common).collect())
}

pub(crate) fn uuid(account: &str, login: &str) -> String {
    let h = hash(&format!("calendars:{account}:{login}")).to_uppercase();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let account = match &op {
        Op::Mine => {
            let Some(access) = dav::access_of(caller) else { return Err(Failure::AccessDenied) };
            let (account, login) = (caller.user.clone(), access.login.clone());
            let shared = p.store.state.calendars.accounts.get(&account).cloned().unwrap_or_default();
            let shares = shared.shares.into_iter().filter(|s| s.to == login).collect();
            return Ok(Reply::Mine { common: shared.common && login != account, login, account, shares });
        }
        Op::Users { account }
        | Op::Share { account, .. }
        | Op::Unshare { account, .. }
        | Op::SetCommon { account, .. }
        | Op::Work { account, .. } => account.clone(),
    };
    caller.may_use(&account)?;
    p.account(&account)?;
    let state = &p.store.state;
    let users = users(state, &account);
    let shared = state.calendars.accounts.get(&account).cloned().unwrap_or_default();
    let user = |name: &str| {
        let name = name.to_ascii_lowercase();
        if users.contains(&name) {
            return Ok(name);
        }
        reject(format!("The account has no user “{}” with calendars.", name.escape_debug()))
    };
    let same = |s: &Share, from: &str, collection: Option<&str>, to: &str| {
        s.from == from && s.collection.as_deref() == collection && s.to == to
    };
    match op {
        Op::Users { .. } => {
            let user = |login: String| User { uuid: uuid(&account, &login), login };
            // The owner of a mailbox learns only of those with whom they could share.
            let seen = |other: &String| {
                caller.mailbox.as_ref().is_none_or(|own| own == other || access::mailbox::same_domain(own, other))
            };
            let about = |s: &Share| caller.mailbox.as_ref().is_none_or(|own| *own == s.from || *own == s.to);
            let users = users.into_iter().filter(seen).map(user).collect();
            let shares = shared.shares.into_iter().filter(about).collect();
            return Ok(Reply::Users { users, shares, common: shared.common });
        }
        Op::Share { share, replace, .. } => {
            let (from, to) = (user(&share.from)?, user(&share.to)?);
            if from == to {
                return reject("Choose two different users.");
            }
            if let Some(c) = &share.collection {
                validate::collection(c).map_err(Failure::Rejected)?;
            }
            let there = shared.shares.iter().any(|s| same(s, &from, share.collection.as_deref(), &to));
            if there != replace {
                return reject(match there {
                    true => "This is shared with that user already.",
                    false => "This is not shared with that user.",
                });
            }
            if shared.shares.len() >= MOST_SHARES {
                return reject(format!("An account can share at most {MOST_SHARES} times."));
            }
            p.save(|s| {
                let shares = &mut s.calendars.accounts.entry(account.clone()).or_default().shares;
                shares.retain(|s| !same(s, &from, share.collection.as_deref(), &to));
                shares.push(Share { from, to, ..share });
            })?;
        }
        Op::Unshare { from, collection, to, .. } => {
            let (from, to) = (from.to_ascii_lowercase(), to.to_ascii_lowercase());
            if !shared.shares.iter().any(|s| same(s, &from, collection.as_deref(), &to)) {
                return reject("This is not shared with that user.");
            }
            p.save(|s| {
                let shares = &mut s.calendars.accounts.entry(account.clone()).or_default().shares;
                shares.retain(|s| !same(s, &from, collection.as_deref(), &to));
            })?;
        }
        Op::SetCommon { on, .. } => {
            p.save(|s| s.calendars.accounts.entry(account.clone()).or_default().common = on)?;
        }
        // `Panel::work_for_dav` does this without the lock.
        Op::Work { .. } | Op::Mine => return Err(Failure::AccessDenied),
    }
    Ok(Reply::Done)
}

/// A later calendar with the same name is not shared because an older one was.
pub(crate) fn collection_gone<S: system::System>(p: &mut Inner<S>, account: &str, user: &str, collection: &str) {
    forget(p, account, |s| s.from == user && s.collection.as_deref() == Some(collection));
}

pub(crate) fn user_gone<S: system::System>(p: &mut Inner<S>, account: &str, user: &str) {
    forget(p, account, |s| s.from == user || s.to == user);
}

/// What users of the domain share, and what is shared with them.
pub(crate) fn of_domain(state: &store::State, account: &str, domain: &str) -> Vec<Share> {
    let shares = state.calendars.accounts.get(account).map(|a| a.shares.as_slice()).unwrap_or_default();
    shares.iter().filter(|s| [&s.from, &s.to].iter().any(|u| crate::mail::copy::at(u, domain))).cloned().collect()
}

/// Only between users whom the account has.
pub(crate) fn give_back<S: system::System>(p: &mut Inner<S>, account: &str, mut shares: Vec<Share>) -> io::Result<()> {
    let users = users(&p.store.state, account);
    shares.retain(|s| users.contains(&s.from) && users.contains(&s.to));
    if shares.is_empty() {
        return Ok(());
    }
    p.store.update(|s| {
        let all = &mut s.calendars.accounts.entry(account.into()).or_default().shares;
        shares.retain(|s| !all.contains(s));
        all.extend(shares);
    })
}

pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, account: &str) {
    let users = users(&p.store.state, account);
    forget(p, account, |s| !users.contains(&s.from) || !users.contains(&s.to));
}

fn forget<S: system::System>(p: &mut Inner<S>, account: &str, which: impl Fn(&Share) -> bool) {
    if !p.store.state.calendars.accounts.get(account).is_some_and(|a| a.shares.iter().any(&which)) {
        return;
    }
    let saved = p.store.update(|s| {
        if let Some(a) = s.calendars.accounts.get_mut(account) {
            a.shares.retain(|s| !which(s));
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("could not end the sharing of a calendar: {e}");
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| drop(s.calendars.accounts.remove(user)))
}
