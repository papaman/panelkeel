//! Mailing lists. This part decides whose they are; Mailman keeps members,
//! settings and posts. `server` talks to it.
//!
//! Mailman is asked without the broker's lock, because it can take seconds.
//! A list exists once it is in the record here, which is also what opens its
//! addresses in Exim. So nothing arrives before it is ready or after it is gone.

pub(crate) mod copy;
mod server;

pub use server::{Fake, Server, System};

use crate::mail::{AccountMail, address, local_part};
use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, Panel, internal, now, reject, store, system, validate};
use panelkeel_proto::{Failure, lists::*, profile};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Documented default: no. Then a list is as large as its members, whatever the limit says.
pub const COUNT: Key = Key::main("email_send_limits_count_mailman", KeyKind::Flag, "0", "mailing lists");
pub const SETTINGS: &[Key] = &[COUNT];

/// Addresses of a list besides its own, as Mailman and the router `mailing_list` in Exim know them.
const SUFFIXES: [&str; 8] =
    ["-bounces", "-confirm", "-join", "-leave", "-owner", "-request", "-subscribe", "-unsubscribe"];
/// Per call, which takes a few seconds with this many.
const MOST_NEW: usize = 100;
const MOST_ON_A_PAGE: u32 = 500;
/// Exim takes 50 MB.
const LARGEST_POST: u64 = 50 << 10;
const RETRY: i64 = 600;

#[derive(Default)]
pub struct Live {
    /// Held while lists are made or deleted, so that two of these cannot meet.
    work: Arc<Mutex<()>>,
    /// Not before this time, after Mailman could not delete a list.
    retry_at: i64,
}

fn refuse(why: String) -> Failure {
    Failure::Rejected(why)
}

/// The list that an address belongs to, if there is one.
pub(crate) fn taken<'a>(lists: impl Iterator<Item = &'a String>, address: &str) -> Option<&'a String> {
    let (local, domain) = address.rsplit_once('@')?;
    let short = SUFFIXES.iter().find_map(|s| local.strip_suffix(s)).map(|l| format!("{l}@{domain}"));
    lists.into_iter().find(|l| *l == address || Some(*l) == short.as_ref())
}

fn all(state: &store::State) -> impl Iterator<Item = &String> {
    state.mail.accounts.values().flat_map(|m| &m.lists)
}

fn check(change: &mut Change) -> Result<(), Failure> {
    let texts = [("title", &change.title, 100), ("description", &change.description, 250)];
    for (label, text, max) in texts {
        validate::line(label, text.as_deref().unwrap_or_default(), max).map_err(refuse)?;
    }
    for text in [&mut change.title, &mut change.description].into_iter().flatten() {
        *text = text.trim().to_owned();
    }
    if change.title.as_deref() == Some("") {
        return reject("The list needs a title.");
    }
    if let Some(prefix) = &mut change.subject_prefix {
        validate::line("subject prefix", prefix, 60).map_err(refuse)?;
        // Mailman puts it directly before the subject.
        *prefix = if prefix.trim().is_empty() { String::new() } else { format!("{} ", prefix.trim()) };
    }
    if change.largest_post.is_some_and(|n| !(1..=LARGEST_POST).contains(&n)) {
        return reject(format!("The largest post must be from 1 to {LARGEST_POST} KB."));
    }
    if let Some(password) = &change.password {
        validate::password(&password.0).map_err(refuse)?;
    }
    Ok(())
}

/// Says no more than that, because the details can name members of a list.
fn trouble(e: io::Error) -> Failure {
    if e.kind() == io::ErrorKind::NotFound {
        return refuse("The mailing list program does not know this any more. Load the list again.".into());
    }
    internal("reach the mailing list program")(e)
}

fn no_list<T>(list: &str) -> Result<T, Failure> {
    reject(format!("There is no mailing list “{}”.", list.escape_debug()))
}

impl<S: system::System> Inner<S> {
    /// The list's address, if it is the account's.
    fn own_list(&self, account: &str, list: &str) -> Result<String, Failure> {
        let list = list.to_ascii_lowercase();
        let mine = self.store.state.mail.accounts.get(account).is_some_and(|m| m.lists.contains(&list));
        if mine { Ok(list) } else { no_list(&list) }
    }

    /// Mailboxes that look after a list in webmail. Returns those that do afterwards.
    fn change_delegates(
        &mut self,
        account: &str,
        list: &str,
        add: &[String],
        remove: &[String],
    ) -> Result<Vec<String>, Failure> {
        let list = self.own_list(account, list)?;
        let mut all = self.mail_of(account).delegates.remove(&list).unwrap_or_default();
        for name in add {
            // The account's own user has all lists.
            all.insert(self.own_mailbox(account, name)?);
        }
        for name in remove {
            if !all.remove(&name.to_ascii_lowercase()) {
                return reject(format!("“{}” does not look after this list.", name.escape_debug()));
            }
        }
        all.remove(account);
        let names = all.iter().cloned().collect();
        self.save(|s| {
            let delegates = &mut s.mail.accounts.entry(account.into()).or_insert_with(AccountMail::fresh).delegates;
            if all.is_empty() {
                delegates.remove(&list)
            } else {
                delegates.insert(list, all)
            };
        })?;
        Ok(names)
    }

    /// Whether the account may have this new list now.
    fn new_list(&self, account: &str, list: &str) -> Result<String, Failure> {
        let list = self.own_address(account, list)?;
        let (local, domain) = list.split_once('@').unwrap_or_default();
        local_part(local).map_err(refuse)?;
        if let Some(end) = SUFFIXES.iter().find(|s| local.ends_with(**s)) {
            return reject(format!("The name of a list cannot end in “{end}”, which is for messages to lists."));
        }
        let a = self.account(account)?;
        if a.suspension.is_some() {
            return reject("The account is suspended.");
        }
        let m = self.mail_of(account);
        if m.lists.contains(&list) {
            return reject(format!("The mailing list “{list}” exists already."));
        }
        if a.limits.mailing_lists.is_some_and(|most| m.lists.len() as u64 >= most) {
            return reject("The account has reached its limit of mailing lists.");
        }
        let wanted = |s: &&str| format!("{local}{s}@{domain}");
        let busy = std::iter::once(list.clone())
            .chain(SUFFIXES.iter().map(wanted))
            .find(|a| m.boxes.contains_key(a) || m.forwarders.contains_key(a) || m.responders.contains_key(a));
        if let Some(busy) = busy {
            return reject(format!(
                "The list needs the address “{busy}”, which has a mailbox, a forwarder or an automatic answer."
            ));
        }
        Ok(list)
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn lists(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let account = op.account().to_owned();
        caller.may_use(&account)?;
        let (server, installed) = {
            let inner = self.lock();
            inner.account(&account)?;
            let mail = inner.system.mail_host().is_some();
            let server = inner.system.lists();
            let installed = mail && server.installed();
            (server, installed)
        };
        let own = |list: &str| {
            let inner = self.lock();
            let list = inner.own_list(&account, list)?;
            // The same answer as for a list that does not exist.
            match &caller.mailbox {
                Some(login) if !inner.mail_of(&account).delegated(login).any(|l| *l == list) => no_list(&list),
                _ => Ok(list),
            }
        };
        let names = || {
            let m = self.lock().mail_of(&account);
            match &caller.mailbox {
                Some(login) => m.delegated(login).cloned().collect(),
                None => m.lists,
            }
        };
        let of_the_panel =
            matches!(op, Op::Names { .. } | Op::List { .. } | Op::Delegates { .. } | Op::ChangeDelegates { .. });
        if !installed && !of_the_panel {
            return reject("Mailing lists are not installed on this server.");
        }
        match op {
            Op::Names { .. } => Ok(Reply::Names(names().into_iter().collect())),
            Op::List { .. } => {
                let found: io::Result<_> = names()
                    .into_iter()
                    .map(|name| match server.list(&name) {
                        // The account must still be able to delete it.
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            Ok(List { address: name, members: 0, last_post: None, settings: None })
                        }
                        found => found,
                    })
                    .collect();
                Ok(Reply::Lists(found.map_err(trouble)?))
            }
            Op::Create { list, mut settings, .. } => {
                check(&mut settings)?;
                crate::nodes::mail_is_here(&self.lock(), &account, "it gets mailing lists")?;
                let work = self.lock().lists.work.clone();
                let _work = guard(&work);
                let list = self.lock().new_list(&account, &list)?;
                let host = self.lock().system.mail_host().unwrap_or_default();
                if !host.contains('.') {
                    return reject(format!("The server's name, “{host}”, needs a domain before lists are possible."));
                }
                let owner = format!("{account}@{host}");
                let title = list.split('@').next().unwrap_or_default().to_owned();
                settings.title.get_or_insert(title);
                let made = (|| {
                    server.run(true)?;
                    // Something can be left from an account that had the domain before.
                    server.delete(&list)?;
                    server.create(&list, &owner, &settings)
                })();
                let recorded = made.map_err(internal("make the mailing list")).and_then(|()| {
                    let mut inner = self.lock();
                    inner.new_list(&account, &list)?;
                    inner.change_mail(&account, |m| {
                        m.lists.insert(list.clone());
                        Ok(())
                    })?;
                    inner.save(|s| {
                        s.mail.lists_left.remove(&list);
                    })?;
                    Ok(())
                });
                if let Err(e) = recorded {
                    self.clean_lists(&*server, vec![list]);
                    return Err(e);
                }
                Ok(Reply::Done)
            }
            Op::Delete { list, .. } => {
                let work = self.lock().lists.work.clone();
                let _work = guard(&work);
                let list = own(&list)?;
                {
                    let mut inner = self.lock();
                    let mut state = inner.store.state.clone();
                    if let Some(m) = state.mail.accounts.get_mut(&account) {
                        m.lists.remove(&list);
                        m.delegates.remove(&list);
                    }
                    state.mail.lists_left.insert(list.clone());
                    inner.record_mail(state)?;
                }
                if !self.clean_lists(&*server, vec![list]) {
                    return reject(
                        "The list takes no more mail, but its members could not be deleted yet. The server tries again later.",
                    );
                }
                Ok(Reply::Done)
            }
            Op::Change { list, mut settings, .. } => {
                check(&mut settings)?;
                server.change(&own(&list)?, &settings).map_err(trouble)?;
                Ok(Reply::Done)
            }
            Op::Members { list, role, search, page, count, .. } => {
                let good = |b: u8| b.is_ascii_alphanumeric() || b"._+=&'~-@".contains(&b);
                if !search.bytes().all(good) || search.len() > 254 {
                    return reject("Search for a part of an address.");
                }
                if page == 0 || !(1..=MOST_ON_A_PAGE).contains(&count) {
                    return reject(format!("A page can have from 1 to {MOST_ON_A_PAGE} members."));
                }
                let (total, members) = server.members(&own(&list)?, role, &search, page, count).map_err(trouble)?;
                Ok(Reply::Members { total, members })
            }
            Op::AddMembers { list, role, addresses, how, .. } => {
                let list = own(&list)?;
                if addresses.is_empty() || addresses.len() > MOST_NEW {
                    return reject(format!("Name from 1 to {MOST_NEW} addresses at once."));
                }
                if role == Role::Owner && how != Joining::Silent {
                    return reject("Owners get no invitation and no welcome message.");
                }
                let mut refused = vec![];
                for text in addresses {
                    let added = match address(&text) {
                        // Its mail would go round in circles.
                        Ok(a) if taken(all(&self.lock().store.state), &a.to_ascii_lowercase()).is_some() => {
                            Err("This is the address of a mailing list on this server.".to_owned())
                        }
                        Ok(a) => server.add_member(&list, role, &a, how).map_err(trouble)?,
                        Err(why) => Err(why),
                    };
                    if let Err(why) = added {
                        refused.push((text, why));
                    }
                }
                Ok(Reply::Refused(refused))
            }
            Op::RemoveMember { list, role, address: a, .. } => {
                let list = own(&list)?;
                let a = address(&a).map_err(refuse)?;
                if role == Role::Owner && server.members(&list, role, "", 1, 2).map_err(trouble)?.0 < 2 {
                    return reject("The list needs an owner, who gets its notices. Add another one first.");
                }
                if !server.remove_member(&list, role, &a).map_err(trouble)? {
                    return reject(format!("“{a}” is not on the list."));
                }
                Ok(Reply::Done)
            }
            Op::SetMember { list, address: a, change, .. } => {
                let a = address(&a).map_err(refuse)?;
                if !server.set_member(&own(&list)?, &a, change).map_err(trouble)? {
                    return reject(format!("“{a}” is not on the list."));
                }
                Ok(Reply::Done)
            }
            Op::Delegates { list, .. } => {
                let inner = self.lock();
                let list = inner.own_list(&account, &list)?;
                let all = inner.mail_of(&account).delegates.remove(&list).unwrap_or_default();
                Ok(Reply::Names(all.into_iter().collect()))
            }
            Op::ChangeDelegates { list, add, remove, .. } => {
                self.lock().change_delegates(&account, &list, &add, &remove).map(Reply::Names)
            }
            Op::Waiting { list, .. } => server.waiting(&own(&list)?).map_err(trouble),
            Op::DecidePost { list, id, decision, .. } => {
                server.decide_post(&own(&list)?, id, decision).map_err(trouble)?;
                Ok(Reply::Done)
            }
            Op::DecideMember { list, token, decision, .. } => {
                server.decide_member(&own(&list)?, &token, decision).map_err(trouble)?;
                Ok(Reply::Done)
            }
        }
    }

    /// Deletes lists in Mailman that no account has. The caller holds `work`.
    fn clean_lists(&self, server: &dyn Server, names: Vec<String>) -> bool {
        let mut clean = true;
        for name in names {
            if all(&self.lock().store.state).any(|l| *l == name) {
                continue;
            }
            let done = server.run(true).and_then(|()| server.delete(&name));
            let done = done.and_then(|()| self.lock().store.update(|s| s.mail.lists_left.remove(&name)));
            if let Err(e) = done {
                panelkeel_log::error!("mailing lists: a list could not be deleted: {e}");
                self.lock().lists.retry_at = now() + RETRY;
                clean = false;
            }
        }
        let idle = {
            let inner = self.lock();
            let state = &inner.store.state;
            all(state).next().is_none() && state.mail.lists_left.is_empty()
        };
        if idle && let Err(e) = server.run(false) {
            panelkeel_log::error!("mailing lists: the program could not be stopped: {e}");
        }
        clean
    }

    /// Finishes the removal of accounts and domains: their lists are out of the record already.
    pub fn tend_lists(&self) {
        let (work, server, waiting) = {
            let inner = self.lock();
            let left = &inner.store.state.mail.lists_left;
            // Without the role the program does not run. It is done when that comes back.
            let off = !inner.store.state.profile.on(profile::Role::ReceiveMail);
            if left.is_empty() || off || now() < inner.lists.retry_at {
                return;
            }
            (inner.lists.work.clone(), inner.system.lists(), left.iter().cloned().collect())
        };
        let _work = guard(&work);
        self.clean_lists(&*server, waiting);
    }
}

fn guard(work: &Mutex<()>) -> MutexGuard<'_, ()> {
    work.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
