//! The mailing lists of one account, for its backups: settings, owners and members.
//!
//! Mailman is asked without the broker's lock, as everywhere in this part.

use super::{LARGEST_POST, MOST_NEW, MOST_ON_A_PAGE, Server};
use crate::backup::{Move, Notes};
use crate::session::How;
use crate::{Caller, Panel, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::{Failure, lists::*};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

const MODULE: &str = "MailingLists";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Copy {
    settings: Settings,
    /// Without the account's own address, which has another name on another server.
    owners: Vec<String>,
    account_is_owner: bool,
    /// What happens with their posts.
    members: BTreeMap<String, Option<Posts>>,
    /// Their mail came back too often.
    stopped: usize,
    /// Mailman tells only its hash and takes only its text, so it cannot be moved.
    had_password: bool,
}

/// By address.
pub(crate) type Copies = BTreeMap<String, Copy>;

/// Nothing if the account has no list. The error is for the list of what an archive does not have.
pub(crate) fn export<S: system::System>(panel: &Panel<S>, user: &str) -> Result<Option<Copies>, String> {
    let (names, server, own) = {
        let p = panel.lock();
        let host = p.system.mail_host().unwrap_or_default();
        (p.mail_of(user).lists, p.system.lists(), format!("{user}@{host}"))
    };
    let mut out = Copies::new();
    for name in names {
        match one(&*server, &name, &own) {
            Ok(copy) => drop(out.insert(name, copy)),
            // Only the record has it, and that can still be deleted.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                panelkeel_log::error!("mailing lists: a list could not be read for a backup: {e}");
                return Err("mailing lists, because their program does not answer".into());
            }
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// What a restored list must have as well. The rest cannot be moved, and the restore says so.
pub(crate) fn kept(all: &Copies) -> BTreeMap<&String, serde_json::Value> {
    all.iter()
        .map(|(name, c)| {
            (name, serde_json::json!({ "settings": c.settings, "owners": c.owners, "members": c.members }))
        })
        .collect()
}

fn one(server: &dyn Server, list: &str, own: &str) -> io::Result<Copy> {
    let settings = server.list(list)?.settings.ok_or(io::ErrorKind::NotFound)?;
    let mut owners: Vec<String> = everybody(server, list, Role::Owner)?.into_iter().map(|m| m.address).collect();
    let all = owners.len();
    owners.retain(|o| !o.eq_ignore_ascii_case(own));
    let members = everybody(server, list, Role::Member)?;
    Ok(Copy {
        settings,
        account_is_owner: owners.len() < all,
        owners,
        stopped: members.iter().filter(|m| m.stopped).count(),
        members: members.into_iter().map(|m| (m.address, m.posts)).collect(),
        had_password: server.has_password(list)?,
    })
}

fn everybody(server: &dyn Server, list: &str, role: Role) -> io::Result<Vec<Member>> {
    let mut out = vec![];
    for page in 1.. {
        let (_, found) = server.members(list, role, "", page, MOST_ON_A_PAGE)?;
        let last = found.len() < MOST_ON_A_PAGE as usize;
        out.extend(found);
        if last {
            break;
        }
    }
    Ok(out)
}

/// After the domains and the mailboxes. Everything goes through the operations of customers, with
/// their limits and checks. `go_on` fails when the time is over.
pub(crate) fn import<S: system::System>(
    panel: &Panel<S>,
    to: &Move,
    copies: Copies,
    notes: &mut Notes,
    go_on: impl Fn() -> Result<(), Failure>,
) {
    let mut done = 0;
    for (list, copy) in copies {
        let what = format!("The mailing list {}", list.escape_debug());
        let mut import = Import { panel, to, what: &what, notes: &mut *notes, go_on: &go_on };
        let result = import.one(&list, copy);
        done += usize::from(notes.failure(MODULE, &what, result).is_some());
    }
    if done > 0 {
        notes.add(MODULE, Outcome::Restored, format!("{done} mailing lists were restored."));
    }
}

struct Import<'a, S, F> {
    panel: &'a Panel<S>,
    to: &'a Move,
    what: &'a str,
    notes: &'a mut Notes,
    go_on: F,
}

impl<S: system::System, F: Fn() -> Result<(), Failure>> Import<'_, S, F> {
    fn run(&self, op: Op) -> Result<Reply, Failure> {
        (self.go_on)()?;
        self.panel.lists(&Caller::account(&self.to.user, How::Local), op)
    }

    /// How many could not be added.
    fn add(&self, list: &str, role: Role, addresses: &[String]) -> Result<usize, Failure> {
        let account = &self.to.user;
        let mut refused = 0;
        for part in addresses.chunks(MOST_NEW) {
            let known: Vec<String> = {
                // An existing list has some of them, and they are not refused.
                let server = self.panel.lock().system.lists();
                let there = |a: &&String| matches!(server.has_member(list, role, a), Ok(true));
                part.iter().filter(there).cloned().collect()
            };
            let addresses: Vec<String> = part.iter().filter(|a| !known.contains(a)).cloned().collect();
            if addresses.is_empty() {
                continue;
            }
            let op = Op::AddMembers {
                account: account.clone(),
                list: list.into(),
                role,
                addresses,
                // They agreed long ago.
                how: Joining::Silent,
            };
            if let Reply::Refused(who) = self.run(op)? {
                refused += who.len();
            }
        }
        Ok(refused)
    }

    fn one(&mut self, list: &str, copy: Copy) -> Result<(), Failure> {
        let account = self.to.user.clone();
        let s = copy.settings;
        let settings = Change {
            title: Some(s.title).filter(|t| !t.trim().is_empty()),
            description: Some(s.description),
            subject_prefix: Some(s.subject_prefix),
            advertised: Some(s.advertised),
            joins: Some(s.joins),
            members_posts: Some(s.members_posts),
            others_posts: Some(s.others_posts),
            reply_to_list: Some(s.reply_to_list),
            welcome: Some(s.welcome),
            largest_post: Some(s.largest_post.clamp(1, LARGEST_POST)),
            password: None,
        };
        let (known, own) = {
            let p = self.panel.lock();
            let own = format!("{account}@{}", p.system.mail_host().unwrap_or_default());
            (p.mail_of(&account).lists.contains(list), own)
        };
        let (at, name) = (account.clone(), list.to_owned());
        self.run(match known {
            true => Op::Change { account: at, list: name, settings },
            false => Op::Create { account: at, list: name, settings },
        })?;
        let mut refused = self.add(list, Role::Owner, &copy.owners)?;
        if !copy.account_is_owner && !known && copy.owners.len() > refused {
            // A new list begins with the account's own address.
            self.run(Op::RemoveMember {
                account: account.clone(),
                list: list.into(),
                role: Role::Owner,
                address: own,
            })?;
        }
        let addresses: Vec<String> = copy.members.keys().cloned().collect();
        refused += self.add(list, Role::Member, &addresses)?;
        for (address, posts) in copy.members.into_iter().filter(|(_, p)| p.is_some()) {
            let change = MemberChange::Posts(posts);
            let op = Op::SetMember { account: account.clone(), list: list.into(), address, change };
            // Those who could not be added are counted already.
            match self.run(op) {
                Err(Failure::Rejected(_)) if refused > 0 => {}
                done => drop(done?),
            }
        }
        let mut changed = |text: String| self.notes.add(MODULE, Outcome::Altered, format!("{}: {text}", self.what));
        if refused > 0 {
            changed(format!("{refused} people could not be added."));
        }
        if copy.stopped > 0 {
            changed(format!("{} members whose mail came back get mail again.", copy.stopped));
        }
        if copy.had_password {
            changed("its password for posts cannot be restored. Set a new one.".into());
        }
        Ok(())
    }
}
