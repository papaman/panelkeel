//! Notices visitors who give the password of a folder away: one name that signs
//! in from many places within two hours. The web server's logs say who signed
//! in, so this knows it with the next count, some minutes later.

use crate::files::who;
use crate::{
    Caller, Inner, Panel, access, domains, internal, now, random_text, reject, session, store, system, validate,
};
use panelkeel_proto::files::{Reply as FilesReply, Work, folders};
use panelkeel_proto::{Failure, Op as AnyOp, leech::*, stats::Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

/// Documented.
const TIME: i64 = 2 * 3600;
const MOST_PLACES: u32 = 1000;
const MOST_FOLDERS: usize = 100;
/// Addresses of one account's visitors that are told apart.
const MOST_KNOWN: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Watched {
    rule: Rule,
    /// Until when a visitor counts as one with too many places.
    #[serde(default)]
    over: BTreeMap<String, i64>,
}

/// A watched folder, seen from a website.
pub(super) struct Place {
    folder: String,
    /// The part of an address that leads there.
    below: Vec<String>,
}

/// From where visitors signed in. The addresses are numbers that nobody can turn back.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SignIns {
    salt: String,
    /// By folder and name: the places, and when each was seen last.
    seen: BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>,
}

fn parts(path: &str) -> Vec<String> {
    path.split('/').filter(|p| !p.is_empty()).map(str::to_owned).collect()
}

/// The folders that an address goes through, as the web server reads it.
fn walked(address: &str) -> Vec<String> {
    let path = address.split(['?', '#']).next().unwrap_or_default().as_bytes();
    let mut plain = Vec::with_capacity(path.len());
    let mut at = 0;
    while let Some(byte) = path.get(at) {
        let hex = path.get(at + 1..at + 3).and_then(|h| std::str::from_utf8(h).ok());
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) if *byte == b'%' => {
                plain.push(b);
                at += 3;
            }
            _ => {
                plain.push(*byte);
                at += 1;
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for part in parts(&String::from_utf8_lossy(&plain)) {
        match part.as_str() {
            "." => {}
            ".." => drop(out.pop()),
            _ => out.push(part),
        }
    }
    out
}

/// One person has a whole IPv6 network, and changes the address in it often.
fn place(ip: &str) -> String {
    match ip.parse::<Ipv6Addr>() {
        Ok(ip) => format!("{:x?}", &ip.segments()[..4]),
        Err(_) => ip.to_owned(),
    }
}

impl SignIns {
    pub(super) fn add(&mut self, watched: &[Place], name: &str, v: &Visitor) {
        // Others were refused, or sent away already. A name with other signs is not from a list of ours.
        let good = |b: u8| b.is_ascii_alphanumeric() || b"._-@+".contains(&b);
        if watched.is_empty()
            || !matches!(v.code, 200..=299 | 304)
            || v.at < now() - TIME
            || name.is_empty()
            || name.len() > 64
            || !name.bytes().all(good)
        {
            return;
        }
        let path = walked(&v.path);
        // The closest folder is the one that asked for the password.
        let closest = watched.iter().filter(|w| path.starts_with(&w.below)).max_by_key(|w| w.below.len());
        let Some(closest) = closest else { return };
        if self.salt.is_empty() {
            let letters: Vec<u8> = (b'a'..=b'z').collect();
            let Ok(salt) = random_text(32, &letters) else { return };
            self.salt = salt;
        }
        let known: usize = self.seen.values().flat_map(|f| f.values()).map(BTreeMap::len).sum();
        let mixed = Sha256::digest(format!("{}|{}", self.salt, place(&v.ip)));
        let key = mixed[..8].iter().fold(String::new(), |t, b| t + &format!("{b:02x}"));
        let places = self.seen.entry(closest.folder.clone()).or_default().entry(name.into()).or_default();
        if let Some(last) = places.get_mut(&key) {
            *last = v.at.max(*last);
        } else if known < MOST_KNOWN {
            places.insert(key, v.at);
        }
    }

    fn tidy(&mut self, watched: &BTreeMap<String, Watched>) {
        let first = now() - TIME;
        self.seen.retain(|folder, users| {
            users.retain(|_, places| {
                places.retain(|_, at| *at >= first);
                !places.is_empty()
            });
            watched.contains_key(folder) && !users.is_empty()
        });
        if self.seen.is_empty() {
            self.salt.clear();
        }
    }
}

/// The watched folders that each website shows.
pub(super) fn places<S: system::System>(p: &Inner<S>, user: &str) -> BTreeMap<String, Vec<Place>> {
    let (Some(all), Ok(a)) = (p.store.state.stats.leech.get(user), p.account(user)) else { return BTreeMap::new() };
    let mut out = BTreeMap::new();
    for site in domains::websites(p, user) {
        let Some(root) = site.docroot.strip_prefix(&a.home).map(parts) else { continue };
        let shown = all.keys().filter_map(|folder| {
            let place = parts(folder);
            // A folder above the website holds all of it.
            let below = if root.starts_with(&place) { Vec::new() } else { place.strip_prefix(&root[..])?.to_vec() };
            Some(Place { folder: folder.clone(), below })
        });
        out.insert(site.name, shown.collect());
    }
    out
}

/// Whether the address is in the folder, where a visitor would be sent on again and again.
fn leads_back<S: system::System>(p: &Inner<S>, user: &str, folder: &str, to: &str) -> bool {
    let Some((host, path)) = to.split_once("://").map(|(_, r)| r.split_at(r.find('/').unwrap_or(r.len()))) else {
        return false;
    };
    let host = host.split(':').next().unwrap_or_default().to_ascii_lowercase();
    let Ok(home) = p.account(user).map(|a| a.home.clone()) else { return false };
    let name = host.strip_prefix("www.").unwrap_or(&host);
    domains::websites(p, user).iter().filter(|w| w.name == name || w.aliases.iter().any(|a| a == name)).any(|w| {
        let mut place = parts(w.docroot.strip_prefix(&home).unwrap_or_default());
        place.extend(walked(path));
        place.starts_with(&parts(folder))
    })
}

fn check(rule: &Rule) -> Result<(), Failure> {
    if !(1..=MOST_PLACES).contains(&rule.most) {
        return reject(format!("The number of sign-ins must be between 1 and {MOST_PLACES}."));
    }
    match &rule.email {
        Some(email) if !email.is_empty() => validate::email(email).map_err(Failure::Rejected)?,
        Some(_) => return reject("The email address is empty."),
        None if rule.act == Act::Tell => return reject("Choose an email address, or what happens to the visitor."),
        None => {}
    }
    if let Act::Redirect(to) = &rule.act {
        let host = to.strip_prefix("https://").or_else(|| to.strip_prefix("http://")).unwrap_or_default();
        let good = |b: u8| b.is_ascii_graphic() && !b"\"'\\<>`".contains(&b);
        if to.len() > 1000 || host.is_empty() || host.starts_with(['/', ':', '?']) || !to.bytes().all(good) {
            return reject("The address must be a whole one that begins with https:// or http://.");
        }
    }
    Ok(())
}

fn turn_away(home: &str, folder: &str, act: &Act, over: &BTreeMap<String, i64>) -> Work {
    let to = if let Act::Redirect(to) = act { to.clone() } else { String::new() };
    let until = over.values().max().copied().unwrap_or_default();
    let users = if to.is_empty() { Vec::new() } else { over.keys().cloned().collect() };
    Work::Folder(folders::Work::TurnAway { dir: format!("{home}/{folder}"), users, to, until })
}

impl<S: system::System> Panel<S> {
    pub(crate) fn leech(
        &self,
        inner: std::sync::MutexGuard<'_, Inner<S>>,
        caller: &Caller,
        op: AnyOp,
    ) -> Result<Reply, Failure> {
        session::gate(caller, &op)?;
        access::check(&inner, caller, &op)?;
        let AnyOp::Leech(op) = op else { return Err(Failure::AccessDenied) };
        let user = op.account().to_owned();
        caller.may_use(&user)?;
        let home = inner.account(&user)?.home.clone();
        let known = inner.store.state.stats.leech.get(&user).cloned().unwrap_or_default();
        let (dir, rule) = match op {
            Op::List { .. } => return Ok(Reply::Folders(known.keys().map(|f| format!("{home}/{f}")).collect())),
            Op::Look { dir, .. } => (dir, None),
            Op::Set { dir, rule, .. } => {
                check(&rule)?;
                (dir, Some(Some(rule)))
            }
            Op::Delete { dir, .. } => (dir, Some(None)),
        };
        let (worker, who) = who(&inner, &user)?;
        drop(inner);
        let _place = self.busy.enter(&user, false)?;
        let work = |work: Work| match worker.run(&who, work).map_err(internal("work on the files"))? {
            Ok(FilesReply::Folder(reply)) => Ok(*reply),
            Ok(_) => reject("The program for files gave an answer that does not fit."),
            Err(why) => Err(Failure::Rejected(why)),
        };
        let folders::Reply::Folder(found) = work(Work::Folder(folders::Work::Look { dir: dir.clone() }))? else {
            return reject("The program for files gave an answer that does not fit.");
        };
        // One name for a folder, whatever the caller wrote.
        let folder = parts(found.path.strip_prefix(&home).unwrap_or_default()).join("/");
        let old = known.get(&folder);
        let Some(rule) = rule else {
            let folders::Reply::Users(closed) = work(Work::Folder(folders::Work::ClosedUsers { dir }))? else {
                return reject("The program for files gave an answer that does not fit.");
            };
            let over = old.map(|w| w.over.iter().filter(|(_, at)| **at > now()));
            return Ok(Reply::Folder {
                path: found.path,
                protected: found.protected,
                rule: old.map(|w| w.rule.clone()),
                over: over.into_iter().flatten().map(|(n, at)| (n.clone(), *at)).collect(),
                closed,
            });
        };
        if let Some(rule) = &rule {
            let p = self.lock();
            if !found.protected {
                return reject("This folder asks nobody for a password. Protect it with one first.");
            }
            if old.is_none() && known.len() >= MOST_FOLDERS {
                return reject(format!("At most {MOST_FOLDERS} folders can be watched."));
            }
            let place = parts(&folder);
            let shown = |w: &crate::sites::Website| {
                let root = parts(w.docroot.strip_prefix(&home).unwrap_or_default());
                root.starts_with(&place) || place.starts_with(&root)
            };
            if !domains::websites(&p, &user).iter().any(shown) {
                return reject("No website shows this folder.");
            }
            if let Act::Redirect(to) = &rule.act
                && leads_back(&p, &user, &folder, to)
            {
                return reject("This address is in the folder itself. Choose a page outside of it.");
            }
        } else if old.is_none() {
            return reject("This folder is not watched.");
        }
        // Nobody stays turned away by a rule that is gone. It also says now what would fail later.
        let redirects = |rule: &Rule| matches!(rule.act, Act::Redirect(_));
        if rule.as_ref().is_some_and(redirects) || old.is_some_and(|w| redirects(&w.rule)) {
            work(turn_away(&home, &folder, &Act::Tell, &BTreeMap::new()))?;
        }
        let mut p = self.lock();
        p.account(&user)?;
        let saved = p.store.update(|s| {
            let all = s.stats.leech.entry(user.clone()).or_default();
            match rule {
                Some(rule) => drop(all.insert(folder, Watched { rule, over: BTreeMap::new() })),
                None => drop(all.remove(&folder)),
            }
            s.stats.leech.retain(|_, all| !all.is_empty());
        });
        saved.map_err(internal("save the change"))?;
        Ok(Reply::Done)
    }

    /// After a count. Without the lock, because customers' folders can be slow.
    pub(super) fn act_on_leeches(&self, user: &str, sign_ins: &mut SignIns) {
        let (watched, ready, account) = {
            let p = self.lock();
            let watched = p.store.state.stats.leech.get(user).cloned().unwrap_or_default();
            sign_ins.tidy(&watched);
            let (Ok(ready), Ok(a), false) = (who(&p, user), p.account(user), watched.is_empty()) else { return };
            (watched, ready, a.clone())
        };
        for (folder, before) in watched {
            let mut over = before.over.clone();
            over.retain(|_, until| *until > now());
            let users = sign_ins.seen.get(&folder);
            let new: BTreeSet<String> = users
                .into_iter()
                .flatten()
                .filter(|(name, places)| places.len() > before.rule.most as usize && !over.contains_key(*name))
                .map(|(name, _)| name.clone())
                .collect();
            if new.is_empty() && over == before.over {
                continue;
            }
            if before.rule.act != Act::Close {
                over.extend(new.iter().map(|n| (n.clone(), now() + TIME)));
            }
            if let Err(why) = self.act_on(user, &account, &ready, &folder, &before, &over, &new) {
                // The next count tries again.
                panelkeel_log::warn!("visitors of {user} with too many sign-ins could not be stopped: {why}");
                continue;
            }
            for name in &new {
                sign_ins.seen.entry(folder.clone()).or_default().remove(name);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn act_on(
        &self,
        user: &str,
        account: &store::Account,
        (worker, who): &crate::files::Ready,
        folder: &str,
        before: &Watched,
        over: &BTreeMap<String, i64>,
        new: &BTreeSet<String>,
    ) -> Result<(), String> {
        let home = &account.home;
        let run = |work: Work| worker.run(who, work).map_err(|e| e.to_string())?.map(drop);
        let mut done = Vec::new();
        match &before.rule.act {
            Act::Redirect(_) => run(turn_away(home, folder, &before.rule.act, over))?,
            Act::Close => {
                for name in new {
                    let close = folders::Work::CloseUser { dir: format!("{home}/{folder}"), user: name.clone() };
                    match run(Work::Folder(close)) {
                        Ok(()) => done.push(name),
                        // Deleted since then, or in a list that the panel does not keep.
                        Err(why) => panelkeel_log::warn!("a password of {user} could not be closed: {why}"),
                    }
                }
            }
            Act::Tell => {}
        }
        let mut p = self.lock();
        let same = |w: &Watched| w.rule == before.rule;
        let current = p.store.state.stats.leech.get(user).and_then(|all| all.get(folder)).is_some_and(same)
            && p.account(user).is_ok_and(|a| (a.uid, a.created_at) == (account.uid, account.created_at));
        if !current {
            drop(p);
            // Somebody changed the rule in the meantime, and it must leave nothing behind.
            return run(turn_away(home, folder, &Act::Tell, &BTreeMap::new()));
        }
        let saved = p.store.update(|s| {
            if let Some(w) = s.stats.leech.get_mut(user).and_then(|all| all.get_mut(folder)) {
                w.over = over.clone();
            }
        });
        saved.map_err(|e| e.to_string())?;
        if let Some(to) = &before.rule.email {
            for name in new {
                let what = match &before.rule.act {
                    Act::Tell => "Nothing else happened: you chose only to get this message.".to_owned(),
                    Act::Redirect(to) => format!("For two hours, everybody with this name gets to {to} instead."),
                    Act::Close if done.contains(&name) => {
                        "The password is closed now. To open the folder for this visitor again, set a new password."
                            .to_owned()
                    }
                    Act::Close => {
                        "The password could not be closed. Is the visitor in a list that the panel does not keep?"
                            .to_owned()
                    }
                };
                let text = format!(
                    "The visitor “{name}” signed in to the folder “{folder}” of the account “{user}” from more than {} places within two hours. Perhaps somebody gave the password away.\n\n{what}",
                    before.rule.most
                );
                p.send_to(std::slice::from_ref(to), "A folder's password is used in many places", &text);
            }
        }
        Ok(())
    }
}
