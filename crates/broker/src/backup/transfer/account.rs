//! One item of a session, from the other server to the end of its check.

use super::super::jobs::Work;
use super::super::{Notes, problem, reason, restore, tools};
use super::source::hex;
use super::{check, title};
use crate::session::How;
use crate::{Caller, Inner, Panel, features, internal, random_text, reject, system};
use panelkeel_proto::backup::{Options, Outcome};
use panelkeel_proto::features::{Op as Feature, Reply as Features, Settings, Write as WriteList};
use panelkeel_proto::resellers::{Op as Reseller, Reseller as Privileges};
use panelkeel_proto::transfer::*;
use panelkeel_proto::{Failure, Op as AnyOp, Reply as AnyReply};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

fn root() -> Caller {
    Caller::root(How::Local)
}

impl<S: system::System> Panel<S> {
    pub(super) fn move_item(&self, id: &str, n: usize) -> Result<(), Failure> {
        let (session, item, seconds, log, stop) = {
            let mut p = self.lock();
            let session = p.session_of(id)?.clone();
            let item = session.items.get(n).cloned();
            let item = item.ok_or_else(|| Failure::Rejected("The item is gone.".into()))?;
            let stop = p.backup.moves.stops.entry(id.into()).or_default().clone();
            (session, item, p.settings().restore_timeout, p.move_log(id, Some(n)), stop)
        };
        let mut work = Work::new(self, seconds)?;
        work.log_to(&log)?;
        work.stop = stop;
        work.log(&format!("{} from {}.", title(&item.what), session.host));
        let mut notes = Notes::default();
        let result = match &item.what {
            What::FeatureList { name } => self.lock().take_feature_list(id, name, &mut notes),
            What::Package { name } => self.lock().take_package(id, name, &mut notes),
            What::Account(a) => return self.take_account(&mut work, &session, n, a),
        };
        work.note(&notes, 0);
        self.lock().change_item(id, n, |i| i.findings = notes.0)?;
        result
    }

    fn take_account(&self, work: &mut Work<S>, session: &Session, n: usize, a: &Account) -> Result<(), Failure> {
        let id = &session.id;
        let mut notes = Notes::default();
        let mut checked = Vec::new();
        let mut result = self.bring(work, session, n, a, &mut notes, &mut checked);
        if result.is_ok() && notes.count(Outcome::Failed) > 0 {
            let first = notes.0.iter().find(|f| f.result == Outcome::Failed).map(|f| f.text.clone());
            result = reject(format!(
                "{} parts are not here as they were. The first: {}",
                notes.count(Outcome::Failed),
                first.unwrap_or_default()
            ));
        }
        if let Err(e) = result {
            // Every program that worked on the account has ended by now.
            let stopped = work.stop.load(Ordering::Relaxed);
            let mut p = self.lock();
            let had = p.session_of(id)?.items.get(n).is_some_and(|i| i.uid.is_some());
            let keep = session.keep_incomplete && !stopped;
            let end = match p.give_up(id, n, keep) {
                Err(e) => format!(" {}", reason(&e)),
                Ok(()) if had && keep => " The incomplete account stays here, as asked.".into(),
                Ok(()) if had => {
                    " The incomplete account was removed here. The one at the other server is as it was.".into()
                }
                Ok(()) => String::new(),
            };
            p.change_item(id, n, |i| (i.findings, i.checked) = (notes.0, checked))?;
            drop(p);
            let text = format!("{}{end}", reason(&e));
            work.log(&text);
            return reject(text);
        }
        // The account is here and complete. What follows can fail without harm to it.
        let mut seen = notes.0.len();
        if a.reseller {
            self.lock().take_privileges(id, a, &mut notes);
            work.note(&notes, seen);
            seen = notes.0.len();
        }
        // Before the switch, which asks for a complete account.
        let text = restore::summary(&notes);
        self.lock().change_item(id, n, |i| {
            (i.step, i.findings, i.checked, i.problem) = (Step::Done, notes.0.clone(), checked, text);
        })?;
        if a.switch {
            match self.switch(id, &a.user, false) {
                Ok(()) => notes.add("ZoneFile", Outcome::Restored, "The DNS zones at the other server name this one."),
                Err(e) => {
                    let text = format!("The DNS zones at the other server were not changed. {}", reason(&e));
                    notes.add("ZoneFile", Outcome::Skipped, text);
                }
            }
            work.note(&notes, seen);
            let text = restore::summary(&notes);
            self.lock().change_item(id, n, |i| (i.findings, i.problem) = (notes.0, text))?;
        }
        work.log("Done.");
        Ok(())
    }

    /// Fetches, restores and checks.
    fn bring(
        &self,
        work: &mut Work<S>,
        session: &Session,
        n: usize,
        a: &Account,
        notes: &mut Notes,
        checked: &mut Vec<String>,
    ) -> Result<(), Failure> {
        let id = &session.id;
        let step = |step: Step| self.lock().change_item(id, n, |i| i.step = step);
        let file = self.fetch_archive(work, session, n, a, notes)?;
        step(Step::Restoring)?;
        let options = Options {
            user: Some(a.local.clone()),
            restricted: !session.trusted,
            databases: !a.skip.databases,
            ..Options::default()
        };
        // Nothing of an existing account is overwritten, so what is new is only this session's.
        let made = |p: &mut Inner<S>| {
            let uid = p.account(&a.local).ok().map(|x| x.uid);
            if let Err(e) = p.change_item(id, n, |i| i.uid = uid) {
                panelkeel_log::error!("transfer: the new account {} is not noted: {}", a.local, reason(&e));
            }
        };
        restore::restore(work, &file, &options, Some(&a.user), notes, made)?;
        step(Step::Checking)?;
        work.log("Comparing the account with the archive.");
        let since = notes.0.len();
        let left = work.seconds_left()?;
        let mut part = work.part(left)?;
        let done = check::check(&mut part, &file, a, &options, notes, checked);
        work.take_log(part);
        checked.iter().for_each(|c| work.log(c));
        work.note(notes, since);
        done?;
        work.seconds_left().map(drop)
    }

    fn fetch_archive(
        &self,
        work: &mut Work<S>,
        session: &Session,
        n: usize,
        a: &Account,
        notes: &mut Notes,
    ) -> Result<File, Failure> {
        let count = Arc::new(AtomicU64::new(0));
        let mut remote = {
            let mut p = self.lock();
            p.backup.moves.bytes.insert((session.id.clone(), n), count.clone());
            p.remote_of(&session.id)?
        };
        let expected = session.items.get(n).map_or(0, |i| i.expected);
        let free = tools::space(&work.folder).map_err(problem("look at the disk"))?.0;
        if free / 2 < expected {
            return reject(format!(
                "The account has {} MB, and its archive needs room beside it. This server has only {} MB free.",
                expected >> 20,
                free >> 20
            ));
        }
        let number = random_text(24, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("name the archive"))?;
        let path = work.folder.join("archive");
        let file = super::super::new_file(&path).map_err(problem("write the archive"))?;
        // The name goes at once, so nothing is left behind whatever happens.
        std::fs::remove_file(&path).map_err(problem("write the archive"))?;
        let mut to =
            tools::Guarded::new(file.try_clone().map_err(problem("write the archive"))?, &work.folder, Some(count));
        let (mut hash, mut bytes) = (Sha256::new(), 0u64);
        let (seconds, stop): (_, Arc<AtomicBool>) = (work.seconds_left()?, work.stop.clone());
        let got = remote.archive(self, a, &number, seconds, &stop, |piece| {
            bytes += piece.len() as u64;
            // However large the other server makes it, half of what is free stays free.
            if bytes > free / 2 {
                return Err(io::Error::other("The archive is larger than this server has room for."));
            }
            hash.update(piece);
            to.write_all(piece)
        });
        got?;
        // A connection that ends early looks like one that ends, so the other server is asked.
        let mut receipt = Receipt::default();
        for wait in [0, 1, 3, 10] {
            std::thread::sleep(Duration::from_secs(wait));
            receipt = remote.receipt(self, &a.user, &number)?;
            if receipt.ended {
                break;
            }
        }
        if !receipt.problem.is_empty() {
            return reject(format!("The other server could not finish the archive: {}", receipt.problem));
        }
        if !receipt.ended || receipt.bytes != bytes || receipt.sha256 != hex(hash) {
            return reject("The archive did not arrive as it was sent.");
        }
        work.log(&format!("The archive is here: {bytes} bytes, complete."));
        for name in &receipt.databases {
            notes.add("Mysql", Outcome::Failed, format!("The other server could not read the database {name}."));
        }
        for text in receipt.left_out.iter().take(100) {
            notes.add("Homedir", Outcome::Skipped, format!("The other server could not read a file: {text}"));
        }
        Ok(file)
    }
}

impl<S: system::System> Inner<S> {
    /// What the other server offers under this name.
    fn offered<T>(&self, id: &str, find: impl FnOnce(&Overview) -> Option<T>) -> Result<T, Failure> {
        let found = self.backup.moves.overviews.get(id).and_then(find);
        found.ok_or_else(|| Failure::Rejected("The other server does not offer this any more. Read it again.".into()))
    }

    fn take_feature_list(&mut self, id: &str, name: &str, notes: &mut Notes) -> Result<(), Failure> {
        const MODULE: &str = "FeatureList";
        let theirs = self.offered(id, |o| o.feature_lists.get(name).cloned())?;
        if features::may_assign(&self.store.state, &root(), name).is_ok() {
            notes.add(MODULE, Outcome::Skipped, "There is a feature list with this name here. It stays as it is.");
            return Ok(());
        }
        let AnyReply::Features(Features::Known(known)) = self.run(root(), AnyOp::Features(Feature::Known))? else {
            return reject("The features of this server are not known.");
        };
        let (settings, unknown): (Settings, Settings) =
            theirs.into_iter().partition(|(f, _)| known.iter().any(|k| k.id == *f));
        if !unknown.is_empty() {
            let names: Vec<String> = unknown.keys().take(20).map(|n| n.escape_debug().to_string()).collect();
            notes.add(MODULE, Outcome::Altered, format!("This server has no feature named {}.", names.join(", ")));
        }
        let op = Feature::WriteList { name: name.into(), settings, write: WriteList::New };
        self.run(root(), AnyOp::Features(op))?;
        notes.add(MODULE, Outcome::Restored, "The feature list was made.");
        Ok(())
    }

    fn take_package(&mut self, id: &str, name: &str, notes: &mut Notes) -> Result<(), Failure> {
        const MODULE: &str = "Package";
        let mut limits = self.offered(id, |o| o.packages.get(name).cloned())?;
        if self.store.state.packages.contains_key(name) {
            notes.add(MODULE, Outcome::Skipped, "There is a package with this name here. It stays as it is.");
            return Ok(());
        }
        if features::may_assign(&self.store.state, &root(), &limits.feature_list).is_err() {
            let list = std::mem::replace(&mut limits.feature_list, "default".into());
            let text =
                format!("There is no feature list “{}” here, so the package has “default”.", list.escape_debug());
            notes.add(MODULE, Outcome::Altered, text);
        }
        self.run(root(), AnyOp::AddPackage { name: name.into(), limits })?;
        notes.add(MODULE, Outcome::Restored, "The package was made.");
        Ok(())
    }

    /// Makes the account a reseller with what it had, but never with every privilege.
    fn take_privileges(&mut self, id: &str, a: &Account, notes: &mut Notes) {
        const MODULE: &str = "Reseller";
        let there = self.offered(id, |o| o.resellers.iter().find(|r| r.user == a.user).cloned());
        let Some(r) = notes.failure(MODULE, "The privileges", there) else { return };
        let Privileges { acls, limits, packages, name_servers, .. } = r;
        let user = || a.local.clone();
        let mut run = |what: &str, op: Reseller, notes: &mut Notes| {
            notes.failure(MODULE, what, self.run(root(), AnyOp::Resellers(op))).is_some()
        };
        if !run("The account as a reseller", Reseller::Add { user: user(), own_itself: false }, notes) {
            return;
        }
        let (mine, other): (BTreeSet<String>, BTreeSet<String>) =
            acls.into_iter().partition(|p| p != "all" && crate::ACLS.contains(&p.as_str()));
        if !other.is_empty() {
            let names: Vec<String> = other.iter().take(20).map(|n| n.escape_debug().to_string()).collect();
            notes.add(MODULE, Outcome::Altered, format!("These privileges were not given: {}.", names.join(", ")));
        }
        let mut good = run("The privileges", Reseller::SetPrivileges { user: user(), acls: mine }, notes);
        good &= run("The limits", Reseller::SetLimits { user: user(), limits }, notes);
        if !name_servers.is_empty() {
            good &= run("The name servers", Reseller::SetNameServers { user: user(), names: name_servers }, notes);
        }
        for (package, rule) in packages {
            good &= run("A package", Reseller::SetPackage { user: user(), package, rule }, notes);
        }
        if good {
            notes.add(MODULE, Outcome::Restored, "The account is a reseller with its privileges and limits.");
        }
    }
}
