//! The other side: what this server tells and sends to one that gets its accounts.

use super::super::jobs::{Work, gaps};
use super::super::pack::{self, Sink};
use super::super::{problem, reason};
use crate::session::How;
use crate::{Caller, Inner, Panel, db, features, reject, system};
use panelkeel_proto::backup::Skip;
use panelkeel_proto::transfer::*;
use panelkeel_proto::{Failure, Op as AnyOp, Reply as AnyReply, features::Op as Feature, features::Reply as Features};
use panelkeel_proto::{resellers::Op as Reseller, resellers::Reply as Resellers};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

/// Archives that wait to be sent.
const MOST_WAITING: usize = 16;
/// How long the end of an archive is remembered.
const REMEMBERED: Duration = Duration::from_secs(3600);

/// An archive that somebody waits for.
struct Sending {
    account: String,
    id: String,
    skip: Skip,
    to: File,
}

#[derive(Default)]
pub(super) struct Live {
    waiting: VecDeque<Sending>,
    /// By account and the caller's number.
    receipts: BTreeMap<(String, String), (Receipt, Instant)>,
}

impl Live {
    pub fn forget(&mut self) {
        self.receipts.retain(|_, (r, at)| !r.ended || at.elapsed() < REMEMBERED);
    }
}

/// Counts and hashes what goes through.
pub(in crate::backup) struct Measured<W> {
    pub to: W,
    pub hash: Sha256,
    pub bytes: u64,
}

impl<W: Write> Write for Measured<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.to.write(bytes)?;
        self.hash.update(&bytes[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

pub(in crate::backup) fn hex(hash: Sha256) -> String {
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl<S: system::System> Inner<S> {
    pub(super) fn offer(&mut self) -> Result<Overview, Failure> {
        let root = || Caller::root(How::Local);
        let mut accounts = Vec::new();
        for (user, a) in self.store.state.accounts.clone() {
            if self.store.state.nodes.keeps(&user) {
                continue;
            }
            let info = self.info(&user, &a);
            accounts.push(Offered {
                databases: db::copy::count(self, &user),
                user,
                domain: a.domain,
                owner: a.owner,
                package: a.package,
                ip: a.ip,
                suspended: a.suspension.is_some(),
                disk_used_mb: info.disk_used_mb,
            });
        }
        let mut feature_lists = BTreeMap::new();
        if let AnyReply::Features(Features::Names(names)) = self.run(root(), AnyOp::Features(Feature::Lists))? {
            // Every server has the others.
            for name in names.into_iter().filter(|n| !features::is_open(n)) {
                let op = AnyOp::Features(Feature::ReadList { name });
                if let AnyReply::Features(Features::List { name, settings }) = self.run(root(), op)? {
                    feature_lists.insert(name, settings);
                }
            }
        }
        let mut resellers = Vec::new();
        if let AnyReply::Resellers(Resellers::Names(names)) = self.run(root(), AnyOp::Resellers(Reseller::List))? {
            for user in names {
                let op = AnyOp::Resellers(Reseller::Read { user: Some(user) });
                if let AnyReply::Resellers(Resellers::Reseller(r)) = self.run(root(), op)? {
                    resellers.push(*r);
                }
            }
        }
        Ok(Overview {
            format: FORMAT,
            version: env!("CARGO_PKG_VERSION").into(),
            hostname: self.system.hostname(),
            accounts,
            packages: self.store.state.packages.clone(),
            feature_lists,
            resellers,
        })
    }

    pub(super) fn receipt(&self, account: &str, id: &str) -> Result<Receipt, Failure> {
        let found = self.backup.moves.source.receipts.get(&(account.to_owned(), id.to_owned()));
        found.map(|(r, _)| r.clone()).ok_or_else(|| Failure::Rejected("No such archive was sent.".into()))
    }
}

impl<S: system::System> Panel<S> {
    /// Answers with a pipe at once. The archive follows when its turn comes.
    pub(super) fn send(&self, account: &str, id: &str, skip: Skip) -> Result<File, Failure> {
        if !(8..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return reject("The number of the archive must have 8 to 64 letters and digits.");
        }
        let (from, to) = io::pipe().map_err(problem("open a pipe"))?;
        let mut p = self.lock();
        p.account(account)?;
        let live = &mut p.backup.moves.source;
        let key = (account.to_owned(), id.to_owned());
        if live.receipts.contains_key(&key) {
            return reject("An archive with this number was sent already.");
        }
        if live.waiting.len() >= MOST_WAITING || live.waiting.iter().filter(|w| w.account == account).count() > 0 {
            return reject("Too many archives wait to be sent. Try again later.");
        }
        live.receipts.insert(key, (Receipt::default(), Instant::now()));
        let to = File::from(OwnedFd::from(to));
        live.waiting.push_back(Sending { account: account.into(), id: id.into(), skip, to });
        Ok(File::from(OwnedFd::from(from)))
    }

    /// Sends the next archive that somebody waits for. False if there is none.
    pub fn send_next(&self) -> bool {
        let (next, seconds) = {
            let mut p = self.lock();
            let Some(next) = p.backup.moves.source.waiting.pop_front() else { return false };
            (next, p.settings().backup_timeout)
        };
        let Sending { account, id, skip, to } = next;
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("archive for another server"));
        panelkeel_log::info!("sending {account}");
        // The end of the pipe must stay open until the receipt is written.
        let held = to.try_clone();
        let work = || self.send_one(&account, &skip, to, seconds);
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let done = done.unwrap_or_else(|_| reject("The server made a mistake."));
        let receipt = done.unwrap_or_else(|e| {
            panelkeel_log::warn!("sending {account} broke off: {}", reason(&e));
            Receipt { problem: reason(&e), ..Receipt::default() }
        });
        let entry = (Receipt { ended: true, ..receipt }, Instant::now());
        self.lock().backup.moves.source.receipts.insert((account, id), entry);
        drop(held);
        true
    }

    fn send_one(&self, account: &str, skip: &Skip, to: File, seconds: u64) -> Result<Receipt, Failure> {
        let mut work = Work::new(self, seconds)?;
        let to = Measured { to: io::BufWriter::with_capacity(1 << 16, to), hash: Sha256::new(), bytes: 0 };
        let top = format!("cpmove-{account}");
        let (to, report) = pack::pack(&mut work, account, skip, true, &top, Sink::new(to, true), |_| ())?;
        let mut to = to.finish().map_err(problem("write the archive"))?;
        to.flush().map_err(problem("write the archive"))?;
        if !report.failed.is_empty() {
            panelkeel_log::warn!("{account}: {}", gaps(&report));
        }
        Ok(Receipt {
            ended: true,
            problem: String::new(),
            bytes: to.bytes,
            sha256: hex(to.hash),
            left_out: report.notes,
            databases: report.failed,
        })
    }
}
