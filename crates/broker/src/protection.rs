//! Greylisting, viruses, advice, and settings that make the server harder to attack.
//!
//! Some of this asks the network or takes long, so it runs without the lock on
//! the panel's state, and takes that lock only to read or save something.

mod advice;
pub(crate) mod greylist;
pub(crate) mod hardening;
#[cfg(test)]
mod tests;
pub(crate) mod viruses;
pub(crate) mod waiting;

use crate::{Caller, FakeSystem, Inner, Panel, access, session, system};
use panelkeel_proto::greylist::{Entries, Settings};
use panelkeel_proto::protection::{Op, Reply};
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Reply as AnyReply};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub(crate) greylist: greylist::State,
    pub(crate) viruses: viruses::State,
    pub(crate) hardening: hardening::State,
}

/// What this part does to the operating system.
pub trait System: waiting::System {
    fn greylist_ready(&self) -> bool;
    fn greylist_settings(&mut self, settings: &Settings) -> io::Result<()>;
    /// The newest triplets, at most this many.
    fn greylist_entries(&self, most: usize) -> io::Result<Entries>;
    fn viruses_installed(&self) -> bool;
    fn viruses_ready(&self) -> bool;
    /// How old the newest list of known viruses is.
    fn signatures_age(&self) -> Option<Duration>;
    fn hardening(&self) -> io::Result<hardening::Found>;
    fn harden(&mut self, step: &hardening::Step) -> io::Result<()>;
}

impl System for system::Linux {
    fn greylist_ready(&self) -> bool {
        greylist::ready()
    }
    fn greylist_settings(&mut self, settings: &Settings) -> io::Result<()> {
        greylist::write(settings)
    }
    fn greylist_entries(&self, most: usize) -> io::Result<Entries> {
        greylist::ask(most)
    }
    fn viruses_installed(&self) -> bool {
        viruses::installed()
    }
    fn viruses_ready(&self) -> bool {
        viruses::ready()
    }
    fn signatures_age(&self) -> Option<Duration> {
        viruses::signatures_age()
    }
    fn hardening(&self) -> io::Result<hardening::Found> {
        hardening::find()
    }
    fn harden(&mut self, step: &hardening::Step) -> io::Result<()> {
        hardening::apply(step, crate::security::nft)
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub greylist: Option<Settings>,
    pub fail: bool,
    pub no_scanner: bool,
    pub found: hardening::Found,
    pub steps: Vec<hardening::Step>,
}

fn told_to_fail(fail: bool) -> io::Result<()> {
    if fail { Err(io::Error::other("told to fail")) } else { Ok(()) }
}

impl System for FakeSystem {
    fn greylist_ready(&self) -> bool {
        true
    }
    fn greylist_settings(&mut self, settings: &Settings) -> io::Result<()> {
        told_to_fail(self.protection.fail)?;
        self.protection.greylist = Some(settings.clone());
        Ok(())
    }
    fn greylist_entries(&self, _: usize) -> io::Result<Entries> {
        Ok(Entries { total: 1, entries: vec![greylist::example()] })
    }
    fn viruses_installed(&self) -> bool {
        !self.protection.no_scanner
    }
    fn viruses_ready(&self) -> bool {
        !self.protection.no_scanner
    }
    fn signatures_age(&self) -> Option<Duration> {
        Some(Duration::from_secs(3600))
    }
    fn hardening(&self) -> io::Result<hardening::Found> {
        Ok(self.protection.found.clone())
    }
    fn harden(&mut self, step: &hardening::Step) -> io::Result<()> {
        told_to_fail(self.protection.fail)?;
        self.protection.steps.push(step.clone());
        Ok(())
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn protect(&self, caller: &Caller, op: Op) -> Outcome {
        let op = AnyOp::Protection(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        let AnyOp::Protection(op) = op else { return Err(Failure::AccessDenied) };
        match &op {
            Op::GreylistDomains { account }
            | Op::SetGreylistDomains { account, .. }
            | Op::ScanAreas { account }
            | Op::StartScan { account, .. }
            | Op::StopScan { account }
            | Op::ScanStatus { account }
            | Op::Disinfect { account, .. }
            | Op::WaitingBoxes { account }
            | Op::SetWaiting { account, .. }
            | Op::Waiting { account, .. } => {
                caller.may_use(account)?;
                self.lock().account(account)?;
            }
            _ => caller.need("all")?,
        }
        self.protect_with(caller, op).map(AnyReply::Protection)
    }

    fn protect_with(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        match op {
            Op::RuleSets => self.lock().rule_sets(),
            Op::PreviewRuleSet { url } => self.preview_rules(&url),
            Op::AddRuleSet { url, on } => self.add_rules(&url, on),
            Op::UpdateRuleSet { url } => self.update_rules(&url),
            Op::RemoveRuleSet { id } => self.lock().remove_rules(&id),
            Op::FollowRuleSet { id, on } => self.lock().follow_rule_set(&id, on),
            Op::ReportRule { rows, email, kind, message, send } => {
                self.report_rule(&rows, [&email, &kind, &message], send)
            }
            op @ (Op::Viruses
            | Op::SetViruses { .. }
            | Op::SetScanAreas { .. }
            | Op::ScanAreas { .. }
            | Op::StartScan { .. }
            | Op::StopScan { .. }
            | Op::ScanStatus { .. }
            | Op::Disinfect { .. }) => viruses::run(self, op),
            op @ (Op::WaitingBoxes { .. } | Op::SetWaiting { .. } | Op::Waiting { .. }) => {
                waiting::run(self, caller, op)
            }
            Op::Advice => {
                // Looks at many files, so without the lock.
                let reboot = self.machine().needs_reboot();
                advice::all(&self.lock(), &reboot).map(Reply::Advice)
            }
            op @ (Op::RestrictRoot { .. }
            | Op::AllowRoot
            | Op::Hardening
            | Op::Harden { .. }
            | Op::SetAdministrator { .. }
            | Op::PortRules
            | Op::SetPortRules { .. }) => hardening::run(&mut self.lock(), caller, op),
            op => greylist::run(&mut self.lock(), op),
        }
    }

    /// Lists that others publish change. Called every minute, and mostly does nothing.
    pub fn follow_others(&self) {
        self.look_up_providers();
        self.follow_rules();
    }
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
pub(crate) fn account_removed<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    inner.store.update(|s| {
        s.protection.greylist.forget(user);
        s.protection.viruses.forget(user);
        s.protection.hardening.forget(user);
    })
}
