//! Looks at the server every few minutes: brings failed services back, and
//! tells the administrator about them, about full disks and full memory.

use super::machine::Machine;
use super::{
    DISK_FULL, DISK_WARN, INTERVAL, Known, NO_DISKS, NO_MEMORY, Notice, QUIET_RECOVERY, SERVICES, THRESHOLD, locked,
};
use crate::{Panel, system};
use panelkeel_proto::server::{Disk, Service};
use panelkeel_proto::watch::{Answer, Question};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// What the last rounds found.
#[derive(Default)]
pub(crate) struct Seen {
    /// What was wrong with each service that was asked. Empty: nothing.
    pub problems: BTreeMap<String, String>,
    /// How often in a row a service did not answer.
    silent: BTreeMap<String, u64>,
    /// Services that did not come back, which the administrator knows.
    down: BTreeMap<String, String>,
    /// How full each disk was when the administrator was told.
    disks: BTreeMap<String, Level>,
    /// The kernel's counter in the last round.
    out_of_memory: Option<u64>,
}

impl Seen {
    /// After somebody changed the service by hand.
    pub fn forget(&mut self, name: &str) {
        self.problems.remove(name);
        self.silent.remove(name);
        self.down.remove(name);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Filling,
    Full,
}

fn notice(event: &'static str, subject: String, text: String) -> Notice {
    Notice { app: "chkservd", event, subject, text }
}

/// Which services need a restart, and why. `threshold` 0 never restarts one that runs.
fn failed(seen: &mut Seen, services: &[Service], threshold: u64) -> Vec<(String, String)> {
    let mut all = vec![];
    for s in services.iter().filter(|s| s.monitored) {
        let problem = seen.problems.get(&s.name).cloned().unwrap_or_default();
        let count = seen.silent.entry(s.name.clone()).or_default();
        *count = if problem.is_empty() || !s.running { 0 } else { *count + 1 };
        if !s.running {
            all.push((s.name.clone(), "it was not running".into()));
        } else if threshold > 0 && *count >= threshold {
            *count = 0;
            all.push((s.name.clone(), format!("it failed {threshold} checks in a row: {problem}")));
        }
    }
    all
}

fn percent(used: u64, all: u64) -> f64 {
    if all == 0 { 0.0 } else { used as f64 * 100.0 / all as f64 }
}

/// A message for each disk that got fuller than the limits since the last one.
fn full_disks(told: &mut BTreeMap<String, Level>, disks: &[Disk], warn: f64, critical: f64) -> Vec<Notice> {
    let mut all = vec![];
    for d in disks {
        let space = percent(d.used, d.used + d.available);
        let files = percent(d.inodes_used, d.inodes);
        let most = space.max(files);
        let level = |less: f64| match most {
            m if m >= critical - less => Some(Level::Full),
            m if m >= warn - less => Some(Level::Filling),
            _ => None,
        };
        let now = level(0.0);
        let before = told.get(&d.mount).copied();
        if now > before {
            let what = if now == Some(Level::Full) { "almost full" } else { "filling up" };
            let mb = d.available / 1024;
            all.push(notice(
                "DiskUsage",
                format!("The disk {} is {what} ({most:.0} %)", d.mount),
                format!(
                    "{} on {}: {space:.1} % of the space and {files:.1} % of the possible files are used. {mb} MB are left.",
                    d.mount, d.device
                ),
            ));
        }
        // Around a limit, one point less must not count, or each round would send a message.
        match now.max(before.min(level(1.0))) {
            Some(l) => told.insert(d.mount.clone(), l),
            None => told.remove(&d.mount),
        };
    }
    all
}

impl<S: system::System> Panel<S> {
    /// How long to wait between two rounds.
    pub fn check_interval(&self) -> Duration {
        Duration::from_secs(self.lock().store.state.settings.number(&INTERVAL))
    }

    /// One round. It waits for changes that the administrator just makes.
    pub fn check_server(&self) {
        let machine = self.machine();
        if machine.is_changing() {
            panelkeel_log::debug!("no check now: the system starts, stops or installs something");
            return;
        }
        let mut notices = self.check_services(&machine);
        notices.extend(self.check_resources(&*machine));
        // After the locks are gone, and also for a mail server that has just come back.
        notices.iter().for_each(|n| self.tell(n));
    }

    fn check_resources(&self, m: &dyn Machine) -> Vec<Notice> {
        let settings = self.lock().store.state.settings.clone();
        let mut all = vec![];
        let mut seen = locked(&self.server.seen);
        if !settings.flag(&NO_DISKS) {
            match m.disks() {
                Ok(disks) => {
                    let (warn, full) = (settings.decimal(&DISK_WARN), settings.decimal(&DISK_FULL));
                    all.extend(full_disks(&mut seen.disks, &disks, warn, full));
                }
                Err(e) => panelkeel_log::error!("the disks could not be checked: {e}"),
            }
        }
        let now = m.out_of_memory();
        let before = seen.out_of_memory.replace(now);
        if let Some(before) = before
            && now > before
            && !settings.flag(&NO_MEMORY)
        {
            all.push(notice(
                "OOM",
                "The server ran out of memory".into(),
                format!("The system had to end {} program(s), because the memory was full.", now - before),
            ));
        }
        for n in &all {
            panelkeel_log::warn!("{}", n.subject);
        }
        all
    }

    fn ask_services(&self, m: &dyn Machine, names: Vec<String>) -> BTreeMap<String, String> {
        if names.is_empty() {
            return BTreeMap::new();
        }
        match m.ask(&Question::Services(names)) {
            Ok(Answer::Services(all)) => all.into_iter().collect(),
            other => {
                panelkeel_log::warn!("no service could be asked for an answer: {other:?}");
                BTreeMap::new()
            }
        }
    }

    fn check_services(&self, machine: &Arc<dyn Machine>) -> Vec<Notice> {
        let m = &**machine;
        let _busy = locked(&self.server.busy);
        self.restore_addresses(m);
        let settings = self.lock().store.state.settings.clone();
        let services = match self.read_services(m) {
            Ok(all) => all,
            Err(e) => {
                panelkeel_log::error!("the services could not be checked: {e}");
                return vec![];
            }
        };
        let names = services.iter().filter(|s| s.monitored && s.running).map(|s| s.name.clone()).collect();
        let problems = self.ask_services(m, names);
        let failed = {
            let mut seen = locked(&self.server.seen);
            seen.problems = problems;
            failed(&mut seen, &services, settings.number(&THRESHOLD))
        };
        let mut notices = vec![];
        // Several names can be one program, which needs one restart.
        let mut results: Vec<(&[&str], Result<(), String>)> = vec![];
        for (name, why) in &failed {
            let Some(known) = SERVICES.iter().find(|k| k.name == name) else { continue };
            let result = match results.iter().find(|(units, _)| *units == known.units) {
                Some((_, result)) => result.clone(),
                None => {
                    panelkeel_log::warn!("{name} is restarted, because {why}");
                    let result = self.bring_back(m, known);
                    results.push((known.units, result.clone()));
                    result
                }
            };
            let title = known.title;
            let mut seen = locked(&self.server.seen);
            match result {
                Ok(()) => {
                    let new = seen.down.remove(name).is_none();
                    if new || !settings.flag(&QUIET_RECOVERY) {
                        let text = format!("{title} ({name}) was restarted, because {why}. It runs again.");
                        notices.push(notice("Notify", format!("{title} was restarted"), text));
                    }
                }
                Err(e) => {
                    panelkeel_log::error!("{name} does not come back: {e}");
                    // Once, not in every round.
                    if seen.down.insert(name.clone(), e.clone()).is_none() {
                        let text = format!(
                            "{title} ({name}) was restarted, because {why}. It still does not work:\n\n{e}\n\n\
                             The panel tries again with every check and tells you when it works."
                        );
                        notices.push(notice("Notify", format!("{title} does not work"), text));
                    }
                }
            }
        }
        // Those that came back without help.
        let mut seen = locked(&self.server.seen);
        for s in services.iter().filter(|s| !failed.iter().any(|(name, _)| *name == s.name)) {
            let fine = !s.monitored || s.running && seen.problems.get(&s.name).is_none_or(String::is_empty);
            if fine && seen.down.remove(&s.name).is_some() && s.monitored && !settings.flag(&QUIET_RECOVERY) {
                let text = format!("{} ({}) works again.", s.title, s.name);
                notices.push(notice("Notify", format!("{} works again", s.title), text));
            }
        }
        notices
    }

    /// Restarts a service and asks it again.
    fn bring_back(&self, m: &dyn Machine, known: &Known) -> Result<(), String> {
        let explain = |e: std::io::Error| panelkeel_log::tidy(&e.to_string());
        self.restart_now(m, known).map_err(explain)?;
        let mut problem = "it stopped again".to_owned();
        for wait in [0, 2, 5] {
            std::thread::sleep(Duration::from_secs(if cfg!(test) { 0 } else { wait }));
            if !super::is_running(&m.units(known.units).map_err(explain)?) {
                continue;
            }
            let answers = self.ask_services(m, vec![known.name.into()]);
            problem = answers.get(known.name).cloned().unwrap_or_default();
            locked(&self.server.seen).problems.insert(known.name.into(), problem.clone());
            if problem.is_empty() {
                return Ok(());
            }
        }
        Err(problem)
    }

    /// Other programs, such as those that set up the network, can take addresses away.
    fn restore_addresses(&self, m: &dyn Machine) {
        self.settle(m);
        let added = super::every(&self.lock().store.state);
        if added.is_empty() {
            return;
        }
        match super::found_addresses(m) {
            Ok(found) if added.keys().all(|a| found.iter().any(|f| f.address == *a)) => {}
            Ok(_) => {
                panelkeel_log::warn!("an address of the server was missing and is added again");
                if let Err(e) = m.set_addresses(&added, &[]) {
                    panelkeel_log::error!("the server's addresses could not be added: {e}");
                }
            }
            Err(e) => panelkeel_log::warn!("the server's addresses could not be read: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(used: u64, inodes_used: u64) -> Disk {
        Disk {
            device: "/dev/x".into(),
            mount: "/".into(),
            kind: "ext4".into(),
            total: 1000,
            used,
            available: 1000 - used,
            inodes: 100,
            inodes_used,
        }
    }

    #[test]
    fn a_disk_is_reported_when_it_gets_fuller_and_not_again() {
        let mut told = BTreeMap::new();
        let mut round = |used, inodes| full_disks(&mut told, &[disk(used, inodes)], 80.0, 90.0).len();
        assert_eq!(round(799, 1), 0);
        assert_eq!(round(800, 1), 1);
        assert_eq!(round(850, 1), 0);
        // Around the limit.
        assert_eq!((round(795, 1), round(801, 1)), (0, 0));
        assert_eq!(round(900, 1), 1);
        assert_eq!((round(895, 1), round(900, 1)), (0, 0));
        assert_eq!((round(500, 1), round(900, 1)), (0, 1));
        assert_eq!((round(500, 1), round(100, 95)), (0, 1));
    }
}
