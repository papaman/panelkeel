use super::{Programs, System};
use crate::FakeSystem;
use panelkeel_proto::software::{Change, Job, Package, Plan, Profile, State, Work};
use panelkeel_software::Releases;
use panelkeel_software::packages::Steps;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

/// Remembers what it was told, for tests.
#[derive(Clone, Default)]
pub struct Fake {
    pub now: Arc<Mutex<FakePrograms>>,
}

pub struct FakePrograms {
    pub installed: BTreeMap<String, String>,
    pub offered: BTreeSet<String>,
    pub needed: BTreeSet<String>,
    pub updates: BTreeSet<String>,
    /// Newest first.
    pub jobs: Vec<Job>,
    pub log: String,
    /// Jobs end as soon as they begin.
    pub instant: bool,
    pub held: Vec<String>,
    pub releases: Option<Releases>,
    pub can_update: bool,
    pub profiles: BTreeMap<String, Profile>,
}

impl Default for FakePrograms {
    fn default() -> Self {
        let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
        let installed =
            ["apache2", "php-fpm", "php8.1-common", "php8.1-fpm", "php8.3-common", "php8.3-fpm", "php8.3-gd", "htop"];
        let mut offered = set(&installed);
        offered.extend(set(&["cowsay", "php8.3-imagick", "php8.1-gd", "php8.1-dev"]));
        Self {
            installed: installed.map(|n| (n.to_owned(), "1.0".to_owned())).into(),
            offered,
            needed: set(&["apache2", "php-fpm", "php-gd", "nftables"]),
            updates: set(&["htop"]),
            jobs: vec![],
            log: String::new(),
            instant: false,
            held: vec![],
            releases: None,
            can_update: false,
            profiles: BTreeMap::new(),
        }
    }
}

impl Fake {
    pub fn now(&self) -> MutexGuard<'_, FakePrograms> {
        self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends the newest job.
    pub fn end(&self, ok: bool, message: &str) {
        if let Some(job) = self.now().jobs.first_mut() {
            (job.ok, job.ended, job.message) = (Some(ok), Some(job.started + 1), message.into());
        }
    }
}

impl System for FakeSystem {
    fn programs(&self) -> Arc<dyn Programs> {
        Arc::new(self.software.clone())
    }
}

impl Programs for Fake {
    fn installed(&self) -> io::Result<BTreeMap<String, String>> {
        Ok(self.now().installed.clone())
    }
    fn offered(&self) -> io::Result<BTreeSet<String>> {
        Ok(self.now().offered.clone())
    }
    fn needed(&self) -> io::Result<BTreeSet<String>> {
        Ok(self.now().needed.clone())
    }
    fn updates(&self) -> io::Result<Steps> {
        Ok(Steps { upgrade: self.now().updates.clone(), ..Steps::default() })
    }

    fn describe(&self, names: &[String]) -> io::Result<Vec<Package>> {
        let now = self.now();
        let one = |n: &String| {
            let installed = now.installed.get(n).cloned();
            Package {
                name: n.clone(),
                state: match &installed {
                    Some(_) if now.updates.contains(n) => State::Updatable,
                    Some(_) => State::Installed,
                    None => State::NotInstalled,
                },
                installed,
                latest: Some(if now.updates.contains(n) { "1.1-2" } else { "1.0" }.into()),
                architecture: "amd64".into(),
                section: "web".into(),
                about: format!("{n} in one line"),
                description: "More of it".into(),
                homepage: "https://example.org/".into(),
                size: 2048,
                source: "http://archive.example noble/main".into(),
                requires: if n == "php-fpm" { vec!["php8.3-fpm (>= 8.3)".into()] } else { vec!["libc6".into()] },
                conflicts: vec![],
            }
        };
        let known = |n: &&String| now.installed.contains_key(*n) || now.offered.contains(*n);
        Ok(names.iter().filter(known).map(one).collect())
    }

    fn plan(&self, change: &Change) -> io::Result<Result<Plan, String>> {
        let now = self.now();
        if let Some(n) = change.install.iter().find(|n| !now.offered.contains(*n)) {
            return Ok(Err(format!("Unable to locate package {n}")));
        }
        if let Some(n) = change.remove.iter().find(|n| now.needed.contains(*n)) {
            return Ok(Err(format!("The panel needs “{n}”.")));
        }
        let (here, new): (Vec<_>, Vec<_>) = change.install.iter().cloned().partition(|n| now.installed.contains_key(n));
        let (remove, gone): (Vec<_>, Vec<_>) =
            change.remove.iter().cloned().partition(|n| now.installed.contains_key(n));
        let unaffected = here.into_iter().chain(gone).collect();
        Ok(Ok(Plan { install: new, remove, upgrade: change.upgrade.clone(), unaffected, notes: vec![] }))
    }

    fn jobs(&self) -> io::Result<Vec<Job>> {
        Ok(self.now().jobs.clone())
    }

    fn begin(&self, work: Work) -> io::Result<u32> {
        let mut now = self.now();
        let id = now.jobs.first().map_or(1, |j| j.id + 1);
        let started = 1_700_000_000;
        let (ended, ok) = if now.instant { (Some(started + 1), Some(true)) } else { (None, None) };
        now.jobs.insert(0, Job { id, work, started, ended, ok, message: String::new() });
        Ok(id)
    }

    fn log(&self, _: u32, offset: u64, _: bool) -> io::Result<(Vec<String>, u64)> {
        let text = self.now().log.clone();
        let from = (offset as usize).min(text.len());
        Ok((text[from..].lines().map(str::to_owned).collect(), text.len() as u64))
    }

    fn held(&self) -> io::Result<Vec<String>> {
        Ok(self.now().held.clone())
    }
    fn hold(&self, version: &str) -> io::Result<()> {
        self.now().held.push(version.into());
        Ok(())
    }
    fn release(&self, version: &str) -> io::Result<()> {
        self.now().held.retain(|v| v != version);
        Ok(())
    }
    fn releases(&self) -> Option<Releases> {
        self.now().releases.clone()
    }
    fn can_update(&self) -> bool {
        self.now().can_update
    }
    fn profiles(&self) -> io::Result<BTreeMap<String, Profile>> {
        Ok(self.now().profiles.clone())
    }
    fn save_profile(&self, file: &str, profile: &Profile) -> io::Result<String> {
        self.now().profiles.insert(file.into(), profile.clone());
        Ok(format!("/profiles/{file}"))
    }
}
