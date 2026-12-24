//! The WordPress sites, repositories and apps of one account, for its backups.
//!
//! Their files and databases have places of their own in the archive. These are
//! the records, and everything in them passes the rules for new ones again.

use super::*;
use crate::backup::{Move, Notes};
use crate::db::copy::renamed;
use crate::mail::copy::moved;
use panelkeel_proto::backup::Outcome;

const MODULE: &str = "Apps";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    sites: Vec<StoredSite>,
    repositories: BTreeMap<String, StoredRepository>,
    apps: Vec<App>,
    web: Vec<web::StoredWebApp>,
}

/// Without jobs and what they have not finished making. Nothing if the account has nothing else.
pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Option<Copy> {
    let mine = p.mine(user)?;
    let unfinished = |is: &dyn Fn(&Then) -> bool| mine.jobs.iter().any(|j| j.info.ended.is_none() && is(&j.then));
    let half_site = |id: u64| unfinished(&|t| matches!(t, Then::NewSite(i) | Then::RemovedSite(i) if *i == id));
    let half_repository = |root: &str| unfinished(&|t| matches!(t, Then::NewRepository(r) if r == root));
    let copy = Copy {
        sites: mine.sites.values().filter(|s| !half_site(s.site.id)).cloned().collect(),
        repositories: mine
            .repositories
            .iter()
            .filter(|(root, _)| !half_repository(root))
            .map(|(root, r)| (root.clone(), r.clone()))
            .collect(),
        // The names of their sockets are secrets of this server, so new ones are made.
        apps: mine.apps.values().map(|a| a.app.clone()).collect(),
        web: mine.web.values().cloned().map(web::StoredWebApp::without_place).collect(),
    };
    let empty = copy.sites.is_empty() && copy.repositories.is_empty() && copy.apps.is_empty() && copy.web.is_empty();
    (!empty).then_some(copy)
}

impl Copy {
    /// Everything that must be the same on another server, by what it is, as it looks there.
    pub(crate) fn listed(&self, to: &Move) -> BTreeMap<String, serde_json::Value> {
        let path_of = |id| self.sites.iter().find(|s| Some(s.site.id) == id).map(|s| moved(&s.site.path, to));
        let own = |name: &Option<String>| name.as_ref().map(|n| renamed(n, to));
        // Every server gives sites numbers of its own.
        let sites = self.sites.iter().map(|s| {
            let (path, database, user) = (moved(&s.site.path, to), own(&s.site.database), own(&s.database_user));
            let what = (&s.site.domain, s.site.secure, &s.site.version, database, user, path_of(s.site.copy_of));
            (format!("WordPress {path}"), serde_json::json!(what))
        });
        let repositories = self
            .repositories
            .iter()
            .map(|(root, r)| (format!("repository {}", moved(root, to)), serde_json::json!((&r.name, &r.source))));
        let apps = self.apps.iter().map(|a| {
            let there = App { path: moved(&a.path, to), ..a.clone() };
            (format!("app {}", a.name), serde_json::json!(there))
        });
        let web = self.web.iter().map(|a| (format!("web application {}", a.name), a.listed(&to.home)));
        sites.chain(repositories).chain(apps).chain(web).collect()
    }
}

/// After files, domains and databases, because the records name them.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, copy: Copy, notes: &mut Notes) {
    let (mut numbers, mut copies) = (HashMap::new(), Vec::new());
    let mut done = [0; 4];
    for old in copy.sites.into_iter().take(MAX_SITES) {
        let what = format!("The WordPress at {}", tidy(&address(&old.site)));
        let (number, copy_of) = (old.site.id, old.site.copy_of);
        if let Some(id) = notes.failure(MODULE, &what, site(p, to, old)) {
            numbers.insert(number, id);
            copies.extend(copy_of.map(|of| (id, of)));
            done[0] += 1;
        }
    }
    let copies: Vec<(u64, u64)> = copies.iter().filter_map(|(id, of)| Some((*id, *numbers.get(of)?))).collect();
    if !copies.is_empty() {
        let saved = p.save_apps(&to.user, |m, _| {
            for (id, of) in copies {
                m.sites.entry(id).and_modify(|s| s.site.copy_of = Some(of));
            }
        });
        notes.failure(MODULE, "Which WordPress is a copy of which", saved);
    }
    for (root, r) in copy.repositories.into_iter().take(MAX_REPOSITORIES) {
        let what = format!("The repository in {}", tidy(&root));
        done[1] += usize::from(notes.failure(MODULE, &what, repository(p, to, &root, r)).is_some());
    }
    for a in copy.apps.into_iter().take(MAX_APPS) {
        let what = format!("The app {}", tidy(&a.name));
        done[2] += usize::from(notes.failure(MODULE, &what, app(p, to, a)).is_some());
    }
    for a in copy.web {
        let what = format!("The web application {}", tidy(&a.name));
        done[3] += usize::from(notes.failure(MODULE, &what, p.restore_web(to, a)).is_some());
    }
    for (n, what) in done.into_iter().zip(["WordPress sites", "repositories", "apps", "web applications"]) {
        if n > 0 {
            notes.add(MODULE, Outcome::Restored, format!("{n} {what} are in the panel again."));
        }
    }
}

fn site<S: system::System>(p: &mut Inner<S>, to: &Move, old: StoredSite) -> Result<u64, Failure> {
    let user = &to.user;
    let place = p.place(user, &old.site.domain, &old.site.folder)?;
    let known = p.mine(user).and_then(|m| m.sites.values().find(|s| s.site.path == place.path)).map(|s| s.site.id);
    let mut new = match known {
        Some(id) => p.stored_site(user, id)?.clone(),
        None => p.new_site(user, &place, Some(old.site.secure), None)?,
    };
    new.site.version = tidy(&old.site.version);
    new.site.made_at = old.site.made_at;
    // Removing a site deletes these, so they must be the account's own.
    let own = |name: Option<String>, is_user| name.map(|n| renamed(&n, to)).filter(|n| db::is_own(p, user, n, is_user));
    (new.site.database, new.database_user) = (own(old.site.database, false), own(old.database_user, true));
    p.save_apps(user, |m, last| {
        if known.is_none() {
            *last += 1;
            new.site.id = *last;
        }
        let id = new.site.id;
        m.sites.insert(id, new);
        id
    })
}

fn repository<S: system::System>(
    p: &mut Inner<S>,
    to: &Move,
    root: &str,
    mut r: StoredRepository,
) -> Result<(), Failure> {
    let root = folder(&to.home, &moved(root, to))?;
    check_repository_name(&r.name)?;
    r.source.as_ref().map_or(Ok(()), check_source)?;
    if let Some((_, c)) = &mut r.last_deployment {
        for text in [&mut c.identifier, &mut c.author, &mut c.message] {
            *text = tidy(text);
        }
    }
    if p.mine(&to.user).is_some_and(|m| !m.repositories.contains_key(&root) && m.repositories.len() >= MAX_REPOSITORIES)
    {
        return reject(format!("An account can have up to {MAX_REPOSITORIES} repositories."));
    }
    p.save_apps(&to.user, |m, _| {
        m.repositories.insert(root, r);
    })
}

fn app<S: system::System>(p: &mut Inner<S>, to: &Move, mut app: App) -> Result<(), Failure> {
    app.path = moved(&app.path, to);
    match p.app(&to.user, &app.name).cloned() {
        Ok(old) => {
            p.check_app(&to.user, &mut app, Some(old.id))?;
            // The next generation, because its files are other ones now.
            p.change_apps(&to.user, |m, _| {
                m.apps.insert(app.name.clone(), StoredApp { app, generation: old.generation + 1, ..old });
            })
        }
        Err(_) => p.register_app(&to.user, app),
    }
}
