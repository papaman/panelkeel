//! Node.js applications with a domain of their own, taken from an archive or
//! from Git and built here.
//!
//! The broker keeps what was asked for and what is live. Everything that
//! touches the files is a job of `panelkeel-apps`, as the customer. None of
//! those is waited for with the broker's lock.

use super::*;
use crate::domains as names;
use crate::{features, pg};
use panelkeel_proto::webapps::{
    self, AccountApps, Available, Build, Category, DatabaseChange, DeployError, DeployedApp, Detected, Engine,
    EnvStatus, FOLDER, HealthSettings, LastDeploy, NeedsVersion, Program, Status, Suggested, Turn, Versions, WebApp,
    Work,
};
use std::collections::BTreeSet;

/// Per account. Each has its program and its packages.
const MOST: usize = 10;
/// How long a caller waits for a program to answer after its start.
const PATIENCE: Duration = Duration::from_secs(10);
/// For the first answer after a deploy. The service gives up earlier.
const FIRST_ANSWER: i64 = 300;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Settings {
    pub(super) default_tag: String,
    pub(super) disallowed: BTreeSet<String>,
    pub(super) health: HealthSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredWebApp {
    pub(super) id: u64,
    pub(super) generation: u64,
    /// See `AppSpec`.
    socket: Secret,
    pub(super) name: String,
    pub(super) domain: String,
    /// The customer confirmed that it may take the place of a website.
    use_existing: bool,
    /// The domain that a deploy made. It belongs to the application.
    made_domain: Option<String>,
    source: webapps::Source,
    appdir: String,
    detected: Detected,
    /// What the customer chose instead of what was detected.
    build_command: Option<String>,
    startup_command: Option<String>,
    output_dir: Option<String>,
    package_manager: Option<String>,
    pub(super) tag: String,
    production: bool,
    pub(super) auto_recovery: Option<bool>,
    deployname: Option<String>,
    database: Option<StoredDatabase>,
    pub(super) live: Option<Current>,
    pub(super) stopped: bool,
    /// The last thing that was tried failed.
    errored: bool,
    last_deploy: Option<LastDeploy>,
    /// The deploy whose program has not answered yet, and since when.
    pub(super) pending: Option<(String, i64)>,
    #[serde(default)]
    pub(super) health: health::Record,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDatabase {
    engine: Engine,
    name: String,
    user: String,
    password: Secret,
    port: u16,
    /// The database server on another machine, if it is there.
    #[serde(default)]
    host: Option<String>,
    created: bool,
}

impl StoredDatabase {
    fn host(&self) -> String {
        match self.engine {
            Engine::Mysql => self.host.clone().unwrap_or_else(|| "localhost".into()),
            Engine::Postgresql => std::env::var("PANELKEEL_PG_SOCKET").unwrap_or_else(|_| "/run/postgresql".into()),
        }
    }
}

/// What the last good deploy put in place. Later changes wait for the next one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Current {
    pub(super) domain: String,
    appdir: String,
    /// Nothing for files that the web server shows.
    pub(super) command: Option<String>,
    pub(super) tag: String,
    pub(super) at: i64,
}

/// A refusal, some with a published name.
enum No {
    Failure(Failure),
    Named(&'static str, String),
}

impl From<Failure> for No {
    fn from(f: Failure) -> Self {
        Self::Failure(f)
    }
}

fn named<T>(category: &'static str, message: impl Into<String>) -> Result<T, No> {
    Err(No::Named(category, message.into()))
}

fn no<T>(message: impl Into<String>) -> Result<T, No> {
    Err(No::Failure(Failure::Rejected(message.into())))
}

pub(super) fn deploy_id(job: &JobInfo) -> String {
    let day = chrono::DateTime::from_timestamp(job.queued as i64, 0).unwrap_or_default().format("%Y%m%d");
    format!("dp-{day}-{:04}", job.id)
}

/// Changes a suggested command to another package manager.
fn with_manager(command: &str, from: &str, to: &str) -> String {
    match command.strip_prefix(from).and_then(|c| c.strip_prefix(" run ")) {
        Some(script) => format!("{to} run {script}"),
        None => command.into(),
    }
}

impl StoredWebApp {
    fn manager(&self) -> &str {
        self.package_manager.as_deref().unwrap_or(&self.detected.package_manager)
    }

    fn suggested(&self, command: Option<&String>) -> Option<String> {
        Some(with_manager(command?, &self.detected.package_manager, self.manager()))
    }

    fn build_command(&self) -> Option<String> {
        self.build_command.clone().or_else(|| self.suggested(self.detected.build_command.as_ref()))
    }

    fn startup_command(&self) -> Option<String> {
        if self.category() != Category::Server {
            return None;
        }
        self.startup_command.clone().or_else(|| self.suggested(self.detected.startup_command.as_ref()))
    }

    /// Undocumented: what the customer sets counts more than what was detected.
    fn category(&self) -> Category {
        match (&self.startup_command, &self.output_dir) {
            (Some(_), _) => Category::Server,
            (None, Some(_)) => Category::Static,
            (None, None) => self.detected.category,
        }
    }

    fn output_dir(&self) -> Option<String> {
        self.output_dir.clone().or_else(|| self.detected.output_dir.clone())
    }

    pub(super) fn is_live_program(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.command.is_some())
    }

    pub(super) fn dir(&self, home: &str) -> String {
        format!("{home}/{FOLDER}/{}", self.name)
    }

    /// The socket that the application opens itself.
    pub(super) fn own_socket(&self, home: &str) -> String {
        format!("{}/app.sock", self.dir(home))
    }

    /// These count more than variables of the same name that the customer set.
    fn database_variables(&self) -> Environment {
        let Some(d) = &self.database else { return Environment::new() };
        let host = d.host();
        let mut all = vec![
            ("DB_HOST", host.clone()),
            ("DB_NAME", d.name.clone()),
            ("DB_PORT", d.port.to_string()),
            ("DB_USER", d.user.clone()),
            ("DB_PASSWORD", d.password.0.clone()),
        ];
        if d.engine == Engine::Postgresql {
            // Names and password have only letters, digits, “_” and “-”, which need no encoding.
            let place = format!("{}?host={}&port={}", d.name, host.replace('/', "%2F"), d.port);
            all.push(("DATABASE_URL", format!("postgresql://{}:{}@localhost/{place}", d.user, d.password.0)));
        }
        all.into_iter().map(|(n, v)| (n.into(), Secret(v))).collect()
    }

    pub(super) fn spec(&self, who: &Who) -> Option<AppSpec> {
        let live = self.live.as_ref().filter(|_| !self.stopped)?;
        let source = format!("{}/source", self.dir(&who.home));
        Some(AppSpec {
            id: self.id,
            socket: self.socket.clone(),
            who: who.clone(),
            path: if live.appdir.is_empty() { source } else { format!("{source}/{}", live.appdir) },
            base_uri: "/".into(),
            production: self.production,
            environment: self.database_variables(),
            log: format!("{FOLDER}/{}/app.log", self.name),
            generation: self.generation,
            program: Some(Program {
                command: live.command.clone()?,
                tag: live.tag.clone(),
                socket: self.own_socket(&who.home),
            }),
        })
    }

    /// For the records of an account in a backup.
    pub(super) fn without_place(mut self) -> Self {
        self.socket = Secret(String::new());
        self.pending = None;
        self.health = health::Record::default();
        self
    }

    pub(super) fn listed(&self, home: &str) -> serde_json::Value {
        let database = self.database.as_ref().map(|d| (d.engine, d.created));
        let live = self.live.as_ref().map(|l| (&l.domain, &l.command, &l.tag));
        serde_json::json!((self.dir(home), &self.domain, &self.source, &self.appdir, live, self.stopped, database))
    }
}

/// The documentation calls it a slug.
fn check_name(name: &str) -> Result<(), No> {
    let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if name.is_empty() || name.len() > 40 || !name.bytes().all(good) || name.starts_with('-') || name.ends_with('-') {
        return no("The name may have up to 40 lowercase letters, digits and “-”, and no “-” at its ends.");
    }
    Ok(())
}

/// A folder of the source, relative to its top.
fn below(text: &str) -> Result<String, No> {
    let good = |p: &str| {
        p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@+".contains(&b))
            && !["", ".", "..", ".git", "node_modules"].contains(&p)
            && !p.starts_with('-')
    };
    let path = text.strip_prefix("./").unwrap_or(text).trim_end_matches('/');
    if path == "." || path.is_empty() {
        return Ok(String::new());
    }
    if path.len() > 200 || !path.split('/').all(good) {
        return no("A folder must be relative to the top of the source, without spaces and special characters.");
    }
    Ok(path.into())
}

fn check_command(text: &str) -> Result<(), No> {
    if text.len() > 1000 || text.chars().any(char::is_control) {
        return no("A command may have up to 1000 characters in one line.");
    }
    Ok(())
}

/// The documented limits.
fn check_variables(e: &Environment) -> Result<(), No> {
    if e.len() > 64 {
        return no("An application can have up to 64 variables.");
    }
    if e.iter().map(|(n, v)| n.len() + v.0.len()).sum::<usize>() > 16384 {
        return no("The variables together may have up to 16384 bytes.");
    }
    for (name, value) in e {
        let letters = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if name.is_empty() || name.len() > 128 || !letters || name.as_bytes()[0].is_ascii_digit() {
            return no("The name of a variable may have up to 128 letters, digits and “_”, and no digit first.");
        }
        if name == "PORT" {
            return no("The variable PORT is set by the server.");
        }
        if value.0.chars().count() > 4096 || value.0.chars().any(char::is_control) {
            return no(format!("The value of “{name}” may have up to 4096 characters, all in one line."));
        }
    }
    Ok(())
}

fn check_origin(source: &webapps::Source) -> Result<(), No> {
    match source {
        webapps::Source::Archive { path } => {
            let parts = || path.split('/');
            if path.is_empty() || path.len() > 500 || path.chars().any(char::is_control) || parts().any(|p| p == "..") {
                return named("source_invalid", "The source must be a file, named from the home directory.");
            }
        }
        webapps::Source::Git { url, branch, key } => {
            let source = super::Source { remote_name: "origin".into(), url: url.clone() };
            if let Err(Failure::Rejected(why)) = check_source(&source) {
                return named("source_invalid", why);
            }
            branch.as_deref().map_or(Ok(()), check_branch)?;
            if let Some(key) = key {
                let good = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
                if key.is_empty() || key.len() > 100 || !key.bytes().all(good) || key.starts_with(['.', '-']) {
                    return no("This is not a name of an SSH key.");
                }
                if url.contains("://") && !url.starts_with("ssh://") {
                    return no("An SSH key is only for an SSH address, such as git@example.com:me/app.git.");
                }
            }
        }
    }
    Ok(())
}

/// Versions in the server's own order: those with long support, which have even numbers, then the newest.
pub(super) fn ordered(tags: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut all: Vec<String> = tags.keys().cloned().collect();
    all.sort_by_key(|t| {
        let n: u32 = t.parse().unwrap_or(0);
        (n % 2, std::cmp::Reverse(n))
    });
    all
}

impl Settings {
    /// Stored settings that would leave nothing are ignored, as documented.
    pub(super) fn allows(&self, tag: &str, all: &[String]) -> bool {
        !self.disallowed.contains(tag) || all.iter().all(|t| self.disallowed.contains(t))
    }

    fn default_of(&self, all: &[String]) -> Option<String> {
        let allowed = |t: &&String| self.allows(t, all);
        let chosen = all.iter().filter(allowed).find(|t| **t == self.default_tag);
        chosen.or_else(|| all.iter().find(allowed)).cloned()
    }
}

// ---- what other parts of the broker ask ----

fn live_on<'a>(state: &'a store::State, user: &str, names: &'a [String]) -> Option<(&'a StoredWebApp, &'a Current)> {
    let all = state.apps.accounts.get(user)?.web.values();
    all.filter_map(|a| Some((a, a.live.as_ref()?))).find(|(_, l)| names.contains(&l.domain))
}

/// The way to the application of a website. One that was stopped keeps it, so
/// that visitors do not see what else is in the website's folder.
pub(super) fn route(state: &store::State, user: &str, names: &[String]) -> Option<Route> {
    let (a, l) = live_on(state, user, names)?;
    l.command.as_ref()?;
    Some(Route { base_uri: "/".into(), id: a.id, socket: a.socket.clone(), public: None })
}

/// The folder that the web server shows instead of the website's own, for an application without a program.
pub(crate) fn shown(state: &store::State, user: &str, names: &[String]) -> Option<String> {
    let (a, l) = live_on(state, user, names)?;
    let home = &state.accounts.get(user)?.home;
    l.command.is_none().then(|| format!("{}/site", a.dir(home)))
}

pub(super) fn is_taken(state: &store::State, user: &str, names: &[String]) -> bool {
    live_on(state, user, names).is_some()
}

/// The application that is on one of these domains, or will be.
pub(crate) fn on_domain<'a>(state: &'a store::State, user: &str, names: &[&str]) -> Option<&'a str> {
    let mut all = state.apps.accounts.get(user)?.web.values();
    let on = |d: &str| names.contains(&d);
    all.find(|a| on(&a.domain) || a.live.as_ref().is_some_and(|l| on(&l.domain))).map(|a| a.name.as_str())
}

impl<S: system::System> Inner<S> {
    pub(super) fn web_app(&self, user: &str, name: &str) -> Result<&StoredWebApp, Failure> {
        let found = self.mine(user).and_then(|m| m.web.values().find(|a| a.name == name));
        found.ok_or_else(|| Failure::Rejected("The account has no web application with this name.".into()))
    }

    fn save_web(&mut self, user: &str, id: u64, change: impl FnOnce(&mut StoredWebApp)) -> Result<(), Failure> {
        self.save_apps(user, |m, _| {
            m.web.entry(id).and_modify(change);
        })
    }

    pub(super) fn runtimes(&self) -> Result<BTreeMap<String, Vec<String>>, Failure> {
        match self.ask_runner(&Ask::Runtimes)? {
            Answer::Runtimes(all) => Ok(all),
            _ => Err(strange()),
        }
    }

    pub(super) fn deploying(&self, user: &str, id: u64) -> Option<&StoredJob> {
        self.jobs(user).find(|j| j.info.ended.is_none() && matches!(&j.then, Then::WebApp { id: i, .. } if *i == id))
    }

    pub(super) fn web_status(&self, user: &str, a: &StoredWebApp) -> Status {
        if a.pending.is_some() || self.deploying(user, a.id).is_some() {
            return Status::Deploying;
        }
        let Some(live) = &a.live else { return if a.errored { Status::Errored } else { Status::Created } };
        let failed = || matches!(self.report(a), Some(Report { status: AppStatus::Failed(_), .. }));
        if a.stopped {
            Status::Stopped
        } else if a.errored || (live.command.is_some() && failed()) {
            Status::Errored
        } else {
            Status::Running
        }
    }

    /// What the service says about the present start of a program.
    pub(super) fn report(&self, a: &StoredWebApp) -> Option<&Report> {
        self.apps.apps.get(&a.id).filter(|r| r.generation == a.generation && !a.stopped)
    }

    pub(super) fn is_secure(&self, user: &str, domain: &str) -> bool {
        let website = names::websites(self, user).into_iter().find(|w| w.names().iter().any(|n| n == domain));
        website.is_some_and(|w| ssl::trusted(self, user, &w))
    }

    fn describe_web(&self, user: &str, a: &StoredWebApp, look: Option<webapps::Look>) -> WebApp {
        let look = look.unwrap_or_default();
        let category = a.category();
        let database = a.database.as_ref().map(|d| webapps::Database {
            engine: d.engine,
            name: d.name.clone(),
            host: d.host(),
            port: d.port,
            created: d.created,
            variables: a.database_variables().into_keys().collect(),
        });
        WebApp {
            name: a.name.clone(),
            domain: a.domain.clone(),
            use_existing_domain: a.use_existing,
            secure: self.is_secure(user, &a.domain),
            source: a.source.clone(),
            appdir: a.appdir.clone(),
            framework: a.detected.framework.clone(),
            category,
            build_command: a.build_command(),
            startup_command: a.startup_command(),
            output_dir: a.output_dir(),
            package_manager: a.manager().into(),
            runtime_tag: a.tag.clone(),
            runtime_range: look.range.map(|r| tidy(&r)),
            production: a.production,
            auto_recovery: a.auto_recovery,
            deployname: a.deployname.clone(),
            instance: a.live.as_ref().map(|_| format!("{}.{user}.{}", a.deployname.as_ref().unwrap_or(&a.name), a.id)),
            database,
            deployed: a.live.is_some(),
            status: self.web_status(user, a),
            environment: look.environment.into_iter().map(|(n, v)| (n, Secret(v))).collect(),
            env_status: look.env_status,
            health: a.health.shown(),
            last_deploy: a.last_deploy.clone(),
        }
    }

    // ---- the domain ----

    /// Whether the account has the domain already. Refuses one that the application cannot get.
    fn check_web_domain(&self, user: &str, a: &StoredWebApp) -> Result<bool, No> {
        let domain = &a.domain;
        let state = &self.store.state;
        let website = names::websites(self, user).into_iter().find(|w| w.names().contains(domain));
        let here = website.as_ref().map_or_else(|| vec![domain.clone()], Website::names);
        let others = self.mine(user).into_iter().flat_map(|m| m.web.values()).filter(|o| o.id != a.id);
        for o in others {
            if here.contains(&o.domain) || o.live.as_ref().is_some_and(|l| here.contains(&l.domain)) {
                return named("domain_in_use", format!("The application “{}” has this domain.", o.name));
            }
        }
        let Some(_) = website else {
            if !names::names(state, user).iter().any(|n| names::below(domain, n)) {
                return no("The domain must belong to the account, or be below a domain of the account.");
            }
            return Ok(false);
        };
        let mine = self.mine(user);
        if mine.is_some_and(|m| m.apps.values().any(|o| here.contains(&o.app.domain) && o.app.base_uri == "/")) {
            return named("domain_unavailable", "Another Node.js or Python app has this address. Remove it first.");
        }
        if mine.is_some_and(|m| m.sites.values().any(|s| here.contains(&s.site.domain) && s.site.folder.is_empty())) {
            return named("domain_unavailable", "This domain shows a WordPress site. Remove it first.");
        }
        if a.made_domain.as_ref() != Some(domain) && !a.use_existing {
            return named(
                "domain_unavailable",
                "The account uses this domain for something else. Confirm with “use_existing_domain” that the \
                 application may take its place.",
            );
        }
        Ok(true)
    }

    fn change_web_domain(
        &self,
        user: &str,
        a: &mut StoredWebApp,
        domain: Option<String>,
        confirmed: Option<bool>,
    ) -> Result<Vec<String>, No> {
        let mut notes = Vec::new();
        let Some(domain) = domain else {
            // “Only meaningful alongside domain.”
            if confirmed.is_some() {
                notes.push("“use_existing_domain” had no effect without “domain”.".into());
            }
            return Ok(notes);
        };
        let domain = match domain.trim() {
            "" => format!("{}.{}", a.name, self.account(user)?.domain),
            text => validate::domain(text).map_err(Failure::Rejected)?,
        };
        let same = domain == a.domain;
        if same && a.use_existing && confirmed == Some(false) {
            return named(
                "domain_unavailable",
                "A confirmation cannot be taken back. Give the application another domain instead.",
            );
        }
        a.use_existing = confirmed.unwrap_or(same && a.use_existing);
        a.domain = domain;
        let exists = self.check_web_domain(user, a)?;
        // Nothing to take over.
        a.use_existing &= exists && a.made_domain.as_ref() != Some(&a.domain);
        Ok(notes)
    }

    // ---- the database ----

    fn may_use_engine(&self, user: &str, engine: Engine) -> Result<(), No> {
        let feature = if engine == Engine::Mysql { "mysql" } else { "postgres" };
        if features::has(&self.store.state, user, feature) {
            return Ok(());
        }
        no(format!("The account does not have this feature: {}.", features::name(feature)))
    }

    fn add_web_database(&mut self, user: &str, a: &mut StoredWebApp, wanted: &DatabaseChange) -> Result<(), No> {
        let (engine, link) = match wanted {
            DatabaseChange::Create(e) => (*e, None),
            DatabaseChange::Link(e, name) => (*e, Some(name.clone())),
            DatabaseChange::Remove => return Ok(()),
        };
        if a.database.is_some() {
            return no("The application has a database already. Remove it first.");
        }
        self.may_use_engine(user, engine)?;
        // Without letters that would need an encoding somewhere.
        let password = random_text(32, b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
            .map_err(internal("generate a password"))?;
        let password = Secret(password);
        let slug = a.name.replace('-', "_");
        if let Some(name) = &link {
            let (here, there) = (db::is_own(self, user, name, false), pg::is_own(self, user, name, false));
            match (engine, here, there) {
                (Engine::Mysql, true, _) | (Engine::Postgresql, _, true) => {}
                (Engine::Mysql, _, true) => return no("This is a PostgreSQL database. Use db_engine=postgresql."),
                (Engine::Postgresql, true, _) => return no("This is a MySQL database. Use db_engine=mysql."),
                _ => return no("The account has no database with this name."),
            }
        }
        let exists = "The account has a database or a database user with the application's name already.";
        let new = link.is_none();
        let (name, account, (host, port)) = match engine {
            Engine::Mysql => {
                let (own, database, taken) = db::name_for_app(self, user, &slug)?;
                if taken || (new && database) {
                    return named("database_exists", exists);
                }
                let name = link.unwrap_or_else(|| own.clone());
                let place = db::for_app(self, user, &name, &own, new, &password.0)?;
                (name, own, place)
            }
            Engine::Postgresql => {
                let ([own, account], [database, taken]) = pg::names_for_app(self, user, &slug)?;
                if taken || (new && database) {
                    return named("database_exists", exists);
                }
                let name = link.unwrap_or(own);
                pg::for_app(self, user, &name, &account, new, &password.0)?;
                let port = std::env::var("PANELKEEL_PG_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(5432);
                (name, account, (None, port))
            }
        };
        a.database = Some(StoredDatabase { engine, name, user: account, password, port, host, created: new });
        Ok(())
    }

    /// Deletes the user that was made for the application, and with `data` its database.
    /// Returns whether the database is gone, and what is left over.
    fn drop_web_database(&mut self, user: &str, d: &StoredDatabase, data: bool) -> (bool, Vec<String>) {
        let mut notes = Vec::new();
        let mut removed = false;
        let mut delete = |p: &mut Self, name: &str, is_user: bool| {
            let done = match d.engine {
                Engine::Mysql => db::delete_own(p, user, name, is_user),
                Engine::Postgresql => pg::delete_own(p, user, name, is_user),
            };
            if let Err(e) = done {
                panelkeel_log::error!("{name} of {user} is left over: {e}");
                let what = if is_user { "database user" } else { "database" };
                notes.push(format!("The {what} “{name}” could not be deleted and is still there."));
                return false;
            }
            true
        };
        if data {
            removed = delete(self, &d.name, false);
        }
        delete(self, &d.user, true);
        (removed, notes)
    }

    // ---- deploys ----

    /// Publishes the account's websites with its applications, and starts and stops programs.
    fn apply_web(&mut self, user: &str, before: Option<Mine>) -> Result<(), Failure> {
        let site = self.site(user, false)?;
        if let Err(e) = self.system.publish_site(&site) {
            self.restore(user, before);
            return Err(internal("update the website")(e));
        }
        self.push();
        Ok(())
    }

    fn start_deploy(
        &mut self,
        caller: &Caller,
        user: &str,
        name: &str,
        pull: bool,
        notes: &mut Vec<String>,
    ) -> Result<JobInfo, No> {
        let a = self.web_app(user, name)?.clone();
        let who = self.who(user)?;
        if !self.system.serves_apps() {
            return no("This server is not set up for apps.");
        }
        let category = a.category();
        let (build, startup) = (a.build_command(), a.startup_command());
        let output = (category == Category::Static).then(|| a.output_dir().unwrap_or_else(|| ".".into()));
        if output.is_none() && startup.is_none() {
            return named(
                "requires_build",
                "Nothing says how to run this application. Set its startup command, or the folder that the web server \
                 should show.",
            );
        }
        if !self.runtimes()?.contains_key(&a.tag) {
            return no(format!("This server has no Node.js {}. Choose another version.", a.tag));
        }
        if !self.check_web_domain(user, &a)? {
            let made = names::run(
                self,
                caller,
                panelkeel_proto::domains::Op::AddSubdomain {
                    account: Some(user.into()),
                    name: a.domain.clone(),
                    parent: None,
                    docroot: None,
                    canonical: false,
                },
            )?;
            if let panelkeel_proto::domains::Reply::Changed(c) = made {
                notes.extend(c.notes);
            }
            self.save_web(user, a.id, |s| s.made_domain = Some(s.domain.clone()))?;
        }
        let live =
            Current { domain: a.domain.clone(), appdir: a.appdir.clone(), command: startup, tag: a.tag.clone(), at: 0 };
        let job = webapps::Job::Build(Box::new(Build {
            dir: a.dir(&who.home),
            appdir: a.appdir.clone(),
            pull: (pull && matches!(a.source, webapps::Source::Git { .. })).then(|| a.source.clone()),
            manager: a.manager().into(),
            manager_chosen: a.package_manager.is_some(),
            tag: a.tag.clone(),
            command: build,
            output,
            environment: a.database_variables(),
        }));
        Ok(self.start(user, JobKind::WebApp, name, Job::WebApp(job), Then::WebApp { id: a.id, live }, |_| {})?)
    }

    /// Uses the end of a build. Returns what went wrong.
    pub(super) fn web_built(
        &mut self,
        user: &str,
        id: u64,
        live: &Current,
        info: &JobInfo,
        result: Result<Found, String>,
        canceled: bool,
    ) -> Result<Result<Found, String>, Failure> {
        let failed = |category, phase, reason, detail: &str| Some(DeployError::new(category, phase, reason, detail));
        let mut error = match &result {
            Ok(Found::WebApp(webapps::Found::Built)) => None,
            Ok(Found::WebApp(webapps::Found::NotBuilt(e))) => Some(DeployError {
                category: tidy(&e.category),
                phase: tidy(&e.phase),
                reason: tidy(&e.reason),
                detail: tidy(&e.detail),
                needs: e
                    .needs
                    .as_ref()
                    .map(|n| NeedsVersion { package: n.package.as_deref().map(tidy), range: tidy(&n.range) }),
            }),
            Ok(_) => failed("internal_error", "internal", "worker_exception", "The build gave no result."),
            Err(m) if m == TOO_LONG => failed("build_failed", "build", "timeout", m),
            Err(m) if canceled => failed("internal_error", "internal", "canceled", m),
            Err(m) => failed("internal_error", "internal", "worker_exception", m),
        };
        let deploy = deploy_id(info);
        let program = live.command.is_some();
        if error.is_none() {
            let before = self.mine(user).cloned();
            let live = Current { at: now(), ..live.clone() };
            let pending = program.then(|| (deploy.clone(), now()));
            self.save_web(user, id, |a| {
                a.live = Some(live);
                a.generation += 1;
                a.stopped = false;
                a.errored = false;
                a.pending = pending;
                a.health.forget_last();
            })?;
            if let Err(e) = self.apply_web(user, before) {
                panelkeel_log::error!("a web application of {user} was not published: {e:?}");
                error =
                    failed("internal_error", "config_sync", "worker_exception", "The website could not be changed.");
            }
        }
        if error.is_some() || !program {
            let error = error.clone();
            self.save_web(user, id, |a| {
                a.errored = error.is_some();
                a.last_deploy = Some(LastDeploy { deploy_id: deploy, at: now(), error });
            })?;
        }
        Ok(match error {
            Some(e) => Err(e.detail),
            None => result,
        })
    }

    /// Looks whether programs that were deployed answer now.
    pub(super) fn settle_web(&mut self) {
        let mut done: Vec<(String, u64, LastDeploy)> = Vec::new();
        let waiting =
            self.store.state.apps.accounts.iter().filter(|(_, m)| m.web.values().any(|a| a.pending.is_some()));
        for (user, mine) in waiting {
            let expected: Vec<u64> = self.specs().into_iter().filter(|s| s.who.user == *user).map(|s| s.id).collect();
            for a in mine.web.values() {
                let Some((deploy_id, since)) = &a.pending else { continue };
                let failed =
                    |phase, reason, detail: &str| Some(DeployError::new("start_failed", phase, reason, detail));
                let error = match self.report(a) {
                    Some(Report { status: AppStatus::Running, .. }) => None,
                    Some(r @ Report { status: AppStatus::Failed(why), .. }) => match (r.exit, r.signal) {
                        (None, None) => failed("listen", "not_listening", why),
                        (_, Some(9)) if r.out_of_memory.is_some_and(|n| n > 0) => failed("start", "oom_suspected", why),
                        (Some(127), _) => failed("start", "toolchain_missing", why),
                        _ => failed("start", "nonzero_exit", why),
                    },
                    _ if !expected.contains(&a.id) => {
                        failed("start", "stopped", "The application was stopped or lost its domain.")
                    }
                    _ if now() - since > FIRST_ANSWER => {
                        failed("start", "timeout", "The service for apps did not start it.")
                    }
                    _ => continue,
                };
                let last = LastDeploy { deploy_id: deploy_id.clone(), at: now(), error };
                done.push((user.clone(), a.id, last));
            }
        }
        for (user, id, last) in done {
            let saved = self.save_web(&user, id, |a| {
                a.pending = None;
                a.errored = last.error.is_some();
                a.last_deploy = Some(last);
            });
            if let Err(e) = saved {
                panelkeel_log::error!("the end of a deploy of {user} was not saved: {e:?}");
            }
        }
    }

    pub(super) fn web_is_pending(&self) -> bool {
        self.store.state.apps.accounts.values().any(|m| m.web.values().any(|a| a.pending.is_some()))
    }
}

/// Keeps others from working on the same application, while nothing holds the broker's lock.
struct Busy<'a, S: system::System>(&'a Panel<S>, (String, String));

impl<S: system::System> Drop for Busy<'_, S> {
    fn drop(&mut self) {
        self.0.lock().apps.busy.remove(&self.1);
    }
}

fn odd(found: webapps::Found) -> No {
    match found {
        webapps::Found::BadSource { category, message } => {
            // The customer's own process names it, so only known names count.
            const KNOWN: &[&str] = &[
                "source_invalid",
                "source_auth_failed",
                "source_host_key_failed",
                "source_credentials_required",
                "source_passphrase_required",
            ];
            let category = KNOWN.iter().find(|k| **k == category).copied().unwrap_or("source_invalid");
            No::Named(category, tidy(&message))
        }
        webapps::Found::NotEditable(why) => No::Named(
            "env_not_editable",
            match why {
                EnvStatus::Tracked => "The repository has the file .env, so the variables would be published. Remove it from the repository.",
                _ => "The variables are kept in the file .env, and nothing keeps it out of the repository. Add .env to .gitignore and commit that.",
            }
            .into(),
        ),
        _ => No::Failure(strange()),
    }
}

impl<S: system::System> Panel<S> {
    /// The caller is known, and may do this.
    pub(crate) fn web_apps(&self, caller: &Caller, op: webapps::Op) -> Result<webapps::Reply, Failure> {
        self.tend_apps();
        let done = match op {
            webapps::Op::Own { account, work } => {
                caller.may_use(&account)?;
                self.lock().account(&account)?;
                self.own_web(caller, &account, work)
            }
            other => {
                caller.need("all")?;
                self.lock().web_server(other).map_err(No::Failure)
            }
        };
        match done {
            Ok(reply) => Ok(reply),
            Err(No::Failure(f)) => Err(f),
            Err(No::Named(category, message)) => Ok(webapps::Reply::Refused { category: category.into(), message }),
        }
    }

    fn occupy(&self, user: &str, name: &str) -> Result<Busy<'_, S>, No> {
        let mut inner = self.lock();
        let what = (user.to_owned(), name.to_owned());
        if !inner.apps.busy.insert(what.clone()) {
            return no("Something is being done to this application at the moment. Try again when it has finished.");
        }
        Ok(Busy(self, what))
    }

    /// Runs a job that somebody waits for, as the customer.
    pub(super) fn as_customer(&self, user: &str, job: webapps::Job) -> Result<webapps::Found, Failure> {
        let (runner, ask) = {
            let mut p = self.lock();
            let ask = Ask::Run { epoch: p.next_epoch(), who: p.who(user)?, job: Job::WebApp(job) };
            (p.system.runner(), ask)
        };
        let found = match runner.ask(&ask).map_err(unreachable)? {
            Answer::Finished(f) => finished(f)?,
            Answer::Refused(why) => return reject(why),
            _ => return Err(strange()),
        };
        // Much can have happened in the meantime.
        self.lock().who(user)?;
        match found {
            Found::WebApp(f) => Ok(f),
            _ => Err(strange()),
        }
    }

    fn own_web(&self, caller: &Caller, user: &str, work: Work) -> Result<webapps::Reply, No> {
        use webapps::Reply;
        match work {
            Work::HasFeature => {
                let p = self.lock();
                let on = features::has(&p.store.state, user, "webapp") && p.system.serves_apps();
                Ok(Reply::HasFeature(on && p.runtimes().is_ok_and(|r| !r.is_empty())))
            }
            Work::Domains => {
                let p = self.lock();
                let live = p.mine(user).into_iter().flat_map(|m| m.web.values().filter_map(|a| a.live.as_ref()));
                Ok(Reply::Domains(live.map(|l| l.domain.clone()).collect()))
            }
            Work::Available => {
                let p = self.lock();
                let mut tags = p.runtimes()?;
                let all = ordered(&tags);
                let settings = &p.store.state.apps.web;
                tags.retain(|t, _| settings.allows(t, &all));
                let used = p.mine(user).map_or(0, |m| m.web.len());
                let default_tag = settings.default_of(&all).unwrap_or_default();
                Ok(Reply::Available(Available { limit: MOST, used, default_tag, tags }))
            }
            Work::List => {
                let (dirs, suspended) = {
                    let p = self.lock();
                    let a = p.account(user)?;
                    let all = p.mine(user).into_iter().flat_map(|m| m.web.values());
                    let dirs: Vec<(u64, (String, String))> =
                        all.map(|w| (w.id, (w.dir(&a.home), w.appdir.clone()))).collect();
                    (dirs, a.suspension.is_some())
                };
                let mut warnings = Vec::new();
                let mut looks = HashMap::new();
                if suspended {
                    warnings.push("The account is suspended, so the variables were not read.".into());
                } else if !dirs.is_empty() {
                    let (ids, dirs): (Vec<u64>, Vec<_>) = dirs.into_iter().unzip();
                    match self.as_customer(user, webapps::Job::Look(dirs)) {
                        Ok(webapps::Found::Look(found)) => looks.extend(ids.into_iter().zip(found)),
                        _ => warnings.push(
                            "The folders of the applications could not be read, so the variables are missing.".into(),
                        ),
                    }
                }
                let p = self.lock();
                let all = p.mine(user).into_iter().flat_map(|m| m.web.values());
                let apps = all.map(|a| p.describe_web(user, a, looks.remove(&a.id).flatten())).collect();
                Ok(Reply::Apps { apps, warnings })
            }
            Work::Stage(stage) => self.stage_web(user, *stage),
            Work::Configure { name, change } => self.configure_web(user, &name, *change),
            Work::Deploy { name, pull, passphrase } => self.deploy_web(caller, user, &name, pull, passphrase),
            Work::Turn { name, to } => self.turn_web(user, &name, to),
            Work::SetMode { name, production } => {
                self.lock().program(user, &name)?;
                let running = self.change_program(user, &name, |a| a.production = production)?;
                let mut warnings = Vec::new();
                if running == Some(false) {
                    warnings.push(NOT_YET.into());
                }
                Ok(Reply::Mode { production, restarted: running.is_some(), warnings })
            }
            Work::Delete { name, database } => self.delete_web(user, &name, database),
            Work::Log { name, which, lines } => {
                let path = self.lock().web_log(user, &name, &which)?;
                match self.as_customer(user, webapps::Job::Tail { path, lines: lines.clamp(1, 5000) })? {
                    webapps::Found::Lines(all) => Ok(Reply::Lines(all)),
                    other => Err(odd(other)),
                }
            }
            Work::Diagnose { name } => Ok(self.diagnose_web(user, &name).map(|d| Reply::Diagnosis(Box::new(d)))?),
        }
    }

    fn stage_web(&self, user: &str, stage: webapps::Stage) -> Result<webapps::Reply, No> {
        check_name(&stage.name)?;
        check_origin(&stage.source)?;
        let appdir = stage.appdir.as_deref().filter(|a| !a.is_empty()).map(below).transpose()?;
        // Before anything is asked of others, and again below.
        let _busy = self.occupy(user, &stage.name)?;
        let (name, old, dir, tag, parent) = {
            let p = self.lock();
            if !p.system.serves_apps() {
                return no("This server is not set up for apps.");
            }
            let tags = p.runtimes()?;
            let Some(tag) = p.store.state.apps.web.default_of(&ordered(&tags)) else {
                return no("This server has no Node.js.");
            };
            let mine = p.mine(user);
            let find = |name: &str| mine.and_then(|m| m.web.values().find(|a| a.name == name));
            let free = |a: &StoredWebApp| a.live.is_none() && p.deploying(user, a.id).is_none();
            let mut name = stage.name.clone();
            // Documented: a name that is in use gets a number.
            if find(&name).is_some_and(|a| !free(a)) {
                let numbered = |n: &u32| format!("{}-{n}", stage.name);
                let next = (2..100).find(|n| find(&numbered(n)).is_none());
                name = next.map(|n| numbered(&n)).unwrap_or_default();
                check_name(&name)?;
            }
            let old = find(&name).cloned();
            if old.is_none() && mine.is_some_and(|m| m.web.len() >= MOST) {
                return named("limit_exceeded", format!("An account can have up to {MOST} web applications."));
            }
            let a = p.account(user)?;
            let parent = match stage.parent.as_deref().filter(|t| !t.is_empty()) {
                None => a.domain.clone(),
                Some(text) => {
                    let domain = validate::domain(text).map_err(Failure::Rejected)?;
                    if !names::names(&p.store.state, user).contains(&domain) {
                        return no("The account does not have this parent domain.");
                    }
                    domain
                }
            };
            (name.clone(), old, format!("{}/{FOLDER}/{name}", a.home), tag, parent)
        };
        // A number was added, so that name must be free too.
        let _also = if name == stage.name { None } else { Some(self.occupy(user, &name)?) };
        let job = webapps::Job::Stage { dir, source: stage.source.clone(), appdir, passphrase: stage.passphrase };
        let (appdir, branch, detected, look) = match self.as_customer(user, job)? {
            webapps::Found::Staged { appdir, branch, detected, look } => (below(&appdir)?, branch, detected, look),
            other => return Err(odd(other)),
        };
        let detected = trusted(detected);
        let mut source = stage.source;
        if let webapps::Source::Git { branch: b @ None, .. } = &mut source {
            *b = branch.filter(|b| check_branch(b).is_ok());
        }
        let mut p = self.lock();
        let mut warnings = Vec::new();
        if name != stage.name {
            warnings.push(format!("The name “{}” is in use, so the application is called “{name}”.", stage.name));
        }
        if old.is_some() {
            warnings.push("The files of the application that was staged with this name were replaced.".into());
        }
        if let Some(needed) = stage_note(&detected) {
            warnings.push(needed);
        }
        let new = StoredWebApp {
            id: old.as_ref().map_or(0, |o| o.id),
            generation: old.as_ref().map_or(0, |o| o.generation),
            socket: Secret(random_name(26).map_err(internal("name the application's socket"))?),
            domain: format!("{name}.{parent}"),
            name,
            use_existing: false,
            made_domain: old.as_ref().and_then(|o| o.made_domain.clone()),
            source,
            appdir,
            detected,
            build_command: None,
            startup_command: None,
            output_dir: None,
            package_manager: None,
            tag,
            production: stage.production,
            auto_recovery: None,
            deployname: None,
            database: old.and_then(|o| o.database),
            live: None,
            stopped: false,
            errored: false,
            last_deploy: None,
            pending: None,
            health: health::Record::default(),
        };
        let id = p.save_apps(user, |m, last| {
            let mut new = new;
            if new.id == 0 {
                *last += 1;
                new.id = *last;
            }
            let id = new.id;
            m.web.insert(id, new);
            id
        })?;
        let Some(a) = p.mine(user).and_then(|m| m.web.get(&id)) else { return Err(No::Failure(strange())) };
        let app = Box::new(p.describe_web(user, a, Some(look)));
        Ok(webapps::Reply::App { app, suggested: Some(suggested(a)), warnings })
    }

    fn configure_web(&self, user: &str, name: &str, change: webapps::Change) -> Result<webapps::Reply, No> {
        let _busy = self.occupy(user, name)?;
        let mut warnings = Vec::new();
        let (mut a, dir, tags) = {
            let p = self.lock();
            p.who(user)?;
            let a = p.web_app(user, name)?.clone();
            if p.deploying(user, a.id).is_some() {
                return no("The application is being deployed. Wait until that has finished.");
            }
            let dir = a.dir(&p.account(user)?.home);
            (a, dir, p.runtimes()?)
        };
        // First every check, so that a refusal changes nothing.
        for c in [&change.build_command, &change.startup_command].into_iter().flatten() {
            check_command(c)?;
        }
        change.environment.as_ref().map_or(Ok(()), check_variables)?;
        if let Some(n) = change.deployname.as_deref().filter(|n| !n.is_empty()) {
            check_name(n)?;
        }
        let appdir = change.appdir.as_deref().map(below).transpose()?.filter(|d| *d != a.appdir);
        let mut look = None;
        let looked = appdir.is_some();
        if let Some(appdir) = appdir {
            match self.as_customer(user, webapps::Job::Detect { dir: dir.clone(), appdir: appdir.clone() })? {
                webapps::Found::Detected { detected, look: l } => {
                    a.detected = trusted(detected);
                    look = Some(l);
                }
                other => return Err(odd(other)),
            }
            a.appdir = appdir;
            (a.package_manager, a.build_command, a.startup_command, a.output_dir) = (None, None, None, None);
        }
        let set = |text: Option<String>, to: &mut Option<String>| {
            if let Some(t) = text {
                *to = Some(t.trim().to_owned()).filter(|t| !t.is_empty());
            }
        };
        // Compared before the manager changes: a suggested command follows it, also when it is sent along.
        let suggestions = |a: &StoredWebApp| {
            [&a.detected.build_command, &a.detected.startup_command].map(|c| a.suggested(c.as_ref()))
        };
        let before = suggestions(&a);
        if let Some(tag) = change.runtime_tag {
            let all = ordered(&tags);
            if tag != a.tag && !(all.contains(&tag) && self.lock().store.state.apps.web.allows(&tag, &all)) {
                return no(format!("New applications cannot use Node.js “{}” on this server.", tag.escape_debug()));
            }
            a.tag = tag;
        }
        set(change.package_manager, &mut a.package_manager);
        if let Some(m) = &a.package_manager
            && !tags.get(&a.tag).is_some_and(|all| all.contains(m))
        {
            return no(format!("This server does not offer “{}” with Node.js {}.", m.escape_debug(), a.tag));
        }
        set(change.build_command, &mut a.build_command);
        set(change.startup_command, &mut a.startup_command);
        let after = suggestions(&a);
        for (i, own) in [&mut a.build_command, &mut a.startup_command].into_iter().enumerate() {
            if own.is_some() && (*own == before[i] || *own == after[i]) {
                *own = None;
            }
        }
        if let Some(o) = change.output_dir {
            let o = o.trim();
            let path = below(o)?;
            a.output_dir = match (o.is_empty(), path.is_empty()) {
                (true, _) => None,
                (_, true) => Some(".".into()),
                _ => Some(path),
            };
            if a.output_dir.is_some() && a.startup_command.is_some() {
                warnings.push("“output_dir” has no effect, because the application has a startup command.".into());
            }
        }
        a.production = change.production.unwrap_or(a.production);
        a.auto_recovery = change.auto_recovery.unwrap_or(a.auto_recovery);
        set(change.deployname, &mut a.deployname);
        warnings.extend(self.lock().change_web_domain(user, &mut a, change.domain, change.use_existing_domain)?);
        if let Some(wanted) = &change.database {
            match wanted {
                DatabaseChange::Remove if a.database.is_none() => return no("The application has no database."),
                DatabaseChange::Create(_) | DatabaseChange::Link(..) if a.database.is_some() => {
                    return no("The application has a database already. Remove it first.");
                }
                DatabaseChange::Create(e) | DatabaseChange::Link(e, _) => self.lock().may_use_engine(user, *e)?,
                DatabaseChange::Remove => {
                    let engine = a.database.as_ref().map_or(Engine::Mysql, |d| d.engine);
                    self.lock().may_use_engine(user, engine)?;
                }
            }
        }
        let restart = change.environment.is_some() || change.database.is_some();
        let mut p = self.lock();
        if let Some(wanted) = &change.database {
            p.add_web_database(user, &mut a, wanted)?;
        }
        if let Some(environment) = change.environment {
            drop(p);
            let job = webapps::Job::SetEnvironment { dir: dir.clone(), appdir: a.appdir.clone(), environment };
            let refused = match self.as_customer(user, job) {
                Ok(webapps::Found::Set) => None,
                Ok(other) => Some(odd(other)),
                Err(f) => Some(No::Failure(f)),
            };
            p = self.lock();
            if let Some(refused) = refused {
                if let (Some(d), false) = (&a.database, matches!(change.database, None | Some(DatabaseChange::Remove)))
                {
                    p.drop_web_database(user, d, d.created);
                }
                return Err(refused);
            }
        }
        // Checks of files are over. From here the records change.
        let removed = (change.database == Some(DatabaseChange::Remove)).then(|| a.database.take()).flatten();
        let id = a.id;
        let new = a.clone();
        let saved = p.save_web(user, id, |s| {
            let (live, health, generation) = (s.live.take(), std::mem::take(&mut s.health), s.generation);
            // These belong to the service, which went on meanwhile.
            let (errored, last_deploy, pending) = (s.errored, s.last_deploy.take(), s.pending.take());
            *s = StoredWebApp { live, health, errored, last_deploy, pending, generation, ..new };
            s.generation += u64::from(restart && s.is_live_program());
        });
        if let Err(e) = saved {
            if let (Some(d), false) = (&a.database, matches!(change.database, None | Some(DatabaseChange::Remove))) {
                p.drop_web_database(user, d, d.created);
            }
            return Err(e.into());
        }
        if let Some(d) = removed {
            // The record is gone even if the server does not follow, as documented.
            warnings.extend(p.drop_web_database(user, &d, d.created).1);
        }
        p.push();
        drop(p);
        let look = match look.filter(|_| !restart) {
            Some(l) => Some(l),
            None => match self.as_customer(user, webapps::Job::Look(vec![(dir, a.appdir.clone())])) {
                Ok(webapps::Found::Look(mut all)) => all.pop().flatten(),
                _ => {
                    warnings.push("The application's folder could not be read, so its variables are missing.".into());
                    None
                }
            },
        };
        let p = self.lock();
        let a = p.web_app(user, name)?;
        let waits = |l: &Current| {
            l.domain != a.domain || l.appdir != a.appdir || l.command != a.startup_command() || l.tag != a.tag
        };
        if a.live.as_ref().is_some_and(waits) {
            warnings.push("Some of the changes take effect with the next deploy.".into());
        }
        let app = Box::new(p.describe_web(user, a, look));
        Ok(webapps::Reply::App { app, suggested: looked.then(|| suggested(a)), warnings })
    }

    fn deploy_web(
        &self,
        caller: &Caller,
        user: &str,
        name: &str,
        pull: bool,
        passphrase: Option<Secret>,
    ) -> Result<webapps::Reply, No> {
        let answer =
            |job: &JobInfo, warnings| webapps::Reply::Deploying { deploy_id: deploy_id(job), job: job.id, warnings };
        let running = |p: &Inner<S>| -> Result<Option<webapps::Reply>, No> {
            let a = p.web_app(user, name)?;
            let job = p.deploying(user, a.id).map(|j| j.info.clone());
            // It was built, and its program is starting.
            let last = || p.jobs(user).rev().find(|j| matches!(&j.then, Then::WebApp { id, .. } if *id == a.id));
            let job = job.or_else(|| a.pending.as_ref().and_then(|_| last()).map(|j| j.info.clone()));
            Ok(job.map(|j| answer(&j, Vec::new())))
        };
        if let Some(reply) = running(&self.lock())? {
            return Ok(reply);
        }
        let _busy = self.occupy(user, name)?;
        let (dir, source) = {
            let p = self.lock();
            let a = p.web_app(user, name)?;
            (a.dir(&p.account(user)?.home), a.source.clone())
        };
        let mut later = pull;
        // Before the job, because a passphrase must not wait on the disk, and who misses it should hear it now.
        if pull && matches!(&source, webapps::Source::Git { key: Some(_), .. }) {
            match self.as_customer(user, webapps::Job::Pull { dir, source, passphrase })? {
                webapps::Found::Set => later = false,
                other => return Err(odd(other)),
            }
        }
        let mut p = self.lock();
        if let Some(reply) = running(&p)? {
            return Ok(reply);
        }
        let mut warnings = Vec::new();
        let job = p.start_deploy(caller, user, name, later, &mut warnings)?;
        Ok(answer(&job, warnings))
    }

    /// Changes a live program and starts it again. Returns whether it answers, or nothing if it is stopped.
    fn change_program(
        &self,
        user: &str,
        name: &str,
        change: impl FnOnce(&mut StoredWebApp),
    ) -> Result<Option<bool>, No> {
        {
            let mut p = self.lock();
            let id = p.program(user, name)?;
            p.save_web(user, id, |a| {
                change(a);
                a.generation += 1;
                a.errored = false;
            })?;
            p.push();
            if p.web_app(user, name)?.stopped {
                return Ok(None);
            }
            if p.apps.behind {
                return no("The service for apps does not answer. The change is made as soon as it does.");
            }
        }
        let until = std::time::Instant::now() + PATIENCE;
        loop {
            self.tend_apps();
            {
                let p = self.lock();
                match p.report(p.web_app(user, name)?).map(|r| &r.status) {
                    Some(AppStatus::Running) => return Ok(Some(true)),
                    Some(AppStatus::Failed(_)) => return Ok(Some(false)),
                    _ if std::time::Instant::now() > until => return Ok(Some(false)),
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn turn_web(&self, user: &str, name: &str, to: Turn) -> Result<webapps::Reply, No> {
        let mut warnings = Vec::new();
        let stop = to == Turn::Stop;
        let id = self.lock().program(user, name)?;
        // One that runs is left alone.
        let already = {
            let p = self.lock();
            let a = p.web_app(user, name)?;
            to == Turn::Start && !a.stopped && p.report(a).is_some_and(|r| r.status == AppStatus::Running)
        };
        if stop {
            let mut p = self.lock();
            p.save_web(user, id, |a| a.stopped = true)?;
            p.push();
            if p.apps.behind {
                return no("The service for apps does not answer. The application is stopped as soon as it does.");
            }
        } else if !already && self.change_program(user, name, |a| a.stopped = false)? != Some(true) {
            warnings.push(NOT_YET.into());
        }
        let p = self.lock();
        Ok(webapps::Reply::Status { status: p.web_status(user, p.web_app(user, name)?), warnings })
    }

    fn delete_web(&self, user: &str, name: &str, data: Option<bool>) -> Result<webapps::Reply, No> {
        let _busy = self.occupy(user, name)?;
        let mut warnings = Vec::new();
        let (id, dir, was_stopped, database) = {
            let mut p = self.lock();
            p.who(user)?;
            let a = p.web_app(user, name)?.clone();
            if a.pending.is_some() || p.deploying(user, a.id).is_some() {
                return named("deploy_in_progress", "The application is being deployed. Wait until that has finished.");
            }
            match (&a.database, data) {
                (Some(d), None) if d.created => {
                    return no("Say with “delete_database” whether the application's database is deleted too.");
                }
                (Some(d), Some(true)) if !d.created => {
                    return no("The database was there before the application, so it is not deleted with it.");
                }
                _ => {}
            }
            p.save_web(user, a.id, |s| s.stopped = true)?;
            p.push();
            (a.id, a.dir(&p.account(user)?.home), a.stopped, a.database)
        };
        if let Err(e) = self.as_customer(user, webapps::Job::Remove { dir }) {
            let mut p = self.lock();
            p.save_web(user, id, |s| s.stopped = was_stopped)?;
            p.push();
            let why = if let Failure::Rejected(m) = e { m } else { "The service for apps does not answer.".into() };
            return named("teardown_failed", why);
        }
        let mut p = self.lock();
        let before = p.mine(user).cloned();
        p.save_apps(user, |m, _| {
            m.web.remove(&id);
        })?;
        p.apply_web(user, before)?;
        let mut database_removed = false;
        if let Some(d) = database {
            if p.may_use_engine(user, d.engine).is_ok() {
                let (removed, notes) = p.drop_web_database(user, &d, d.created && data == Some(true));
                database_removed = removed;
                warnings.extend(notes);
            } else {
                warnings.push(format!(
                    "The account may not use this kind of database, so the database “{}” and its user “{}” are still there.",
                    d.name, d.user
                ));
            }
        }
        Ok(webapps::Reply::Deleted { database_removed, warnings })
    }
}

const NOT_YET: &str = "The application was started, but does not answer yet. Its log may say why.";

/// The customer's own files said all this.
fn trusted(d: Detected) -> Detected {
    let command = |c: Option<String>| c.filter(|c| check_command(c).is_ok());
    let managers = ["npm", "yarn", "pnpm", "bun"];
    Detected {
        framework: d.framework.map(|f| tidy(&f)),
        build_command: command(d.build_command),
        startup_command: command(d.startup_command),
        output_dir: d.output_dir.filter(|o| below(o).is_ok()),
        package_manager: managers.iter().find(|m| **m == d.package_manager).unwrap_or(&"npm").to_string(),
        range: d.range.map(|r| tidy(&r)),
        ..d
    }
}

fn stage_note(d: &Detected) -> Option<String> {
    (d.package_manager == "bun")
        .then(|| "The source asks for bun, which this server does not have. Choose another package manager.".into())
}

fn suggested(a: &StoredWebApp) -> Suggested {
    Suggested {
        confidence: a.detected.confidence,
        build_command: a.suggested(a.detected.build_command.as_ref()),
        startup_command: a.suggested(a.detected.startup_command.as_ref()),
        output_dir: a.detected.output_dir.clone(),
        runtime_tag: a.tag.clone(),
    }
}

impl<S: system::System> Inner<S> {
    /// The number of an application with a program that was deployed.
    fn program(&self, user: &str, name: &str) -> Result<u64, No> {
        self.who(user)?;
        let a = self.web_app(user, name)?;
        if self.apps.busy.contains(&(user.to_owned(), name.to_owned())) || self.deploying(user, a.id).is_some() {
            return no("Something is being done to this application at the moment. Try again when it has finished.");
        }
        match &a.live {
            // The category is what the deploy made.
            Some(l) if l.command.is_none() => {
                named("invalid_category", "This application has no program. The web server shows its files.")
            }
            None if a.category() != Category::Server => {
                named("invalid_category", "This application has no program that could be started or stopped.")
            }
            None => named("not_deployed", "The application has not been deployed yet."),
            Some(_) => Ok(a.id),
        }
    }

    fn web_log(&self, user: &str, name: &str, which: &webapps::Log) -> Result<String, No> {
        let a = self.web_app(user, name)?;
        let wanted = match which {
            webapps::Log::App => return Ok(format!("{FOLDER}/{}/app.log", a.name)),
            webapps::Log::Build(d) => d,
        };
        let mine = |j: &&StoredJob| matches!(&j.then, Then::WebApp { id, .. } if *id == a.id);
        let fits = |j: &&StoredJob| wanted.as_ref().is_none_or(|w| *w == deploy_id(&j.info));
        match self.jobs(user).rev().filter(mine).find(fits) {
            Some(j) => Ok(j.info.log.clone()),
            None => no("There is no log of such a deploy. Only those of the last jobs are kept."),
        }
    }

    // ---- for the administrator ----

    fn versions(&self) -> Result<Versions, Failure> {
        let all = ordered(&self.runtimes()?);
        let s = &self.store.state.apps.web;
        Ok(Versions {
            own_default: all.first().cloned().unwrap_or_default(),
            configured: s.default_tag.clone(),
            default: s.default_of(&all).unwrap_or_default(),
            tags: all.iter().map(|t| (t.clone(), s.allows(t, &all))).collect(),
            ignored: !all.is_empty() && all.iter().all(|t| s.disallowed.contains(t)),
        })
    }

    fn web_server(&mut self, op: webapps::Op) -> Result<webapps::Reply, Failure> {
        use webapps::Reply;
        match op {
            // `web_apps` does these.
            webapps::Op::Own { .. } => Err(Failure::AccessDenied),
            webapps::Op::Versions => self.versions().map(Reply::Versions),
            webapps::Op::SetVersions { default, disallowed } => {
                if default.is_none() && disallowed.is_none() {
                    return reject("Say which default or which versions to change.");
                }
                let all = ordered(&self.runtimes()?);
                let mut new = self.store.state.apps.web.clone();
                new.default_tag = default.unwrap_or(new.default_tag);
                new.disallowed = disallowed.unwrap_or(new.disallowed);
                let unknown = |t: &&String| !t.is_empty() && !all.contains(t);
                if let Some(t) = new.disallowed.iter().chain([&new.default_tag]).find(unknown) {
                    return reject(format!("This server has no Node.js “{}”.", t.escape_debug()));
                }
                if all.iter().all(|t| new.disallowed.contains(t)) {
                    return reject("At least one version must stay allowed.");
                }
                if new.disallowed.contains(&new.default_tag) {
                    return reject("The default version must be allowed.");
                }
                self.store.update(|s| s.apps.web = new).map_err(internal("save the settings"))?;
                self.versions().map(Reply::Versions)
            }
            webapps::Op::Health => Ok(Reply::Health(self.store.state.apps.web.health.clone())),
            webapps::Op::SetHealth(change) => self.set_web_health(change).map(Reply::Health),
            webapps::Op::Flapping { days, limit } => self.flapping(days, limit).map(Reply::Flapping),
            webapps::Op::All { account } => {
                if let Some(a) = &account {
                    self.account(a)?;
                }
                let one = |user: &String, a: &StoredWebApp| {
                    let live = a.live.as_ref()?;
                    let health = a.health.shown();
                    Some(DeployedApp {
                        name: a.name.clone(),
                        domain: live.domain.clone(),
                        status: self.web_status(user, a),
                        outdated: !a.stopped && health.as_ref().is_some_and(|h| h.state == webapps::State::Stopped),
                        health,
                        deployed_at: Some(live.at),
                        runtime_tag: a.tag.clone(),
                        running_tag: live.command.as_ref().map(|_| live.tag.clone()),
                    })
                };
                let all =
                    self.store.state.apps.accounts.iter().filter(|(u, _)| account.as_ref().is_none_or(|a| a == *u));
                let accounts = all.filter_map(|(user, m)| {
                    let mut apps: Vec<DeployedApp> = m.web.values().filter_map(|a| one(user, a)).collect();
                    apps.sort_by(|a, b| a.name.cmp(&b.name));
                    (!apps.is_empty()).then(|| AccountApps { account: user.clone(), apps, limit: MOST })
                });
                Ok(Reply::All { accounts: accounts.collect(), versions: self.versions()? })
            }
        }
    }

    /// An application from the backup of an account. Its files and its database are there already.
    pub(super) fn restore_web(&mut self, to: &crate::backup::Move, mut a: StoredWebApp) -> Result<(), Failure> {
        let user = &to.user;
        let simple = |n: No| match n {
            No::Failure(f) => f,
            No::Named(_, m) => Failure::Rejected(m),
        };
        check_name(&a.name).map_err(simple)?;
        check_origin(&a.source).map_err(simple)?;
        a.appdir = below(&a.appdir).map_err(simple)?;
        a.detected = trusted(a.detected);
        if let Some(l) = &mut a.live {
            l.appdir = below(&l.appdir).map_err(simple)?;
        }
        let live_command = a.live.as_ref().and_then(|l| l.command.clone());
        for c in [&a.build_command, &a.startup_command, &live_command].into_iter().flatten() {
            check_command(c).map_err(simple)?;
        }
        if let Some(o) = &a.output_dir {
            below(o).map_err(simple)?;
        }
        if let Some(n) = &a.deployname {
            check_name(n).map_err(simple)?;
        }
        let old = self.mine(user).and_then(|m| m.web.values().find(|o| o.name == a.name)).cloned();
        if old.is_none() && self.mine(user).is_some_and(|m| m.web.len() >= MOST) {
            return reject(format!("An account can have up to {MOST} web applications."));
        }
        a.id = old.as_ref().map_or(0, |o| o.id);
        a.generation = old.as_ref().map_or(0, |o| o.generation) + 1;
        a.socket = Secret(random_name(26).map_err(internal("name the application's socket"))?);
        a.database = a.database.map(|d| StoredDatabase {
            name: db::copy::renamed(&d.name, to),
            user: db::copy::renamed(&d.user, to),
            ..d
        });
        // Removing the application deletes these, so they must be the account's own.
        let own = |p: &Self, d: &StoredDatabase| match d.engine {
            Engine::Mysql => db::is_own(p, user, &d.name, false) && db::is_own(p, user, &d.user, true),
            Engine::Postgresql => pg::is_own(p, user, &d.name, false) && pg::is_own(p, user, &d.user, true),
        };
        if a.database.as_ref().is_some_and(|d| !own(self, d)) {
            a.database = None;
        }
        // The databases of an archive come to the server in use here.
        if let Some(d) = a.database.as_mut().filter(|d| d.engine == Engine::Mysql) {
            (d.host, d.port) = db::place(self)?;
        }
        // Checked as what is live, because the domains came with the account.
        let wanted = a.domain.clone();
        if let Some(l) = &a.live {
            a.domain = l.domain.clone();
        }
        if a.live.is_some() {
            validate::domain(&a.domain).map_err(Failure::Rejected)?;
            if !self.check_web_domain(user, &a).map_err(simple)? {
                return reject("The application's domain is not there.");
            }
        }
        a.domain = validate::domain(&wanted).map_err(Failure::Rejected)?;
        self.who(user)?;
        let before = self.mine(user).cloned();
        self.save_apps(user, |m, last| {
            if a.id == 0 {
                *last += 1;
                a.id = *last;
            }
            m.web.insert(a.id, a);
        })?;
        self.apply_web(user, before)
    }
}
