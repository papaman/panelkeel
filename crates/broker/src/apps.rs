//! What customers run: WordPress, Git repositories, Node.js and Python apps.
//!
//! This part keeps the records and decides. `panelkeel-apps` does the work as
//! the customer's user, because root runs nothing inside a home directory.
//! What it reports comes from the customer's processes, so it is only shown.

pub(crate) mod copy;
mod health;
pub(crate) mod web;

use crate::sites::Website;
use crate::{Caller, FakeSystem, Inner, Panel, db, internal, now, random_text, reject, ssl, store, system, validate};
use panelkeel_proto::apps::*;
use panelkeel_proto::keyring::{self, Trust, Work as Keys};
use panelkeel_proto::webapps::{self, Report};
use panelkeel_proto::{Failure, Secret, read_message, write_message};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Per account. Every change writes the whole state file, and every app takes memory.
const MAX_SITES: usize = 50;
const MAX_REPOSITORIES: usize = 50;
const MAX_APPS: usize = 25;
const MAX_VARIABLES: usize = 100;
/// Jobs that have not ended.
const MAX_WAITING: usize = 10;
/// Ended jobs in the list.
const KEPT_JOBS: usize = 30;
/// A little longer than a sign-in address is good for.
const SIGN_IN_LIFE: i64 = 90;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The last number given to a site, an app or a job. Numbers are never used again.
    last: u64,
    accounts: BTreeMap<String, Mine>,
    /// For web applications of the whole server.
    web: web::Settings,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Mine {
    sites: BTreeMap<u64, StoredSite>,
    /// By their complete path.
    repositories: BTreeMap<String, StoredRepository>,
    apps: BTreeMap<String, StoredApp>,
    web: BTreeMap<u64, web::StoredWebApp>,
    jobs: Vec<StoredJob>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredSite {
    #[serde(flatten)]
    pub site: Site,
    pub database_user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRepository {
    name: String,
    source: Option<Source>,
    last_deployment: Option<(i64, Commit)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredApp {
    id: u64,
    generation: u64,
    /// See `AppSpec`.
    socket: Secret,
    #[serde(flatten)]
    app: App,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredJob {
    #[serde(flatten)]
    info: JobInfo,
    then: Then,
    #[serde(default)]
    deployed: Option<(String, Commit)>,
}

/// What the end of a job changes in the records.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Then {
    NewSite(u64),
    UpdatedSite(u64),
    RemovedSite(u64),
    NewRepository(String),
    ChangedRepository {
        root: String,
        name: Option<String>,
        source_name: Option<String>,
    },
    Deployed(String),
    Packages(String),
    Nothing,
    /// What is live after a good build.
    WebApp {
        id: u64,
        live: web::Current,
    },
}

/// What is known only while the broker runs.
#[derive(Default)]
pub(crate) struct Live {
    /// Which start of the service has our apps.
    instance: String,
    /// The service does not have the latest list of apps.
    behind: bool,
    /// Rises with every stop of a user, so that nothing asked before it starts after it.
    epoch: u64,
    apps: BTreeMap<u64, Report>,
    /// Web applications of accounts that a request is working on.
    busy: HashSet<(String, String)>,
    /// The administrator knows that most web applications are ill.
    alarmed: bool,
    /// Start and current step of jobs.
    steps: HashMap<u64, (Option<f64>, String)>,
    /// Files that sign somebody in, and when to delete them.
    sign_ins: Vec<(i64, String, String)>,
}

/// The way to `panelkeel-apps`.
pub trait Runner: Send + Sync {
    fn ask(&self, ask: &Ask) -> io::Result<Answer>;
}

/// What this part does to the operating system.
pub trait System {
    /// Shared, because questions that take long are asked without the broker's lock.
    fn runner(&self) -> Arc<dyn Runner>;
    /// Whether the web server can pass visitors on to apps.
    fn serves_apps(&self) -> bool;
}

struct Socket;

impl Runner for Socket {
    fn ask(&self, ask: &Ask) -> io::Result<Answer> {
        let path = std::env::var_os("PANELKEEL_APPS_SOCKET").map_or_else(|| RUNNER_SOCKET.into(), PathBuf::from);
        let stream = UnixStream::connect(path)?;
        // It ends jobs that somebody waits for after 45 seconds, and those that get a source after 150.
        stream.set_read_timeout(Some(Duration::from_secs(170)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        write_message(&stream, ask)?;
        read_message(&stream, 16 << 20)
    }
}

impl System for system::Linux {
    fn runner(&self) -> Arc<dyn Runner> {
        Arc::new(Socket)
    }
    fn serves_apps(&self) -> bool {
        crate::sites::has_module("proxy_http")
    }
}

/// What the tests' service was asked, and what it should answer.
#[derive(Default)]
pub struct Fake(pub Arc<FakeRunner>);

#[derive(Default)]
pub struct FakeRunner {
    pub asked: Mutex<Vec<Ask>>,
    /// The next jobs fail with this message.
    pub fail: Mutex<Option<String>>,
    /// Jobs stay unfinished.
    pub busy: Mutex<bool>,
    pub gone: Mutex<bool>,
    pub instance: Mutex<String>,
    /// Answers for jobs of web applications, by the name of the job.
    pub web: Mutex<Vec<(&'static str, webapps::Found)>>,
    /// What became of every app's program, instead of an answer.
    pub program: Mutex<Option<Report>>,
}

fn held<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl FakeRunner {
    fn result(&self, job: &Job) -> Result<Found, String> {
        if let Some(e) = held(&self.fail).clone() {
            return Err(e);
        }
        let commit = Commit {
            identifier: "2b7c29f7841e45dd80c430d580b525a88f93ea44".into(),
            author: "A <a@example.com>".into(),
            date: 1_700_000_000,
            message: "One".into(),
        };
        Ok(match job {
            Job::FindSites { folders } => {
                Found::Sites(folders.iter().map(|f| (format!("{f}/old"), "6.0".into())).collect())
            }
            Job::InstallSite { .. } | Job::UpdateSite { .. } | Job::CopySite { .. } => Found::Version("6.9".into()),
            Job::InspectSite { .. } => Found::Details(Details {
                title: "A site".into(),
                version: "6.9".into(),
                update: Some("7.0".into()),
                checked: true,
                plugins: vec![Extension {
                    name: "P".into(),
                    version: "1".into(),
                    active: true,
                    update: Some("2".into()),
                }],
                administrators: vec!["admin".into()],
                ..Details::default()
            }),
            // The site of the tests is on the main domain.
            Job::SignIn { .. } => Found::SignIn { address: "https://alice.example".into() },
            Job::ReadRepositories { roots } => Found::Repositories(vec![
                Some(RepositoryState {
                    branches: Some(vec!["main".into()]),
                    branch: Some("main".into()),
                    head: Some(commit),
                    deployable: true,
                });
                roots.len()
            ]),
            Job::ReadRepository { ask, .. } => Found::History(Box::new(match ask {
                Read::Names => History::Names { branches: vec!["main".into()], tags: vec!["v1".into()] },
                Read::Commits { .. } => History::Commits { commits: vec![commit], more: true },
                Read::Commit { .. } => History::Commit {
                    commit,
                    parents: vec!["1b7c29f7841e45dd80c430d580b525a88f93ea44".into()],
                    changes: "diff --git a/x b/x\n".into(),
                    cut: false,
                },
                Read::Folder { .. } => {
                    History::Folder(vec![Entry { name: "x".into(), kind: EntryKind::File, size: Some(2) }])
                }
                Read::File { .. } => History::File { size: 2, text: Some("x\n".into()) },
            })),
            Job::Libraries { .. } | Job::FindLibraries { .. } => {
                Found::Libraries(vec![Library { name: "One".into(), version: "1.0".into(), about: String::new() }])
            }
            Job::Deploy { .. } => Found::Deployed { branch: "main".into(), commit },
            Job::LookAtApps { paths } => {
                Found::Apps(vec![AppFolder { runtime: "node".into(), npm: true, pip: false }; paths.len()])
            }
            Job::Keys(work) => Found::Keys(match work {
                Keys::List { .. } => keyring::Found::Keys(vec![keyring::Key {
                    id: "C801294347601B8F".into(),
                    algorithm: "RSA".into(),
                    bits: 2048,
                    created: 1_700_000_000,
                    expires: None,
                    owner: "Alice (one) <a@alice.example>".into(),
                }]),
                Keys::Export { .. } => keyring::Found::Text(Secret("-----BEGIN PGP".into())),
                Keys::Import { .. } => keyring::Found::Text(Secret("C801294347601B8F".into())),
                Keys::CheckHost { host, .. } | Keys::AddHost { host, .. } => keyring::Found::Host {
                    trust: if host.starts_with("new") { Trust::New } else { Trust::Known },
                    lines: vec![format!("{host} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==")],
                },
                _ => keyring::Found::Done,
            }),
            Job::ReadLog { path } => Found::Text(format!("the end of {path}\n")),
            Job::WebApp(_) => return Err("not here".into()),
            _ => Found::Nothing,
        })
    }

    fn outcome(&self, job: &Job, asked: &[Ask]) -> Result<Found, String> {
        let Job::WebApp(job) = job else { return self.result(job) };
        if let Some(why) = held(&self.fail).clone() {
            return Err(why);
        }
        Ok(Found::WebApp(self.web_found(job, asked)))
    }

    fn web_found(&self, job: &webapps::Job, asked: &[Ask]) -> webapps::Found {
        use webapps::{Category, Confidence, Detected, Found, Job as Web, Look, Source};
        if let Some((_, found)) = held(&self.web).iter().find(|(kind, _)| format!("{job:?}").starts_with(kind)) {
            return found.clone();
        }
        let look = |dir: &str| Look {
            environment: asked
                .iter()
                .rev()
                .find_map(|a| match a {
                    Ask::Run { job: Job::WebApp(Web::SetEnvironment { dir: d, environment, .. }), .. } if d == dir => {
                        Some(environment.iter().map(|(n, v)| (n.clone(), v.0.clone())).collect())
                    }
                    _ => None,
                })
                .unwrap_or_default(),
            range: Some(">=20".into()),
            ..Look::default()
        };
        // One in the folder `site` is only files.
        let detected = |appdir: &str| match appdir {
            "site" => Detected {
                framework: Some("vite".into()),
                category: Category::Static,
                confidence: Confidence::High,
                build_command: Some("npm run build".into()),
                output_dir: Some("dist".into()),
                package_manager: "npm".into(),
                ..Detected::default()
            },
            _ => Detected {
                framework: Some("express".into()),
                category: Category::Server,
                confidence: Confidence::High,
                build_command: Some("npm run build".into()),
                startup_command: Some("npm run start".into()),
                package_manager: "npm".into(),
                range: Some(">=20".into()),
                ..Detected::default()
            },
        };
        match job {
            Web::Stage { dir, source, appdir, .. } => {
                let appdir = appdir.clone().unwrap_or_default();
                let branch = matches!(source, Source::Git { .. }).then(|| "main".into());
                Found::Staged { branch, detected: detected(&appdir), look: look(dir), appdir }
            }
            Web::Detect { dir, appdir } => Found::Detected { detected: detected(appdir), look: look(dir) },
            Web::Look(all) => Found::Look(all.iter().map(|(dir, _)| Some(look(dir))).collect()),
            Web::SetEnvironment { .. } | Web::Pull { .. } => Found::Set,
            Web::Build(_) => Found::Built,
            Web::Remove { .. } => Found::Removed,
            Web::Tail { path, lines } => Found::Lines(vec![format!("{lines} lines of {path}")]),
            Web::Probe(all) => Found::Probes(
                all.iter()
                    .map(|(_, socket)| webapps::Probe {
                        listening: socket.as_ref().map(|_| true),
                        status: Some(200),
                        error: None,
                    })
                    .collect(),
            ),
        }
    }

    fn report(&self, spec: &AppSpec) -> Report {
        let good =
            Report { generation: spec.generation, status: AppStatus::Running, answered: true, ..Report::default() };
        match held(&self.program).clone() {
            Some(report) => Report { generation: spec.generation, ..report },
            None => good,
        }
    }
}

impl Runner for FakeRunner {
    fn ask(&self, ask: &Ask) -> io::Result<Answer> {
        if *held(&self.gone) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut asked = held(&self.asked);
        asked.push(ask.clone());
        Ok(match ask {
            Ask::Run { job, .. } => Answer::Finished(self.outcome(job, &asked)),
            Ask::Status { ids } => {
                let canceled = |id: &u64| asked.iter().any(|a| matches!(a, Ask::Cancel { id: i } if i == id));
                let status = |id: &u64| {
                    let job = asked.iter().find_map(|a| match a {
                        Ask::Start { id: i, job, .. } if i == id => Some(job),
                        _ => None,
                    })?;
                    let ended = canceled(id) || !*held(&self.busy);
                    Some((
                        *id,
                        JobStatus {
                            active: Some(1_700_000_001.5),
                            ended: ended.then_some(1_700_000_002.5),
                            step: "Working".into(),
                            result: ended.then(|| self.outcome(job, &asked)),
                            canceled: canceled(id),
                        },
                    ))
                };
                let running = asked.iter().rev().find_map(|a| match a {
                    Ask::Apps(all) => Some(all.iter().map(|s| (s.id, self.report(s))).collect()),
                    _ => None,
                });
                Answer::Status {
                    instance: held(&self.instance).clone(),
                    jobs: ids.iter().filter_map(status).collect(),
                    apps: running.unwrap_or_default(),
                }
            }
            Ask::Runtimes => {
                let all = ["npm", "pnpm", "yarn"].map(String::from).to_vec();
                Answer::Runtimes([("20".into(), all.clone()), ("22".into(), all)].into())
            }
            _ => Answer::Done,
        })
    }
}

impl System for FakeSystem {
    fn runner(&self) -> Arc<dyn Runner> {
        self.apps.0.clone()
    }
    fn serves_apps(&self) -> bool {
        true
    }
}

// ---- the web server ----

/// Where the web server sends visitors of a part of a website.
#[derive(Debug, Clone)]
pub struct Route {
    /// Begins with a slash and has no other at its end.
    pub base_uri: String,
    pub id: u64,
    pub socket: Secret,
    /// Files that visitors get without asking the app.
    pub public: Option<String>,
}

impl PartialEq for Route {
    fn eq(&self, other: &Self) -> bool {
        let all = |r: &Self| (r.base_uri.clone(), r.id, r.socket.0.clone(), r.public.clone());
        all(self) == all(other)
    }
}

/// 26 characters hold more than 128 random bits.
fn random_name(len: usize) -> io::Result<String> {
    random_text(len, b"abcdefghijklmnopqrstuvwxyz0123456789")
}

/// The routes of one website, the longest address first.
pub(crate) fn routes(state: &store::State, user: &str, names: &[String]) -> Vec<Route> {
    let apps = state.apps.accounts.get(user).into_iter().flat_map(|m| m.apps.values());
    let here = apps.filter(|a| a.app.enabled && names.contains(&a.app.domain));
    let mut all: Vec<Route> = here
        .map(|a| Route {
            base_uri: a.app.base_uri.clone(),
            id: a.id,
            socket: a.socket.clone(),
            public: Some(format!("{}/public", a.app.path)),
        })
        .chain(web::route(state, user, names))
        .collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.base_uri.len()));
    all
}

/// The part of a website's configuration that leads to its apps. Every value
/// has been checked when the app was registered.
pub(crate) fn configuration(routes: &[Route], secure: bool) -> String {
    let scheme = if secure { "https" } else { "http" };
    let sockets = std::env::var("PANELKEEL_APPS_SITES").unwrap_or_else(|_| SITE_SOCKETS.into());
    let mut text = String::new();
    for Route { base_uri, id, socket: Secret(socket), public } in routes {
        let base = base_uri.trim_end_matches('/');
        let pattern = regex::escape(base);
        // The app gets the address as the visitor sent it. Each request has its own
        // connection, because an app may close one that the server wants to use again.
        if let Some(public) = public {
            text += &format!(
                "    RewriteCond \"%{{REQUEST_URI}}\" \"^{pattern}(/.+)$\"
    RewriteCond \"{public}%1\" -f
    RewriteRule \"^{pattern}(/.+)$\" \"{public}$1\" [END]
    <Directory \"{public}\">
        AllowOverride None
        Require all granted
    </Directory>
"
            );
        }
        text += &format!(
            "    ProxyPass \"{base_uri}\" \"unix:{sockets}/{socket}.sock|http://panelkeel-app-{id}{base_uri}\" nocanon upgrade=websocket disablereuse=on retry=0 timeout=300
    <Location \"{base_uri}\">
        RequestHeader unset Forwarded
        RequestHeader unset Proxy
        RequestHeader unset X-Forwarded-For
        RequestHeader unset X-Forwarded-Host
        RequestHeader unset X-Forwarded-Port
        RequestHeader unset X-Forwarded-Server
        RequestHeader unset X-Real-IP
        RequestHeader set X-Forwarded-Proto {scheme}
    </Location>
"
        );
    }
    if text.is_empty() {
        return text;
    }
    format!(
        "    <IfModule proxy_http_module>\n    RewriteEngine On\n    AllowEncodedSlashes NoDecode\n    ProxyPreserveHost On\n{text}    </IfModule>\n"
    )
}

// ---- checks ----

/// Of a file in the home directory, as documented for repositories.
const BAD_CHARACTERS: &str = "\\*|\"'<>&@`${}[]();?:=%#";
/// Folders that hold something else, as documented for repositories.
const NOT_FOR_CODE: &[&str] = &[
    ".cpanel",
    ".panelkeel",
    ".cphorde",
    ".htpasswds",
    ".ssh",
    ".trash",
    "access-logs",
    "cgi-bin",
    "etc",
    "logs",
    "mail",
    "pear",
    "perl5",
    "spamassassin",
    "ssl",
    "tmp",
    "var",
];

/// A folder of the account, given completely or below the home directory.
fn folder(home: &str, text: &str) -> Result<String, Failure> {
    let below = text.strip_prefix(home).filter(|t| t.starts_with('/')).unwrap_or(text).trim_matches('/');
    let bad = |c: char| c.is_whitespace() || c.is_control() || BAD_CHARACTERS.contains(c);
    let first = below.split('/').next().unwrap_or_default();
    if below.is_empty()
        || below.len() > 500
        || below.contains(bad)
        || below.split('/').any(|p| ["", ".", "..", ".git"].contains(&p))
        || NOT_FOR_CODE.contains(&first)
        || (text.starts_with('/') && !text.starts_with(&format!("{home}/")))
    {
        return reject(
            "The folder must be in the home directory, without spaces and special characters in its path, and not one \
             that the server uses.",
        );
    }
    Ok(format!("{home}/{below}"))
}

/// The part of an address below the domain, without slashes around it.
fn address_path(text: &str) -> Result<String, Failure> {
    let path = text.trim_matches('/');
    let good = |p: &str| {
        !p.is_empty() && !p.starts_with('.') && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b))
    };
    if path.len() > 200 || !(path.is_empty() || path.split('/').all(good)) {
        return reject("The part after the domain may have letters, digits, “-”, “_”, “.”, “~” and “/”.");
    }
    Ok(path.into())
}

fn check_source(s: &Source) -> Result<(), Failure> {
    let word = |t: &str| {
        !t.is_empty()
            && t.len() <= 100
            && !t.starts_with(['-', '.'])
            && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if !word(&s.remote_name) {
        return reject("The name of the source may have letters, digits, “-”, “_” and “.”.");
    }
    let url = &s.url;
    if url.len() > 1000 || url.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
        return reject("The address of the source may not have spaces.");
    }
    if let Some((scheme, rest)) = url.split_once("://") {
        let host = rest.split('/').next().unwrap_or_default();
        if !["http", "https", "ssh", "git"].contains(&scheme) || host.is_empty() || host.starts_with('-') {
            return reject("The address must begin with https://, http://, ssh:// or git://.");
        }
        // Git passes the address to its helpers as an argument.
        if scheme != "ssh" && host.contains('@') || host.rsplit_once('@').is_some_and(|(who, _)| who.contains(':')) {
            return reject(
                "The address may not contain a name or a password, because other accounts could see it. Use an SSH key \
                 for a private repository.",
            );
        }
        return Ok(());
    }
    // The short form of SSH.
    match url.split_once(':').and_then(|(host, path)| Some((host.split_once('@')?, path))) {
        Some(((user, host), path)) if word(user) && word(host) && !path.is_empty() => Ok(()),
        _ => reject("The address of the source is not one that Git can clone from the network."),
    }
}

fn check_branch(name: &str) -> Result<(), Failure> {
    let good = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with(['-', '/', '.'])
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && !name.contains("//")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-+#@".contains(&b));
    if good { Ok(()) } else { reject("This is not a name of a branch.") }
}

/// The worker makes a commit's number of it, so here is only what could be an option or hide something in the log.
fn check_read(ask: &Read) -> Result<(), Failure> {
    let (at, path, find) = match ask {
        Read::Names => return Ok(()),
        Read::Commits { at, path, find, .. } => (at, path.as_str(), find.as_str()),
        Read::Commit { at } => (at, "", ""),
        Read::Folder { at, path } | Read::File { at, path } => (at, path.as_str(), ""),
    };
    if at.starts_with('-') || at.len() > 250 || at.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return reject("This is not a name of a branch, tag or commit.");
    }
    if path.len() > 4000 || find.len() > 200 || path.contains('\0') || find.contains(char::is_control) {
        return reject("The path or the text to look for is not valid.");
    }
    Ok(())
}

fn check_library(language: Language, name: &str) -> Result<(), Failure> {
    let word = |w: &str| {
        w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let good = match language {
        Language::Perl => name.split("::").all(word),
        Language::Php => word(name),
    };
    if good && name.len() <= 200 { Ok(()) } else { reject("This is not a name of a module.") }
}

fn check_app_name(name: &str) -> Result<(), Failure> {
    let good = |b: u8| b.is_ascii_alphanumeric() || b" ._-".contains(&b);
    if name.is_empty()
        || name.len() > 50
        || !name.bytes().all(good)
        || name.starts_with(['.', ' ', '-'])
        || name.ends_with(' ')
    {
        return reject("The name of an app may have up to 50 letters, digits, spaces, “-”, “_” and “.”.");
    }
    Ok(())
}

/// The documented rules for names and values.
fn check_environment(e: &Environment) -> Result<(), Failure> {
    if e.len() > MAX_VARIABLES {
        return reject(format!("An app can have up to {MAX_VARIABLES} variables."));
    }
    for (name, value) in e {
        let letters = name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
        if name.is_empty() || name.len() > 256 || !letters || name.as_bytes()[0].is_ascii_digit() {
            return reject(
                "The name of a variable may have up to 256 letters, digits, “_” and “-”, and no digit first.",
            );
        }
        if value.0.len() > 1024 || !value.0.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return reject(format!("The value of “{name}” may have up to 1024 printable ASCII characters."));
        }
    }
    Ok(())
}

/// Text from a customer's process, for the customer.
fn tidy(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(500).collect()
}

/// What an operation needs after its checks.
enum Next<S> {
    Reply(Box<Reply>),
    /// A question that somebody waits for. It is asked without the broker's lock.
    Ask(Box<Question<S>>),
}

struct Question<S> {
    user: String,
    ask: Ask,
    then: Then2<S>,
}

type Then2<S> = Box<dyn FnOnce(&mut Inner<S>, Result<Found, String>) -> Result<Reply, Failure> + Send>;

/// Where a WordPress is, or will be.
struct Place {
    website: Website,
    domain: String,
    folder: String,
    path: String,
}

impl<S: system::System> Inner<S> {
    fn mine(&self, user: &str) -> Option<&Mine> {
        self.store.state.apps.accounts.get(user)
    }

    /// The customer's own user, for something that is about to run.
    pub(crate) fn who(&self, user: &str) -> Result<Who, Failure> {
        let a = self.account(user)?;
        if a.suspension.is_some() {
            return reject("The account is suspended.");
        }
        let gid = self.system.group_id(user).map_err(internal("look up the group"))?;
        Ok(Who { user: user.into(), uid: a.uid, gid, home: a.home.clone() })
    }

    fn ask_runner(&self, ask: &Ask) -> Result<Answer, Failure> {
        self.system.runner().ask(ask).map_err(unreachable)
    }

    /// The PHP that the website itself uses, because WordPress chooses what it installs by the version.
    fn php(&self, user: &str, domain: &str) -> Result<String, Failure> {
        let website = crate::domains::websites(self, user).into_iter().find(|w| w.names().iter().any(|n| *n == domain));
        match crate::web::version_of(self, website.and_then(|w| w.web.version).as_deref()) {
            Some(v) => Ok(crate::sites::php_program(&v)),
            None => reject("This server has no PHP."),
        }
    }

    fn place(&self, user: &str, domain: &str, folder: &str) -> Result<Place, Failure> {
        let domain = domain.to_ascii_lowercase();
        let folder = address_path(folder)?;
        let website = crate::domains::websites(self, user).into_iter().find(|w| w.names().contains(&domain));
        let Some(website) = website.filter(|_| !domain.starts_with("*.")) else {
            return reject("This is not a domain of the account.");
        };
        let path = format!("{}/{folder}", website.docroot).trim_end_matches('/').to_owned();
        Ok(Place { website, domain, folder, path })
    }

    pub(crate) fn stored_site(&self, user: &str, id: u64) -> Result<&StoredSite, Failure> {
        let found = self.mine(user).and_then(|m| m.sites.get(&id));
        found.ok_or_else(|| Failure::Rejected("The account has no such WordPress.".into()))
    }

    /// A site that nothing is happening to.
    pub(crate) fn free_site(&self, user: &str, id: u64) -> Result<Site, Failure> {
        let site = self.stored_site(user, id)?.site.clone();
        let busy = self.mine(user).is_some_and(|m| {
            m.jobs.iter().any(|j| {
                j.info.ended.is_none()
                    && matches!(j.then, Then::NewSite(i) | Then::UpdatedSite(i) | Then::RemovedSite(i) if i == id)
            })
        });
        if busy || crate::backup::has_site_job(&self.store.state, user, id) {
            reject("Something is being done to this site at the moment. Wait until it has finished.")
        } else {
            Ok(site)
        }
    }

    fn repository(&self, user: &str, root: &str) -> Result<(String, StoredRepository), Failure> {
        let root = folder(&self.account(user)?.home, root)?;
        match self.mine(user).and_then(|m| m.repositories.get(&root)) {
            Some(r) => Ok((root, r.clone())),
            None => reject("The account has no repository in this folder."),
        }
    }

    fn app(&self, user: &str, name: &str) -> Result<&StoredApp, Failure> {
        let found = self.mine(user).and_then(|m| m.apps.get(name));
        found.ok_or_else(|| Failure::Rejected("The account has no app with this name.".into()))
    }

    fn save_apps<T: 'static>(
        &mut self,
        user: &str,
        change: impl FnOnce(&mut Mine, &mut u64) -> T,
    ) -> Result<T, Failure> {
        let save = |s: &mut store::State| change(s.apps.accounts.entry(user.into()).or_default(), &mut s.apps.last);
        self.store.update(save).map_err(internal("save the change"))
    }

    fn restore(&mut self, user: &str, before: Option<Mine>) {
        let undone = self.store.update(|s| match before {
            Some(m) => s.apps.accounts.insert(user.into(), m),
            None => s.apps.accounts.remove(user),
        });
        if let Err(e) = undone {
            panelkeel_log::error!("a change of the apps of {user} was not undone: {e}");
        }
    }

    /// Records a job with its change, and hands it over. Under the lock, so
    /// that no suspension comes in between. Takes everything back if it fails.
    fn start(
        &mut self,
        user: &str,
        kind: JobKind,
        target: &str,
        job: Job,
        then: Then,
        change: impl FnOnce(&mut Mine),
    ) -> Result<JobInfo, Failure> {
        let who = self.who(user)?;
        let before = self.mine(user).cloned();
        if before.iter().flat_map(|m| &m.jobs).filter(|j| j.info.ended.is_none()).count() >= MAX_WAITING {
            return reject("Too many jobs of the account are waiting. Try again when some have finished.");
        }
        let queued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let info = self.save_apps(user, |m, last| {
            *last += 1;
            // The documented names of logs, with our number so that no two are the same.
            let what = match kind {
                JobKind::CreateRepository => "git_create",
                JobKind::UpdateRepository => "git_update",
                JobKind::Deploy => "git_deploy",
                JobKind::InstallPackages => "packages",
                JobKind::InstallLibrary | JobKind::RemoveLibrary => "library",
                JobKind::WebApp => "webapp",
                JobKind::InstallSite | JobKind::UpdateSite | JobKind::CopySite | JobKind::RemoveSite => "wordpress",
            };
            let begin = if what.starts_with("git") { "vc_" } else { "" };
            let info = JobInfo {
                id: *last,
                kind,
                target: target.into(),
                queued,
                active: None,
                ended: None,
                outcome: None,
                message: String::new(),
                log: format!(".panelkeel/logs/{begin}{}.{last}_{what}.log", queued as u64),
            };
            m.jobs.push(StoredJob { info: info.clone(), then, deployed: None });
            let mut ended = m.jobs.iter().filter(|j| j.info.ended.is_some()).count();
            m.jobs.retain(|j| {
                let old = j.info.ended.is_some() && ended > KEPT_JOBS;
                ended -= usize::from(old);
                !old
            });
            change(m);
            info
        })?;
        let ask = Ask::Start { id: info.id, who, log: info.log.clone(), job };
        match self.ask_runner(&ask) {
            Ok(Answer::Refused(why)) => {
                self.restore(user, before);
                reject(why)
            }
            Ok(_) => Ok(info),
            Err(e) => {
                self.restore(user, before);
                Err(e)
            }
        }
    }

    fn question(
        &mut self,
        user: &str,
        job: Job,
        then: impl FnOnce(&mut Self, Result<Found, String>) -> Result<Reply, Failure> + Send + 'static,
    ) -> Result<Next<S>, Failure> {
        let ask = Ask::Run { epoch: self.next_epoch(), who: self.who(user)?, job };
        Ok(Next::Ask(Box::new(Question { user: user.into(), ask, then: Box::new(then) })))
    }

    fn next_epoch(&mut self) -> u64 {
        // The clock keeps the order over a restart of the broker.
        let clock = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64);
        self.apps.epoch = clock.max(self.apps.epoch + 1);
        self.apps.epoch
    }

    /// Every app that should be running.
    fn specs(&self) -> Vec<AppSpec> {
        let mut all = Vec::new();
        for (user, mine) in &self.store.state.apps.accounts {
            if mine.apps.is_empty() && mine.web.is_empty() {
                continue;
            }
            // Suspended accounts have nobody to run as.
            let Ok(who) = self.who(user) else { continue };
            let names: Vec<String> = crate::domains::websites(self, user).iter().flat_map(Website::names).collect();
            all.extend(mine.apps.values().filter(|a| a.app.enabled && names.contains(&a.app.domain)).map(|a| {
                AppSpec {
                    id: a.id,
                    socket: a.socket.clone(),
                    who: who.clone(),
                    path: a.app.path.clone(),
                    base_uri: a.app.base_uri.clone(),
                    production: a.app.production,
                    environment: a.app.environment.clone(),
                    log: format!("logs/{}.log", a.app.name),
                    generation: a.generation,
                    program: None,
                }
            }));
            let here = mine.web.values().filter(|a| a.live.as_ref().is_some_and(|l| names.contains(&l.domain)));
            all.extend(here.filter_map(|a| a.spec(&who)));
        }
        all
    }

    /// Tells the service which apps should run.
    fn push(&mut self) {
        let specs = self.specs();
        let nothing = specs.is_empty();
        self.apps.behind = match self.system.runner().ask(&Ask::Apps(specs)) {
            Ok(Answer::Done) => false,
            // Not installed, and not needed.
            Err(e) if nothing && e.kind() == io::ErrorKind::NotFound => false,
            other => {
                panelkeel_log::warn!("apps: the service did not take the list, trying again: {:?}", other.err());
                true
            }
        };
    }

    /// Changes the account's apps, publishes its websites, and starts and stops what is needed.
    fn change_apps(&mut self, user: &str, change: impl FnOnce(&mut Mine, &mut u64)) -> Result<(), Failure> {
        self.who(user)?;
        let before = self.mine(user).cloned();
        self.save_apps(user, change)?;
        let site = self.site(user, false)?;
        if let Err(e) = self.system.publish_site(&site) {
            self.restore(user, before);
            return Err(internal("update the website")(e));
        }
        self.push();
        Ok(())
    }

    fn register_app(&mut self, user: &str, mut app: App) -> Result<(), Failure> {
        if !self.system.serves_apps() {
            return reject("This server is not set up for apps.");
        }
        self.check_app(user, &mut app, None)?;
        if self.mine(user).is_some_and(|m| m.apps.len() >= MAX_APPS) {
            return reject(format!("An account can have up to {MAX_APPS} apps."));
        }
        let socket = Secret(random_name(26).map_err(internal("name the app's socket"))?);
        self.change_apps(user, |m, last| {
            *last += 1;
            m.apps.insert(app.name.clone(), StoredApp { id: *last, generation: 0, socket, app });
        })
    }

    /// The website of an app, if the address is still free there.
    fn check_address(&self, user: &str, app: &App, but: Option<u64>) -> Result<(), Failure> {
        let place = self.place(user, &app.domain, "")?;
        let names = place.website.names();
        let taken = self
            .mine(user)
            .into_iter()
            .flat_map(|m| m.apps.values())
            .any(|a| Some(a.id) != but && names.contains(&a.app.domain) && a.app.base_uri == app.base_uri);
        if web::is_taken(&self.store.state, user, &names) {
            return reject("A web application has this domain.");
        }
        if taken { reject("Another app has this address.") } else { Ok(()) }
    }

    fn check_app(&self, user: &str, app: &mut App, but: Option<u64>) -> Result<(), Failure> {
        check_app_name(&app.name)?;
        check_environment(&app.environment)?;
        app.domain = app.domain.to_ascii_lowercase();
        app.base_uri = format!("/{}", address_path(&app.base_uri)?);
        self.check_address(user, app, but)?;
        let who = self.who(user)?;
        app.path = folder(&who.home, &app.path)?;
        let below = app.path[who.home.len() + 1..].to_owned();
        if !self.system.has_folder(&who.home, who.uid, who.gid, &below).map_err(internal("look for the folder"))? {
            return reject("The folder of the app does not exist.");
        }
        if self.mine(user).is_some_and(|m| m.apps.get(&app.name).is_some_and(|a| Some(a.id) != but)) {
            return reject("Another app has this name.");
        }
        Ok(())
    }

    fn new_site(
        &mut self,
        user: &str,
        place: &Place,
        secure: Option<bool>,
        copy_of: Option<u64>,
    ) -> Result<StoredSite, Failure> {
        let mine = self.mine(user);
        if mine.is_some_and(|m| m.sites.len() >= MAX_SITES) {
            return reject(format!("An account can have up to {MAX_SITES} WordPress sites."));
        }
        if mine.is_some_and(|m| m.sites.values().any(|s| s.site.path == place.path)) {
            return reject("This address has a WordPress already.");
        }
        let at = format!("/{}", place.folder);
        let names = place.website.names();
        if web::is_taken(&self.store.state, user, &names) {
            return reject("A web application has this domain.");
        }
        let app = mine.is_some_and(|m| {
            m.apps.values().any(|a| names.contains(&a.app.domain) && (a.app.base_uri == "/" || a.app.base_uri == at))
        });
        if app {
            return reject("An app has this address.");
        }
        Ok(StoredSite {
            site: Site {
                id: 0,
                domain: place.domain.clone(),
                folder: place.folder.clone(),
                path: place.path.clone(),
                secure: secure.unwrap_or_else(|| ssl::trusted(self, user, &place.website)),
                version: String::new(),
                database: None,
                copy_of,
                made_at: now(),
            },
            database_user: None,
        })
    }

    /// Makes the database of a new site, and starts the job that fills it.
    fn start_site(
        &mut self,
        caller: &Caller,
        user: &str,
        mut new: StoredSite,
        kind: JobKind,
        job: impl FnOnce(String, Database) -> Job,
    ) -> Result<Reply, Failure> {
        self.who(user)?;
        let setup =
            db::run(self, caller, panelkeel_proto::db::Op::Setup { account: user.into(), prefix: "wp".into() })?;
        let panelkeel_proto::db::Reply::Setup { database, user: database_user, password, .. } = setup else {
            return reject("The database could not be made.");
        };
        let numbered = self.save_apps(user, |_, last| {
            *last += 1;
            *last
        });
        let id = match numbered {
            Ok(id) => id,
            Err(e) => {
                (new.site.database, new.database_user) = (Some(database), Some(database_user));
                self.drop_database(user, &new);
                return Err(e);
            }
        };
        new.site.id = id;
        new.site.database = Some(database.clone());
        new.database_user = Some(database_user.clone());
        let host = match (self.db().server_address(), std::env::var("PANELKEEL_DB_SOCKET")) {
            (Some(remote), _) => remote,
            (None, Ok(socket)) => format!("localhost:{socket}"),
            (None, Err(_)) => "localhost".into(),
        };
        let access = Database { name: database, user: database_user, password, host };
        let target = address(&new.site);
        let job = job(target.clone(), access);
        let stored = new.clone();
        let started = self.start(user, kind, &target, job, Then::NewSite(id), |m| {
            m.sites.insert(id, stored);
        });
        match started {
            Ok(info) => Ok(Reply::Started(info)),
            Err(e) => {
                self.drop_database(user, &new);
                Err(e)
            }
        }
    }

    /// Deletes the database that this part made for a site.
    fn drop_database(&mut self, user: &str, site: &StoredSite) {
        for (name, is_user) in [(&site.site.database, false), (&site.database_user, true)] {
            if let Some(name) = name
                && let Err(e) = db::delete_own(self, user, name, is_user)
            {
                panelkeel_log::error!("apps: {name} of {user} is left over: {e}");
            }
        }
    }

    /// Folders within a WordPress that belong to other websites.
    pub(crate) fn others_in(&self, user: &str, site: &Site) -> Vec<String> {
        let below = |p: &String| p.starts_with(&format!("{}/", site.path));
        let others = crate::domains::websites(self, user).into_iter().map(|w| w.docroot);
        others.chain(self.list_sites(user).into_iter().map(|s| s.path)).filter(below).collect()
    }

    #[cfg(test)]
    pub(crate) fn add_site_for_test(&mut self, user: &str, site: Site) {
        self.save_apps(user, |m, _| m.sites.insert(site.id, StoredSite { site, database_user: None })).unwrap();
    }

    pub(crate) fn site_has_version(&mut self, user: &str, id: u64, version: &str) -> Result<(), Failure> {
        self.save_apps(user, |m, _| {
            m.sites.entry(id).and_modify(|s| s.site.version = tidy(version));
        })
    }

    fn list_sites(&self, user: &str) -> Vec<Site> {
        self.mine(user).into_iter().flat_map(|m| m.sites.values().map(|s| s.site.clone())).collect()
    }

    fn show(&self, job: &StoredJob) -> JobInfo {
        let mut info = job.info.clone();
        if let (None, Some((active, step))) = (info.ended, self.apps.steps.get(&info.id)) {
            (info.active, info.message) = (*active, step.clone());
        }
        info
    }

    fn jobs(&self, user: &str) -> impl DoubleEndedIterator<Item = &StoredJob> {
        self.mine(user).into_iter().flat_map(|m| &m.jobs)
    }

    fn describe_repositories(&self, user: &str, states: &BTreeMap<String, Option<RepositoryState>>) -> Vec<Repository> {
        let shell = self.account(user).is_ok_and(|a| a.limits.shell);
        let all = self.mine(user).into_iter().flat_map(|m| &m.repositories);
        all.map(|(root, r)| Repository {
            name: r.name.clone(),
            root: root.clone(),
            source: r.source.clone(),
            state: states.get(root).cloned().flatten(),
            last_deployment: r.last_deployment.clone(),
            tasks: self
                .jobs(user)
                .filter(|j| j.info.target == *root && j.info.ended.is_none())
                .map(|j| self.show(j))
                .collect(),
            shell,
        })
        .collect()
    }

    /// All checks and records of an operation.
    fn apps(&mut self, caller: &Caller, op: Op) -> Result<Next<S>, Failure> {
        let user = op.account().to_owned();
        self.customer(caller, &user)?;
        let suspended = self.account(&user)?.suspension.is_some();
        let home = self.account(&user)?.home.clone();
        let reply = match op {
            Op::Sites { .. } => Reply::Sites(self.list_sites(&user)),
            Op::FindSites { .. } => {
                let websites = crate::domains::websites(self, &user);
                let mut folders: Vec<String> = websites.iter().map(|w| w.docroot.clone()).collect();
                folders.dedup();
                return self.question(&user, Job::FindSites { folders }, {
                    let user = user.clone();
                    move |p, found| p.found_sites(&user, &websites, found)
                });
            }
            Op::InstallSite { domain, folder, title, user: admin, password, email, language, secure, .. } => {
                let place = self.place(&user, &domain, &folder)?;
                validate::line("title", &title, 200).map_err(Failure::Rejected)?;
                let good = |b: u8| b.is_ascii_alphanumeric() || b" _.-@".contains(&b);
                if admin.is_empty() || admin.len() > 60 || !admin.bytes().all(good) || admin.trim() != admin {
                    return reject("The user name may have up to 60 letters, digits, spaces and “_”, “.”, “-”, “@”.");
                }
                let password = match password.0.is_empty() {
                    // Nobody learns it. The customer signs in by an address, and can set another one.
                    true => Secret(
                        crate::random_text(30, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                            .map_err(internal("generate a password"))?,
                    ),
                    false => password,
                };
                validate::password(&password.0).map_err(Failure::Rejected)?;
                if email.is_empty() {
                    return reject("WordPress needs an email address.");
                }
                validate::email(&email).map_err(Failure::Rejected)?;
                let parts: Vec<&str> = language.split('_').collect();
                let word = |p: &&str| (2..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric());
                if !language.is_empty() && (parts.len() > 3 || !parts.iter().all(word)) {
                    return reject("The language must be a code of WordPress, such as en_US or el.");
                }
                let php = self.php(&user, &place.domain)?;
                let new = self.new_site(&user, &place, secure, None)?;
                self.start_site(caller, &user, new, JobKind::InstallSite, |address, database| Job::InstallSite {
                    php,
                    path: place.path,
                    address,
                    title,
                    user: admin,
                    password,
                    email,
                    language,
                    database,
                })?
            }
            Op::InspectSite { id, .. } => {
                let site = self.free_site(&user, id)?;
                let job = Job::InspectSite { php: self.php(&user, &site.domain)?, path: site.path };
                return self.question(&user, job, {
                    let user = user.clone();
                    move |p, found| {
                        let Found::Details(details) = finished(found)? else { return Err(strange()) };
                        let version = tidy(&details.version);
                        if p.stored_site(&user, id)?.site.version != version {
                            p.save_apps(&user, |m, _| {
                                m.sites.entry(id).and_modify(|s| s.site.version = version);
                            })?;
                        }
                        Ok(Reply::Inspected(Box::new((p.stored_site(&user, id)?.site.clone(), details))))
                    }
                });
            }
            Op::UpdateSite { id, what, .. } => {
                let site = self.free_site(&user, id)?;
                if what == Updates::default() {
                    return reject("Say what to update.");
                }
                let job = Job::UpdateSite { php: self.php(&user, &site.domain)?, path: site.path.clone(), what };
                Reply::Started(self.start(
                    &user,
                    JobKind::UpdateSite,
                    &address(&site),
                    job,
                    Then::UpdatedSite(id),
                    |_| {},
                )?)
            }
            Op::SignInToSite { id, user: name, .. } => {
                let site = self.free_site(&user, id)?;
                let place = self.place(&user, &site.domain, &site.folder)?;
                if place.path != site.path {
                    return reject("The domain shows another folder now, so this site cannot be reached.");
                }
                let random = random_name(32).map_err(internal("make an address"))?;
                let file = format!("panelkeel-sign-in-{random}.php");
                let path = format!("{}/{file}", site.path);
                // Before it exists, so that it is deleted whatever happens now.
                self.apps.sign_ins.push((now() + SIGN_IN_LIFE, user.clone(), path));
                let job = Job::SignIn {
                    php: self.php(&user, &site.domain)?,
                    path: site.path.clone(),
                    user: name,
                    file: file.clone(),
                };
                return self.question(&user, job, move |_, found| {
                    let Found::SignIn { address } = finished(found)? else { return Err(strange()) };
                    // The site says where it is. It may only name itself.
                    let names = place.website.names();
                    let same = |scheme: &str| {
                        let rest = address.strip_prefix(scheme)?.trim_end_matches('/');
                        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
                        let host = names.iter().find(|n| n.eq_ignore_ascii_case(host))?;
                        (path == site.folder).then(|| format!("{scheme}{host}/{path}").trim_end_matches('/').to_owned())
                    };
                    match same("https://").or_else(|| same("http://")) {
                        Some(base) => Ok(Reply::Address(Secret(format!("{base}/{file}")))),
                        None => reject(
                            "In its own settings, this WordPress has another address than the one the panel knows. Correct \
                             it there, or search for sites again.",
                        ),
                    }
                });
            }
            Op::CopySite { id, domain, folder, secure, .. } => {
                let site = self.free_site(&user, id)?;
                let place = self.place(&user, &domain, &folder)?;
                if place.path == site.path || site.path.starts_with(&format!("{}/", place.path)) {
                    return reject("The copy needs another folder than the site.");
                }
                let php = self.php(&user, &place.domain)?;
                let new = self.new_site(&user, &place, secure, Some(id))?;
                let skip = self.others_in(&user, &site);
                self.start_site(caller, &user, new, JobKind::CopySite, |address, database| Job::CopySite {
                    php,
                    from: site.path.clone(),
                    to: place.path,
                    address,
                    database,
                    skip,
                })?
            }
            Op::RemoveSite { id, keep, .. } => {
                let site = self.free_site(&user, id)?;
                if keep {
                    self.save_apps(&user, |m, _| m.sites.remove(&id))?;
                    Reply::Done
                } else {
                    let job = Job::RemoveSite { path: site.path.clone() };
                    Reply::Started(self.start(
                        &user,
                        JobKind::RemoveSite,
                        &address(&site),
                        job,
                        Then::RemovedSite(id),
                        |_| {},
                    )?)
                }
            }

            Op::Repositories { .. } => {
                let busy = |root: &String| {
                    self.jobs(&user)
                        .any(|j| j.info.ended.is_none() && matches!(&j.then, Then::NewRepository(r) if r == root))
                };
                let all = self.mine(&user).into_iter().flat_map(|m| m.repositories.keys());
                let roots: Vec<String> = all.filter(|r| !busy(r)).cloned().collect();
                if suspended || roots.is_empty() {
                    Reply::Repositories(self.describe_repositories(&user, &BTreeMap::new()))
                } else {
                    let job = Job::ReadRepositories { roots: roots.clone() };
                    return self.question(&user, job, {
                        let user = user.clone();
                        move |p, found| {
                            let Found::Repositories(states) = finished(found)? else { return Err(strange()) };
                            let states = roots.into_iter().zip(states).collect();
                            Ok(Reply::Repositories(p.describe_repositories(&user, &states)))
                        }
                    });
                }
            }
            Op::CreateRepository { root, name, source, .. } => {
                let root = folder(&home, &root)?;
                check_repository_name(&name)?;
                source.as_ref().map_or(Ok(()), check_source)?;
                let known = self.mine(&user).map(|m| &m.repositories);
                if known.is_some_and(|r| r.contains_key(&root)) {
                    return reject("The panel manages a repository in this folder already.");
                }
                if known.is_some_and(|r| r.len() >= MAX_REPOSITORIES) {
                    return reject(format!("An account can have up to {MAX_REPOSITORIES} repositories."));
                }
                let job = Job::CreateRepository { root: root.clone(), source: source.clone() };
                let new = StoredRepository { name, source, last_deployment: None };
                let then = Then::NewRepository(root.clone());
                Reply::Started(self.start(&user, JobKind::CreateRepository, &root, job, then, |m| {
                    m.repositories.insert(root.clone(), new);
                })?)
            }
            Op::UpdateRepository { root, name, branch, source_name, .. } => {
                let (root, r) = self.repository(&user, &root)?;
                name.as_deref().map_or(Ok(()), check_repository_name)?;
                branch.as_deref().map_or(Ok(()), check_branch)?;
                let old = r.source.as_ref().map(|s| s.remote_name.clone());
                let source_name = source_name.filter(|n| Some(n) != old.as_ref());
                let mut rename_source = None;
                if let Some(new) = &source_name {
                    let Some(source) = &r.source else {
                        return reject("The repository was not cloned, so it has no source.");
                    };
                    check_source(&Source { remote_name: new.clone(), url: source.url.clone() })?;
                    rename_source = old.clone().map(|old| (old, new.clone()));
                }
                if branch.is_none() && rename_source.is_none() {
                    if let Some(name) = name {
                        self.save_apps(&user, |m, _| {
                            m.repositories.entry(root).and_modify(|r| r.name = name);
                        })?;
                    }
                    Reply::Done
                } else {
                    let source = source_name.clone().or(old);
                    let job = Job::UpdateRepository { root: root.clone(), branch, rename_source, source };
                    let then = Then::ChangedRepository { root: root.clone(), name, source_name };
                    Reply::Started(self.start(&user, JobKind::UpdateRepository, &root, job, then, |_| {})?)
                }
            }
            Op::ReadRepository { root, ask, .. } => {
                let (root, _) = self.repository(&user, &root)?;
                check_read(&ask)?;
                return self.question(&user, Job::ReadRepository { root, ask }, |_, found| match finished(found)? {
                    Found::History(history) => Ok(Reply::History(history)),
                    _ => Err(strange()),
                });
            }
            Op::ForgetRepository { root, .. } => {
                let (root, _) = self.repository(&user, &root)?;
                if self.jobs(&user).any(|j| j.info.ended.is_none() && j.info.target == root) {
                    return reject(
                        "Something is being done to this repository at the moment. Wait until it has finished.",
                    );
                }
                self.save_apps(&user, |m, _| m.repositories.remove(&root))?;
                Reply::Done
            }
            Op::Deploy { root, .. } => {
                let (root, _) = self.repository(&user, &root)?;
                let job = Job::Deploy { root: root.clone() };
                Reply::Started(self.start(&user, JobKind::Deploy, &root, job, Then::Deployed(root.clone()), |_| {})?)
            }
            Op::Deployments { .. } => {
                let all = self.jobs(&user).filter_map(|j| {
                    let Then::Deployed(root) = &j.then else { return None };
                    let (branch, commit) = j.deployed.clone().unzip();
                    Some(Deployment {
                        job: self.show(j),
                        root: root.clone(),
                        branch: branch.unwrap_or_default(),
                        commit,
                    })
                });
                Reply::Deployments(all.collect())
            }
            Op::CancelJob { id, .. } => {
                let Some(job) = self.jobs(&user).find(|j| j.info.id == id) else {
                    return reject("The account has no such job.");
                };
                if job.info.ended.is_some() {
                    self.save_apps(&user, |m, _| m.jobs.retain(|j| j.info.id != id))?;
                } else {
                    self.ask_runner(&Ask::Cancel { id })?;
                }
                Reply::Done
            }

            Op::Apps { .. } => {
                let paths: Vec<String> =
                    self.mine(&user).into_iter().flat_map(|m| m.apps.values().map(|a| a.app.path.clone())).collect();
                if suspended || paths.is_empty() {
                    Reply::Apps(self.describe_apps(&user, &[]))
                } else {
                    return self.question(&user, Job::LookAtApps { paths }, {
                        let user = user.clone();
                        move |p, found| {
                            // The list is worth showing without it.
                            let folders = if let Ok(Found::Apps(f)) = found { f } else { Vec::new() };
                            Ok(Reply::Apps(p.describe_apps(&user, &folders)))
                        }
                    });
                }
            }
            Op::RegisterApp { app, .. } => {
                self.register_app(&user, app)?;
                Reply::Apps(self.describe_apps(&user, &[]))
            }
            Op::EditApp { name, change, .. } => {
                let old = self.app(&user, &name)?.clone();
                let mut app = old.app.clone();
                app.name = change.name.unwrap_or(app.name);
                app.domain = change.domain.unwrap_or(app.domain);
                app.path = change.path.unwrap_or(app.path);
                app.production = change.production.unwrap_or(app.production);
                app.enabled = change.enabled.unwrap_or(app.enabled);
                if change.clear_environment {
                    app.environment.clear();
                }
                app.environment.extend(change.environment);
                // Disabling must work also when the domain or the folder is gone.
                let only_off = !app.enabled
                    && (&app.name, &app.domain, &app.path) == (&old.app.name, &old.app.domain, &old.app.path);
                if only_off {
                    check_environment(&app.environment)?;
                } else {
                    self.check_app(&user, &mut app, Some(old.id))?;
                }
                self.change_apps(&user, |m, _| {
                    m.apps.remove(&name);
                    m.apps.insert(app.name.clone(), StoredApp { app, ..old });
                })?;
                Reply::Apps(self.describe_apps(&user, &[]))
            }
            Op::UnregisterApp { name, .. } => {
                self.app(&user, &name)?;
                self.change_apps(&user, |m, _| {
                    m.apps.remove(&name);
                })?;
                Reply::Done
            }
            Op::RestartApp { name, .. } => {
                if !self.app(&user, &name)?.app.enabled {
                    return reject("The app is turned off.");
                }
                self.who(&user)?;
                self.save_apps(&user, |m, _| {
                    m.apps.entry(name).and_modify(|a| a.generation += 1);
                })?;
                self.push();
                if self.apps.behind {
                    return reject("The service for apps does not answer. The app is restarted as soon as it does.");
                }
                Reply::Done
            }
            Op::InstallPackages { path, kind, .. } => {
                let path = folder(&home, &path)?;
                let job = Job::InstallPackages { path: path.clone(), kind };
                Reply::Started(self.start(
                    &user,
                    JobKind::InstallPackages,
                    &path,
                    job,
                    Then::Packages(path.clone()),
                    |_| {},
                )?)
            }
            Op::Libraries { language, .. } => {
                return self.question(&user, Job::Libraries { language }, |_, found| read_libraries(found));
            }
            Op::FindLibraries { language, text, .. } => {
                let good = |b: u8| b.is_ascii_alphanumeric() || b":_-".contains(&b);
                if !(2..=100).contains(&text.len()) || !text.bytes().all(good) || text.starts_with('-') {
                    return reject("Look for 2 to 100 letters, digits, “:”, “_” and “-”.");
                }
                return self.question(&user, Job::FindLibraries { language, text }, |_, found| read_libraries(found));
            }
            Op::InstallLibrary { language, name, .. } => {
                check_library(language, &name)?;
                let job = Job::ChangeLibrary { language, name: name.clone(), remove: false };
                Reply::Started(self.start(&user, JobKind::InstallLibrary, &name, job, Then::Nothing, |_| {})?)
            }
            Op::RemoveLibrary { language, name, .. } => {
                check_library(language, &name)?;
                let job = Job::ChangeLibrary { language, name: name.clone(), remove: true };
                Reply::Started(self.start(&user, JobKind::RemoveLibrary, &name, job, Then::Nothing, |_| {})?)
            }
            Op::AppLog { name, .. } => {
                let path = format!("logs/{}.log", self.app(&user, &name)?.app.name);
                return self.question(&user, Job::ReadLog { path }, |_, found| read_text(found));
            }

            Op::Keys { work, .. } => {
                check_keys(&work)?;
                return self.question(&user, Job::Keys(work), |_, found| match finished(found)? {
                    Found::Keys(found) => Ok(Reply::Keys(found)),
                    _ => Err(strange()),
                });
            }

            Op::Jobs { .. } => Reply::Jobs(self.jobs(&user).rev().map(|j| self.show(j)).collect()),
            Op::JobLog { id, .. } => {
                let Some(job) = self.jobs(&user).find(|j| j.info.id == id) else {
                    return reject("The account has no such job.");
                };
                let path = job.info.log.clone();
                return self.question(&user, Job::ReadLog { path }, |_, found| read_text(found));
            }
        };
        Ok(Next::Reply(Box::new(reply)))
    }

    fn describe_apps(&self, user: &str, folders: &[AppFolder]) -> Vec<AppInfo> {
        let running: Vec<u64> = self.specs().into_iter().filter(|s| s.who.user == user).map(|s| s.id).collect();
        let all = self.mine(user).into_iter().flat_map(|m| m.apps.values());
        all.enumerate()
            .map(|(i, a)| AppInfo {
                app: a.app.clone(),
                status: if running.contains(&a.id) {
                    self.apps.apps.get(&a.id).map_or(AppStatus::Starting, |r| r.status.clone())
                } else {
                    AppStatus::Off
                },
                folder: folders.get(i).cloned(),
                log: format!("logs/{}.log", a.app.name),
            })
            .collect()
    }

    fn found_sites(
        &mut self,
        user: &str,
        websites: &[Website],
        found: Result<Found, String>,
    ) -> Result<Reply, Failure> {
        let Found::Sites(found) = finished(found)? else { return Err(strange()) };
        let mut new = Vec::new();
        for (path, version) in found {
            // The search ran as the customer, so its paths are checked like any other text.
            let below =
                |w: &&Website| path.strip_prefix(&w.docroot).is_some_and(|r| r.is_empty() || r.starts_with('/'));
            let Some(w) = websites.iter().filter(below).max_by_key(|w| w.docroot.len()) else { continue };
            let Ok(place) = self.place(user, &w.name, &path[w.docroot.len()..]) else { continue };
            if place.path != path {
                continue;
            }
            let version = tidy(&version);
            let known = self.mine(user).and_then(|m| m.sites.values().find(|s| s.site.path == path)).map(|s| s.site.id);
            match known {
                Some(id) => {
                    self.save_apps(user, |m, _| {
                        m.sites.entry(id).and_modify(|s| s.site.version = version);
                    })?;
                }
                None => {
                    if let Ok(mut site) = self.new_site(user, &place, None, None) {
                        site.site.version = version;
                        new.push(site);
                    }
                }
            }
        }
        self.save_apps(user, |m, last| {
            for mut s in new {
                if m.sites.len() < MAX_SITES {
                    *last += 1;
                    s.site.id = *last;
                    m.sites.insert(*last, s);
                }
            }
        })?;
        Ok(Reply::Sites(self.list_sites(user)))
    }

    // ---- the end of jobs ----

    fn unfinished(&self) -> Vec<u64> {
        let all = self.store.state.apps.accounts.values().flat_map(|m| &m.jobs);
        all.filter(|j| j.info.ended.is_none()).map(|j| j.info.id).collect()
    }

    /// Uses what the service said about `asked`.
    fn collect(
        &mut self,
        asked: &[u64],
        instance: String,
        jobs: &BTreeMap<u64, JobStatus>,
        apps: BTreeMap<u64, Report>,
    ) {
        self.apps.apps = apps;
        if self.apps.instance != instance {
            self.apps.instance = instance;
            self.apps.behind = true;
        }
        for id in asked {
            let of = self.store.state.apps.accounts.iter().find_map(|(user, m)| {
                m.jobs.iter().find(|j| j.info.id == *id && j.info.ended.is_none()).map(|j| (user.clone(), j.clone()))
            });
            // The account may have been removed since.
            let Some((user, job)) = of else { continue };
            let lost = JobStatus {
                ended: Some(now() as f64),
                result: Some(Err("The service for apps was restarted before the job had finished.".into())),
                ..JobStatus::default()
            };
            let status = jobs.get(id).unwrap_or(&lost);
            if status.ended.is_none() {
                self.apps.steps.insert(*id, (status.active, tidy(&status.step)));
                continue;
            }
            self.apps.steps.remove(id);
            if let Err(e) = self.finish(&user, job, status) {
                // It is asked again, and the end of a job can be used twice.
                panelkeel_log::error!("apps: the end of job {id} of {user} was not saved: {e:?}");
            }
        }
        self.settle_web();
        if self.apps.behind {
            self.push();
        }
    }

    fn finish(&mut self, user: &str, job: StoredJob, status: &JobStatus) -> Result<(), Failure> {
        let mut result = match &status.result {
            Some(r) if !status.canceled => r.clone(),
            _ => Err("The job was canceled.".into()),
        };
        let mut deployed = None;
        let mut restart = false;
        match (&job.then, &result) {
            (Then::NewSite(id), Err(_)) => {
                if let Ok(site) = self.stored_site(user, *id).cloned() {
                    self.drop_database(user, &site);
                    self.save_apps(user, |m, _| m.sites.remove(id))?;
                }
            }
            (Then::NewSite(id) | Then::UpdatedSite(id), Ok(Found::Version(v))) => {
                let version = tidy(v);
                self.save_apps(user, |m, _| {
                    m.sites.entry(*id).and_modify(|s| s.site.version = version);
                })?;
            }
            (Then::RemovedSite(id), Ok(_)) => {
                if let Ok(site) = self.stored_site(user, *id).cloned() {
                    self.drop_database(user, &site);
                    self.save_apps(user, |m, _| m.sites.remove(id))?;
                }
            }
            (Then::NewRepository(root), Err(_)) => {
                self.save_apps(user, |m, _| m.repositories.remove(root))?;
            }
            (Then::ChangedRepository { root, name, source_name }, Ok(_)) => {
                let change = |r: &mut StoredRepository| {
                    if let Some(n) = name {
                        r.name = n.clone();
                    }
                    if let (Some(n), Some(s)) = (source_name, &mut r.source) {
                        s.remote_name = n.clone();
                    }
                };
                self.save_apps(user, |m, _| {
                    m.repositories.entry(root.clone()).and_modify(change);
                })?;
            }
            (Then::Deployed(root), Ok(Found::Deployed { branch, commit })) => {
                let commit = Commit {
                    identifier: tidy(&commit.identifier),
                    author: tidy(&commit.author),
                    date: commit.date,
                    message: commit.message.chars().take(2000).collect(),
                };
                deployed = Some((tidy(branch), commit.clone()));
                let at = status.ended.unwrap_or_default() as i64;
                self.save_apps(user, |m, _| {
                    m.repositories.entry(root.clone()).and_modify(|r| r.last_deployment = Some((at, commit)));
                })?;
            }
            (Then::Packages(path), Ok(_)) => {
                restart = true;
                self.save_apps(user, |m, _| {
                    m.apps.values_mut().filter(|a| a.app.path == *path).for_each(|a| a.generation += 1);
                })?;
            }
            _ => {}
        }
        if let Then::WebApp { id, live } = &job.then {
            result = self.web_built(user, *id, live, &job.info, result, status.canceled)?;
        }
        let id = job.info.id;
        self.save_apps(user, |m, _| {
            let Some(j) = m.jobs.iter_mut().find(|j| j.info.id == id) else { return };
            j.info.active = status.active;
            j.info.ended = status.ended;
            j.deployed = deployed;
            j.info.outcome = Some(match &result {
                Ok(_) => End::Succeeded,
                Err(_) if status.canceled => End::Canceled,
                Err(_) => End::Failed,
            });
            j.info.message = result.err().map(|e| tidy(&e)).unwrap_or_default();
        })?;
        if restart {
            self.push();
        }
        Ok(())
    }

    /// Ends everything that the account runs, now and before anything asked earlier can start.
    fn stop_all(&mut self, user: &str) {
        let Ok(uid) = self.account(user).map(|a| a.uid) else { return };
        let epoch = self.next_epoch();
        // The caller also ends every process of the user, so the service only has to know.
        match self.system.runner().ask(&Ask::Stop { epoch, uid }) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                panelkeel_log::error!("apps: the service did not stop {user}: {e}");
                self.apps.behind = true;
            }
            _ => {}
        }
        if self.mine(user).is_some() {
            self.push();
        }
    }
}

fn check_repository_name(name: &str) -> Result<(), Failure> {
    validate::line("name of the repository", name, 255).map_err(Failure::Rejected)?;
    if name.trim().is_empty() || name.contains(['<', '>']) {
        return reject("The repository needs a name, without “<” and “>”.");
    }
    Ok(())
}

fn address(site: &Site) -> String {
    let scheme = if site.secure { "https" } else { "http" };
    format!("{scheme}://{}/{}", site.domain, site.folder).trim_end_matches('/').to_owned()
}

fn finished(found: Result<Found, String>) -> Result<Found, Failure> {
    found.map_err(|e| Failure::Rejected(tidy(&e)))
}

fn strange() -> Failure {
    Failure::Rejected("The service for apps gave an answer that is not understood.".into())
}

fn check_keys(work: &Keys) -> Result<(), Failure> {
    let line = |label: &str, text: &str, most| validate::line(label, text, most).map_err(Failure::Rejected);
    match work {
        Keys::List { .. } => Ok(()),
        Keys::Make { name, email, comment, passphrase, bits, expires } => {
            line("name", name, 100)?;
            line("comment", comment, 100)?;
            validate::email(email).map_err(Failure::Rejected)?;
            if name.trim().chars().count() < 5 || name.starts_with(|c: char| c.is_ascii_digit()) {
                return reject("The name needs at least 5 characters, and does not begin with a digit.");
            }
            if email.is_empty() {
                return reject("The key needs an email address.");
            }
            if [name, comment].iter().any(|t| t.contains(['<', '>', '(', ')'])) {
                return reject("The name and the comment cannot have brackets.");
            }
            if ![1024, 2048, 3072, 4096].contains(bits) {
                return reject("The key can have 1024, 2048, 3072 or 4096 bits.");
            }
            if expires.is_some_and(|at| at <= now()) {
                return reject("The key would have expired already.");
            }
            let p = &passphrase.0;
            if p.is_empty() || p.len() > 200 || p.trim() != p || p.chars().any(char::is_control) {
                return reject("The passphrase has 1 to 200 characters, and no spaces at its ends.");
            }
            Ok(())
        }
        Keys::Export { id, passphrase, .. } => {
            if passphrase.0.len() > 200 || passphrase.0.chars().any(char::is_control) {
                return reject("The passphrase has at most 200 characters.");
            }
            key_id(id)
        }
        Keys::Delete { id } => key_id(id),
        Keys::Import { key } if key.0.len() > 512 << 10 => reject("The key has more than 512 KB."),
        Keys::Import { .. } => Ok(()),
        Keys::CheckHost { host, port } | Keys::AddHost { host, port, .. } | Keys::ForgetHost { host, port } => {
            let name = host.split('.').all(|p| {
                !p.is_empty()
                    && p.len() <= 63
                    && !p.starts_with('-')
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            });
            if *port == 0 || host.len() > 253 || !(name || host.parse::<std::net::IpAddr>().is_ok()) {
                return reject("The server needs a host name or an IP address, and a port from 1 to 65535.");
            }
            Ok(())
        }
    }
}

/// Never a name or an address, which gpg also takes and which could fit many keys.
fn key_id(id: &str) -> Result<(), Failure> {
    let digits = id.strip_prefix("0x").unwrap_or(id);
    if (8..=40).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        reject("The id of a key has 8 to 40 hexadecimal digits.")
    }
}

fn read_libraries(found: Result<Found, String>) -> Result<Reply, Failure> {
    match finished(found)? {
        Found::Libraries(all) => Ok(Reply::Libraries(all)),
        _ => Err(strange()),
    }
}

fn read_text(found: Result<Found, String>) -> Result<Reply, Failure> {
    match finished(found)? {
        Found::Text(t) => Ok(Reply::Text(t)),
        _ => Err(strange()),
    }
}

fn unreachable(e: io::Error) -> Failure {
    match e.kind() {
        io::ErrorKind::NotFound => Failure::Rejected("This server is not set up for apps.".into()),
        _ => internal("reach the service for apps")(e),
    }
}

impl<S: system::System> Panel<S> {
    /// The caller is known. Holds the lock only while the records are used,
    /// because a customer's process can take as long as it wants.
    pub(crate) fn apps(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        // First, so that the reply shows what has finished since.
        caller.may_use(op.account())?;
        self.tend_apps();
        let next = self.lock().apps(caller, op)?;
        let question = match next {
            Next::Reply(r) => return Ok(*r),
            Next::Ask(q) => *q,
        };
        let runner = self.lock().system.runner();
        let found = match runner.ask(&question.ask).map_err(unreachable)? {
            Answer::Finished(f) => f,
            Answer::Refused(why) => return reject(why),
            _ => return Err(strange()),
        };
        let mut inner = self.lock();
        // Much can have happened in the meantime.
        inner.who(&question.user)?;
        (question.then)(&mut inner, found)
    }

    /// Follows jobs, starts apps again after a restart of the service, and
    /// deletes sign-in addresses that nobody used. Returns whether something is going on.
    pub fn tend_apps(&self) -> bool {
        let (runner, asked, old) = {
            let mut inner = self.lock();
            let asked = inner.unfinished();
            let at = now();
            let (old, young) = std::mem::take(&mut inner.apps.sign_ins).into_iter().partition(|s| s.0 < at);
            inner.apps.sign_ins = young;
            let old: Vec<(i64, String, String)> = old;
            let old: Vec<Ask> = old
                .into_iter()
                .filter_map(|(_, user, file)| {
                    let epoch = inner.next_epoch();
                    Some(Ask::Run { epoch, who: inner.who(&user).ok()?, job: Job::RemoveSignIn { file } })
                })
                .collect();
            let apps = inner.store.state.apps.accounts.values().any(|m| !m.apps.is_empty() || !m.web.is_empty());
            if asked.is_empty() && old.is_empty() && !apps && !inner.apps.behind {
                return !inner.apps.sign_ins.is_empty();
            }
            (inner.system.runner(), asked, old)
        };
        for ask in old {
            if let Err(e) = runner.ask(&ask) {
                panelkeel_log::warn!("apps: a used sign-in address was not deleted: {e}");
            }
        }
        match runner.ask(&Ask::Status { ids: asked.clone() }) {
            Ok(Answer::Status { instance, jobs, apps }) => self.lock().collect(&asked, instance, &jobs, apps),
            Ok(_) => panelkeel_log::error!("apps: the service gave an answer that is not understood"),
            Err(e) => panelkeel_log::warn!("apps: the service does not answer: {e}"),
        }
        !asked.is_empty() || self.lock().web_is_pending()
    }
}

/// The domains of an account have changed, and with them where its apps are.
pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, user: &str) {
    if p.mine(user).is_some_and(|m| !m.apps.is_empty() || !m.web.is_empty()) {
        p.push();
    }
}

/// Whether something is being installed, updated or fetched for the account.
pub(crate) fn at_work(state: &store::State, user: &str) -> bool {
    state.apps.accounts.get(user).is_some_and(|m| m.jobs.iter().any(|j| j.info.ended.is_none()))
}

/// The names of its web applications.
pub(crate) fn web_applications(state: &store::State, user: &str) -> Vec<String> {
    let mine = state.apps.accounts.get(user);
    mine.into_iter().flat_map(|m| m.web.values()).map(|w| w.name.clone()).collect()
}

/// The addresses of the account's websites that this part installed.
pub(crate) fn site_addresses(state: &store::State, user: &str) -> Vec<String> {
    let mine = state.apps.accounts.get(user);
    let sites = mine.into_iter().flat_map(|m| m.sites.values()).map(|s| &s.site);
    sites.map(|s| format!("{}/{}", s.domain, s.path.trim_matches('/'))).collect()
}

/// Follows a database or database user that has another name now.
pub(crate) fn database_renamed<S: system::System>(p: &mut Inner<S>, user: &str, from: &str, to: &str, is_user: bool) {
    let uses = |s: &StoredSite| match is_user {
        true => s.database_user.as_deref() == Some(from),
        false => s.site.database.as_deref() == Some(from),
    };
    if !p.mine(user).is_some_and(|m| m.sites.values().any(uses)) {
        return;
    }
    let saved = p.store.update(|s| {
        let mine = s.apps.accounts.get_mut(user);
        for s in mine.into_iter().flat_map(|m| m.sites.values_mut()).filter(|s| uses(s)) {
            if is_user {
                s.database_user = Some(to.into());
            } else {
                s.site.database = Some(to.into());
            }
        }
    });
    if let Err(e) = saved {
        panelkeel_log::error!("apps: a website of {user} still has the old name of its database: {e}");
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let known = p.mine(user).is_some();
    if known {
        p.store.update(|s| s.apps.accounts.remove(user))?;
    }
    p.stop_all(user);
    if known {
        p.push();
    }
    Ok(())
}

pub(crate) fn account_suspended<S: system::System>(p: &mut Inner<S>, user: &str, suspended: bool) -> io::Result<()> {
    if suspended {
        p.stop_all(user);
    } else {
        domains_changed(p, user);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_stay_in_the_home_directory() {
        let good = |t: &str| folder("/home/bob", t).ok();
        assert_eq!(good("/home/bob/code/x").unwrap(), "/home/bob/code/x");
        assert_eq!(good("code/").unwrap(), "/home/bob/code");
        for bad in [
            "",
            "/",
            "/home/bob",
            "/home/bobby/x",
            "/etc",
            "a/../b",
            "a/./b",
            "a//b",
            ".ssh/x",
            "a/.git",
            "a\nb",
            "é\u{2028}x",
        ] {
            assert!(good(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn visitors_cannot_name_themselves() {
        let route = |uri: &str, id| Route {
            base_uri: uri.into(),
            id,
            socket: Secret(format!("s{id}")),
            public: Some("/home/bob/x/public".into()),
        };
        let text = configuration(&[route("/", 7), route("/a.b", 8)], true);
        assert!(text.contains("ProxyPass \"/\" \"unix:/run/panelkeel-apps/sites/s7.sock|http://panelkeel-app-7/\""));
        assert!(
            text.contains("ProxyPass \"/a.b\" \"unix:/run/panelkeel-apps/sites/s8.sock|http://panelkeel-app-8/a.b\"")
        );
        assert!(text.contains("^/a\\.b(/.+)$"));
        assert_eq!(text.matches("RequestHeader unset X-Forwarded-For").count(), 2);
        assert_eq!(text.matches("RequestHeader set X-Forwarded-Proto https").count(), 2);
        assert_eq!(configuration(&[], true), "");
    }
}
