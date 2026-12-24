//! UAPI `PassengerApps`, `VersionControl`, `VersionControlDeployment` and
//! `UserTasks`, and our own `PanelKeelWordPress` and `PanelKeelApps`.
//!
//! The documentation has an address for the events of each running task
//! (`sse_url`). This server has no such address, so the field is left out.

use crate::sites;
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::apps::{
    App, AppInfo, AppStatus, Change, Commit, End, EntryKind, Environment, Extension, History, JobInfo, JobKind,
    Language, Library, Op, Packages, Read, Reply, Repository, Site, Source, Updates,
};
use panelkeel_proto::{Secret, session};
use serde_json::{Map, Value, json};

pub const PASSENGER_APPS: &[(&str, Handler)] = &[
    ("disable_application", |c| turn(c, false)),
    ("edit_application", edit_application),
    ("enable_application", |c| turn(c, true)),
    ("ensure_deps", ensure_deps),
    ("list_applications", list_applications),
    ("register_application", register_application),
    ("unregister_application", unregister_application),
];

pub const VERSION_CONTROL: &[(&str, Handler)] = &[
    ("create", create_repository),
    ("delete", delete_repository),
    ("retrieve", retrieve_repositories),
    ("update", update_repository),
];

pub const DEPLOYMENT: &[(&str, Handler)] =
    &[("create", create_deployment), ("delete", delete_deployment), ("retrieve", retrieve_deployments)];

pub const USER_TASKS: &[(&str, Handler)] = &[("delete", delete_task), ("retrieve", retrieve_tasks)];

pub const WORDPRESS: &[(&str, Handler)] = &[
    ("copy_site", copy_site),
    ("create_sign_in_address", create_sign_in_address),
    ("delete_backups", sites::delete_backups),
    ("extract_backup", sites::extract_wordpress),
    ("find_sites", |c| site_list(c, Op::FindSites { account: c.user.into() })),
    ("get_site", get_site),
    ("install_site", install_site),
    ("list_backup_jobs", sites::list_wordpress_jobs),
    ("list_backups", sites::list_wordpress_backups),
    ("list_sites", |c| site_list(c, Op::Sites { account: c.user.into() })),
    ("remove_site", remove_site),
    ("update_site", update_site),
];

pub const APPS: &[(&str, Handler)] = &[
    ("cancel_job", cancel_job),
    ("find_libraries", |c| {
        libraries(c, Op::FindLibraries { account: c.user.into(), language: language(c)?, text: required(c, "text")? })
    }),
    ("get_app_log", get_app_log),
    ("get_commit", |c| history(c, Read::Commit { at: required(c, "at")? })),
    ("get_job_log", get_job_log),
    ("get_repository_file", |c| history(c, Read::File { at: point(c), path: required(c, "path")? })),
    ("get_repository_names", |c| history(c, Read::Names)),
    ("install_library", |c| {
        let op = Op::InstallLibrary { account: c.user.into(), language: language(c)?, name: required(c, "name")? };
        Ok(json!({ "job": started(c, op)?.id }))
    }),
    ("list_apps", list_apps),
    ("list_commits", |c| {
        let skip = if c.params.text("skip").is_some() { number(c, "skip")? } else { 0 };
        let skip = u32::try_from(skip).map_err(|_| Stop::Message("The “skip” parameter is too large.".into()))?;
        let text = |name: &str| optional(c, name).unwrap_or_default();
        history(c, Read::Commits { at: point(c), path: text("path"), find: text("find"), skip })
    }),
    ("list_jobs", list_jobs),
    ("list_libraries", |c| libraries(c, Op::Libraries { account: c.user.into(), language: language(c)? })),
    ("list_repository_folder", |c| {
        history(c, Read::Folder { at: point(c), path: optional(c, "path").unwrap_or_default() })
    }),
    ("remove_library", |c| {
        let op = Op::RemoveLibrary { account: c.user.into(), language: language(c)?, name: required(c, "name")? };
        Ok(json!({ "job": started(c, op)?.id }))
    }),
    ("restart_app", restart_app),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Apps(op))? {
        panelkeel_proto::Reply::Apps(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn started(c: &Ctx, op: Op) -> Result<JobInfo, Stop> {
    match call(c, op)? {
        Reply::Started(job) => Ok(job),
        _ => Err(unexpected()),
    }
}

fn required(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn optional(c: &Ctx, name: &str) -> Option<String> {
    c.params.text(name).map(Into::into)
}

/// A branch, a tag or a commit. Without one, what is checked out.
fn point(c: &Ctx) -> String {
    optional(c, "at").unwrap_or_default()
}

fn language(c: &Ctx) -> Result<Language, Stop> {
    match c.params.required("language")? {
        "perl" => Ok(Language::Perl),
        "php" => Ok(Language::Php),
        _ => Err("“language” must be perl or php.".into()),
    }
}

fn libraries(c: &Ctx, op: Op) -> Handled {
    let Reply::Libraries(all) = call(c, op)? else { return Err(unexpected()) };
    let row = |l: &Library| json!({ "name": l.name, "version": l.version, "about": l.about });
    Ok(all.iter().map(row).collect())
}

fn history(c: &Ctx, ask: Read) -> Handled {
    let op = Op::ReadRepository { account: c.user.into(), root: required(c, "repository_root")?, ask };
    let Reply::History(found) = call(c, op)? else { return Err(unexpected()) };
    let commit =
        |c: &Commit| json!({ "identifier": c.identifier, "author": c.author, "date": c.date, "message": c.message });
    Ok(match *found {
        History::Names { branches, tags } => json!({ "branches": branches, "tags": tags }),
        History::Commits { commits, more } => {
            json!({ "commits": commits.iter().map(commit).collect::<Vec<_>>(), "more": more as u8 })
        }
        History::Commit { commit: one, parents, changes, cut } => {
            json!({ "commit": commit(&one), "parents": parents, "changes": changes, "cut": cut as u8 })
        }
        History::Folder(all) => {
            let kind = |k| match k {
                EntryKind::Folder => "folder",
                EntryKind::File => "file",
                EntryKind::Link => "link",
                EntryKind::Module => "module",
            };
            all.iter().map(|e| json!({ "name": e.name, "kind": kind(e.kind), "size": e.size.unwrap_or(0) })).collect()
        }
        // What cannot be shown as text has none.
        History::File { size, text } => {
            json!({ "size": size, "is_text": text.is_some() as u8, "text": text.unwrap_or_default() })
        }
    })
}

fn number(c: &Ctx, name: &str) -> Result<u64, Stop> {
    c.params.required(name)?.parse().map_err(|_| Stop::Message(format!("The “{name}” parameter must be a number.")))
}

pub(crate) fn home(c: &Ctx) -> Result<String, Stop> {
    match c.call(panelkeel_proto::Op::Session(session::Op::Account { user: c.user.into() }))? {
        panelkeel_proto::Reply::Session(session::Reply::Account { info, .. }) => Ok(info.home),
        _ => Err(unexpected()),
    }
}

// ---- PassengerApps ----

fn apps(c: &Ctx) -> Result<Vec<AppInfo>, Stop> {
    match call(c, Op::Apps { account: c.user.into() })? {
        Reply::Apps(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn application(app: &App) -> Map<String, Value> {
    let environment: Map<String, Value> = app.environment.iter().map(|(n, v)| (n.clone(), json!(v.0))).collect();
    let mode = if app.production { "production" } else { "development" };
    // Whether numbers are texts is undocumented for these.
    let app = json!({
        "name": app.name, "domain": app.domain, "base_uri": app.base_uri, "path": app.path, "deployment_mode": mode,
        "enabled": app.enabled as u8, "envvars": environment,
    });
    app.as_object().cloned().unwrap_or_default()
}

fn list_applications(c: &Ctx) -> Handled {
    let all = apps(c)?.into_iter().map(|a| {
        let mut one = application(&a.app);
        // Documented: the command that installs what the app needs, or 0.
        let command = |has: bool, command: &str| match has {
            true => format!("cd {} && {command}", a.app.path),
            false => "0".into(),
        };
        let folder = a.folder.unwrap_or_default();
        let deps = json!({
            "gem": "0", "npm": command(folder.npm, "npm install"),
            "pip": command(folder.pip, "pip install -r requirements.txt"),
        });
        one.insert("deps".into(), deps);
        (a.app.name, Value::Object(one))
    });
    Ok(Value::Object(all.collect()))
}

/// The answer of a change: the app under its name.
fn changed(c: &Ctx, op: Op, name: &str) -> Handled {
    let Reply::Apps(all) = call(c, op)? else { return Err(unexpected()) };
    let app = all.iter().find(|a| a.app.name == name).ok_or_else(unexpected)?;
    Ok(json!({ name: application(&app.app) }))
}

fn production(c: &Ctx) -> Result<Option<bool>, Stop> {
    match c.params.text("deployment_mode") {
        None => Ok(None),
        Some("production") => Ok(Some(true)),
        Some("development") => Ok(Some(false)),
        Some(_) => Err("The “deployment_mode” parameter must be production or development.".into()),
    }
}

/// Names and values come as two lists. A value may be empty, so `Params::list` does not fit.
fn environment(c: &Ctx) -> Result<Environment, Stop> {
    let list = |key: &str| -> Vec<String> {
        let numbered = |k: &str| k.strip_prefix(key).is_some_and(|r| r.is_empty() || r.starts_with('-'));
        c.params.iter().filter(|(k, _)| numbered(k)).map(|(_, v)| v.into()).collect()
    };
    let (names, values) = (list("envvar_name"), list("envvar_value"));
    if names.len() != values.len() {
        return Err("Every “envvar_name” needs an “envvar_value”.".into());
    }
    Ok(names.into_iter().zip(values.into_iter().map(Secret)).collect())
}

fn register_application(c: &Ctx) -> Handled {
    let name = required(c, "name")?;
    let app = App {
        name: name.clone(),
        domain: required(c, "domain")?,
        base_uri: c.params.text("base_uri").unwrap_or("/").into(),
        path: required(c, "path")?,
        production: production(c)?.unwrap_or(true),
        enabled: c.params.flag("enabled")?.unwrap_or(true),
        environment: environment(c)?,
    };
    changed(c, Op::RegisterApp { account: c.user.into(), app }, &name)
}

fn edit_application(c: &Ctx) -> Handled {
    let name = required(c, "name")?;
    let new_name = optional(c, "new_name");
    // Undocumented what happens to variables that are not named: they stay.
    let change = Change {
        name: new_name.clone(),
        domain: optional(c, "domain"),
        path: optional(c, "path"),
        production: production(c)?,
        enabled: c.params.flag("enabled")?,
        clear_environment: c.params.flag("clear_envvars")?.unwrap_or(false),
        environment: environment(c)?,
    };
    let after = new_name.unwrap_or_else(|| name.clone());
    changed(c, Op::EditApp { account: c.user.into(), name, change }, &after)
}

fn turn(c: &Ctx, on: bool) -> Handled {
    let name = required(c, "name")?;
    let change = Change { enabled: Some(on), ..Change::default() };
    call(c, Op::EditApp { account: c.user.into(), name, change }).map(|_| Value::Null)
}

fn unregister_application(c: &Ctx) -> Handled {
    call(c, Op::UnregisterApp { account: c.user.into(), name: required(c, "name")? }).map(|_| Value::Null)
}

fn ensure_deps(c: &Ctx) -> Handled {
    let kind = match c.params.required("type")? {
        "npm" => Packages::Npm,
        "pip" => Packages::Pip,
        "gem" => return Err("This server does not run Ruby apps.".into()),
        _ => return Err("The “type” parameter must be npm or pip.".into()),
    };
    let job = started(c, Op::InstallPackages { account: c.user.into(), path: required(c, "app_path")?, kind })?;
    Ok(json!({ "task_id": job.id.to_string() }))
}

// ---- VersionControl ----

fn commit(commit: &Commit) -> Value {
    json!({
        "author": commit.author, "date": commit.date, "identifier": commit.identifier, "message": commit.message,
    })
}

fn task(c: &str, job: &JobInfo) -> Value {
    json!({
        // Documented for making and deploying only.
        "action": match job.kind {
            JobKind::CreateRepository => "create",
            JobKind::Deploy => "deploy",
            _ => "update",
        },
        "args": { "log_file": format!("{c}/{}", job.log), "repository_root": job.target },
        "id": job.id.to_string(), "subsystem": "VersionControl",
    })
}

struct Server {
    home: String,
    host: String,
}

fn server(c: &Ctx) -> Result<Server, Stop> {
    let panelkeel_proto::Reply::ServerInfo { hostname, .. } = c.call(panelkeel_proto::Op::ServerInfo)? else {
        return Err(unexpected());
    };
    Ok(Server { home: home(c)?, host: hostname })
}

fn repository(c: &Ctx, server: &Server, r: &Repository) -> Map<String, Value> {
    let mut one = Map::new();
    let state = r.state.clone().unwrap_or_default();
    // Undocumented without shell access, which Git needs: no address.
    let address = format!("ssh://{}@{}{}", c.user, server.host, r.root);
    let urls: Vec<String> = r.shell.then_some(address).into_iter().collect();
    one.insert("name".into(), json!(r.name));
    one.insert("repository_root".into(), json!(r.root));
    one.insert("type".into(), json!("git"));
    one.insert("branch".into(), json!(state.branch));
    one.insert("available_branches".into(), json!(state.branches));
    one.insert("clone_urls".into(), json!({ "read_only": [], "read_write": urls }));
    one.insert("last_update".into(), json!(state.head.as_ref().map(commit)));
    one.insert("deployable".into(), json!(state.deployable as u8));
    let deployed =
        r.last_deployment.as_ref().map(|(at, c)| json!({ "deployment_date": at, "repository_state": commit(c) }));
    one.insert("last_deployment".into(), json!(deployed));
    if let Some(s) = &r.source {
        one.insert("source_repository".into(), json!({ "remote_name": s.remote_name, "url": s.url }));
    }
    if !r.tasks.is_empty() {
        one.insert("tasks".into(), r.tasks.iter().map(|j| task(&server.home, j)).collect());
    }
    one
}

fn repositories(c: &Ctx) -> Result<Vec<Repository>, Stop> {
    match call(c, Op::Repositories { account: c.user.into() })? {
        Reply::Repositories(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn one_repository(c: &Ctx, root: &str) -> Result<Map<String, Value>, Stop> {
    let server = server(c)?;
    // Relative names are completed by the broker.
    let root = if root.starts_with('/') {
        root.trim_end_matches('/').into()
    } else {
        format!("{}/{}", server.home, root.trim_matches('/'))
    };
    let all = repositories(c)?;
    let found = all.iter().find(|r| r.root == root).ok_or_else(unexpected)?;
    Ok(repository(c, &server, found))
}

fn source_parameter(c: &Ctx) -> Result<Option<Map<String, Value>>, Stop> {
    let Some(text) = c.params.text("source_repository") else { return Ok(None) };
    let known =
        |m: &Map<String, Value>| m.iter().all(|(k, v)| ["remote_name", "url"].contains(&k.as_str()) && v.is_string());
    match serde_json::from_str(text) {
        Ok(Value::Object(m)) if known(&m) => Ok(Some(m)),
        _ => {
            Err("The “source_repository” parameter must be a JSON object with the texts “remote_name” and “url”."
                .into())
        }
    }
}

fn create_repository(c: &Ctx) -> Handled {
    let (root, name) = (required(c, "repository_root")?, required(c, "name")?);
    if c.params.required("type")? != "git" {
        return Err("The “type” parameter must be git.".into());
    }
    let source = source_parameter(c)?.map(|m| {
        let text = |name: &str, default: &str| m.get(name).and_then(Value::as_str).unwrap_or(default).to_owned();
        // The name that Git itself uses.
        Source { remote_name: text("remote_name", "origin"), url: text("url", "") }
    });
    started(c, Op::CreateRepository { account: c.user.into(), root: root.clone(), name, source })?;
    let mut one = one_repository(c, &root)?;
    // Documented as always null here.
    one.insert("last_update".into(), Value::Null);
    one.remove("deployable");
    one.remove("last_deployment");
    Ok(Value::Object(one))
}

fn retrieve_repositories(c: &Ctx) -> Handled {
    let fields: Option<Vec<&str>> = c.params.text("fields").map(|f| f.split(',').map(str::trim).collect());
    let server = server(c)?;
    let all = repositories(c)?.into_iter().map(|r| {
        let mut one = repository(c, &server, &r);
        if let Some(fields) = &fields {
            // Undocumented for other names: `*` is everything, and unknown ones are left out.
            one.retain(|k, _| fields.contains(&"*") || fields.contains(&k.as_str()));
        }
        Value::Object(one)
    });
    Ok(all.collect())
}

fn update_repository(c: &Ctx) -> Handled {
    let root = required(c, "repository_root")?;
    let source = source_parameter(c)?;
    if source.as_ref().is_some_and(|m| m.contains_key("url")) {
        return Err("The address of the source cannot be changed. Remove the repository and add it again.".into());
    }
    let source_name = source.and_then(|m| Some(m.get("remote_name")?.as_str()?.to_owned()));
    call(
        c,
        Op::UpdateRepository {
            account: c.user.into(),
            root: root.clone(),
            name: optional(c, "name"),
            branch: optional(c, "branch"),
            source_name,
        },
    )?;
    // Fetching can take minutes, so it goes on, and `tasks` shows it.
    one_repository(c, &root).map(Value::Object)
}

fn delete_repository(c: &Ctx) -> Handled {
    call(c, Op::ForgetRepository { account: c.user.into(), root: required(c, "repository_root")? }).map(|_| Value::Null)
}

// ---- VersionControlDeployment ----

fn time(at: f64) -> String {
    format!("{at:.4}")
}

fn create_deployment(c: &Ctx) -> Handled {
    let job = started(c, Op::Deploy { account: c.user.into(), root: required(c, "repository_root")? })?;
    let id = job.id.to_string();
    Ok(json!({
        "deploy_id": id, "task_id": id, "repository_root": job.target, "timestamps": { "queued": time(job.queued) },
        "log_path": format!("{}/{}", home(c)?, job.log),
    }))
}

fn retrieve_deployments(c: &Ctx) -> Handled {
    let Reply::Deployments(all) = call(c, Op::Deployments { account: c.user.into() })? else {
        return Err(unexpected());
    };
    let home = home(c)?;
    let one = |d: panelkeel_proto::apps::Deployment| {
        let mut times = Map::new();
        times.insert("queued".into(), json!(time(d.job.queued)));
        if let Some(at) = d.job.active {
            times.insert("active".into(), json!(time(at)));
        }
        if let (Some(at), Some(how)) = (d.job.ended, d.job.outcome) {
            let name = match how {
                End::Succeeded => "succeeded",
                End::Failed => "failed",
                End::Canceled => "canceled",
            };
            times.insert(name.into(), json!(time(at)));
        }
        // Known when it has ended well.
        let state = d.commit.as_ref().map(|c| {
            let mut state = commit(c);
            state["branch"] = json!(d.branch);
            state
        });
        json!({
            "deploy_id": d.job.id, "task_id": d.job.id.to_string(), "repository_root": d.root,
            "log_path": format!("{home}/{}", d.job.log), "repository_state": state, "timestamps": times,
        })
    };
    Ok(all.into_iter().map(one).collect())
}

fn delete_deployment(c: &Ctx) -> Handled {
    let id = number(c, "deploy_id")?;
    call(c, Op::CancelJob { account: c.user.into(), id }).map(|_| Value::Null)
}

// ---- UserTasks ----

fn jobs(c: &Ctx) -> Result<Vec<JobInfo>, Stop> {
    match call(c, Op::Jobs { account: c.user.into() })? {
        Reply::Jobs(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// Only what is waiting or running, and only for repositories, as documented.
fn retrieve_tasks(c: &Ctx) -> Handled {
    let git = |j: &JobInfo| {
        j.ended.is_none() && matches!(j.kind, JobKind::CreateRepository | JobKind::UpdateRepository | JobKind::Deploy)
    };
    let one = |j: JobInfo| {
        let mut task = task("", &j);
        task["args"] = json!({ "repository_root": j.target });
        task
    };
    Ok(jobs(c)?.into_iter().filter(git).map(one).collect())
}

fn delete_task(c: &Ctx) -> Handled {
    call(c, Op::CancelJob { account: c.user.into(), id: number(c, "id")? }).map(|_| Value::Null)
}

// ---- PanelKeelWordPress ----

pub(crate) fn site(s: &Site) -> Value {
    let scheme = if s.secure { "https" } else { "http" };
    json!({
        "id": s.id, "domain": s.domain, "folder": s.folder, "path": s.path,
        "address": format!("{scheme}://{}/{}", s.domain, s.folder).trim_end_matches('/'),
        "version": s.version, "installing": s.version.is_empty() as u8, "database": s.database, "copy_of": s.copy_of,
        "created": s.made_at,
    })
}

pub(crate) fn all_sites(c: &Ctx) -> Result<Vec<Site>, Stop> {
    match call(c, Op::Sites { account: c.user.into() })? {
        Reply::Sites(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

pub(crate) fn begin(c: &Ctx, op: Op) -> Result<(), Stop> {
    started(c, op).map(|_| ())
}

fn site_list(c: &Ctx, op: Op) -> Handled {
    match call(c, op)? {
        Reply::Sites(all) => Ok(all.iter().map(site).collect()),
        _ => Err(unexpected()),
    }
}

fn job(home: &str, j: &JobInfo) -> Value {
    json!({
        "id": j.id,
        "kind": match j.kind {
            JobKind::InstallSite => "install_site",
            JobKind::UpdateSite => "update_site",
            JobKind::CopySite => "copy_site",
            JobKind::RemoveSite => "remove_site",
            JobKind::CreateRepository => "create_repository",
            JobKind::UpdateRepository => "update_repository",
            JobKind::Deploy => "deploy",
            JobKind::InstallPackages => "install_packages",
            JobKind::InstallLibrary => "install_library",
            JobKind::RemoveLibrary => "remove_library",
            JobKind::WebApp => "web_app",
        },
        "target": j.target,
        "state": match j.outcome {
            None if j.active.is_none() => "waiting",
            None => "running",
            Some(End::Succeeded) => "succeeded",
            Some(End::Failed) => "failed",
            Some(End::Canceled) => "canceled",
        },
        "message": j.message, "queued": j.queued, "started": j.active, "ended": j.ended,
        "log": format!("{home}/{}", j.log),
    })
}

fn background(c: &Ctx, op: Op) -> Handled {
    let started = started(c, op)?;
    Ok(job(&home(c)?, &started))
}

fn install_site(c: &Ctx) -> Handled {
    background(
        c,
        Op::InstallSite {
            account: c.user.into(),
            domain: required(c, "domain")?,
            folder: optional(c, "folder").unwrap_or_default(),
            title: required(c, "title")?,
            user: required(c, "user")?,
            password: Secret(required(c, "password")?),
            email: required(c, "email")?,
            language: optional(c, "language").unwrap_or_default(),
            secure: c.params.flag("https")?,
        },
    )
}

fn copy_site(c: &Ctx) -> Handled {
    background(
        c,
        Op::CopySite {
            account: c.user.into(),
            id: number(c, "id")?,
            domain: required(c, "domain")?,
            folder: optional(c, "folder").unwrap_or_default(),
            secure: c.params.flag("https")?,
        },
    )
}

fn update_site(c: &Ctx) -> Handled {
    let wanted = |name: &str| c.params.flag(name).map(|v| v.unwrap_or(false));
    let what = Updates { core: wanted("core")?, plugins: wanted("plugins")?, themes: wanted("themes")? };
    background(c, Op::UpdateSite { account: c.user.into(), id: number(c, "id")?, what })
}

/// Deletes the files and the database. With `keep`, the panel only forgets the site.
fn remove_site(c: &Ctx) -> Handled {
    let keep = c.params.flag("keep")?.unwrap_or(false);
    match call(c, Op::RemoveSite { account: c.user.into(), id: number(c, "id")?, keep })? {
        Reply::Started(j) => Ok(job(&home(c)?, &j)),
        Reply::Done => Ok(Value::Null),
        _ => Err(unexpected()),
    }
}

fn get_site(c: &Ctx) -> Handled {
    let reply = call(c, Op::InspectSite { account: c.user.into(), id: number(c, "id")? })?;
    let Reply::Inspected(found) = reply else { return Err(unexpected()) };
    let (stored, d) = *found;
    let list = |all: &[Extension]| -> Value {
        let one = |e: &Extension| json!({ "name": e.name, "version": e.version, "active": e.active as u8, "update": e.update });
        all.iter().map(one).collect()
    };
    let mut one = site(&stored);
    one["title"] = json!(d.title);
    one["own_address"] = json!(d.address);
    one["update"] = json!(d.update);
    one["update_checked"] = json!(d.checked as u8);
    one["plugins"] = list(&d.plugins);
    one["themes"] = list(&d.themes);
    one["administrators"] = json!(d.administrators);
    one["hidden_from_search"] = json!(d.hidden as u8);
    Ok(one)
}

fn create_sign_in_address(c: &Ctx) -> Handled {
    let op = Op::SignInToSite { account: c.user.into(), id: number(c, "id")?, user: optional(c, "user") };
    match call(c, op)? {
        Reply::Address(a) => Ok(json!({ "url": a.0 })),
        _ => Err(unexpected()),
    }
}

// ---- PanelKeelApps ----

fn list_apps(c: &Ctx) -> Handled {
    let home = home(c)?;
    let one = |a: AppInfo| {
        let folder = a.folder.unwrap_or_default();
        let (status, problem) = match a.status {
            AppStatus::Unknown => ("unknown", String::new()),
            AppStatus::Off => ("off", String::new()),
            AppStatus::Starting => ("starting", String::new()),
            AppStatus::Running => ("running", String::new()),
            AppStatus::Failed(why) => ("failed", why),
        };
        json!({
            "name": a.app.name, "status": status, "problem": problem, "runtime": folder.runtime,
            "has_package_json": folder.npm as u8, "has_requirements_txt": folder.pip as u8,
            "log": format!("{home}/{}", a.log),
        })
    };
    Ok(apps(c)?.into_iter().map(one).collect())
}

fn restart_app(c: &Ctx) -> Handled {
    call(c, Op::RestartApp { account: c.user.into(), name: required(c, "name")? }).map(|_| Value::Null)
}

fn text(c: &Ctx, op: Op) -> Handled {
    match call(c, op)? {
        Reply::Text(text) => Ok(json!({ "text": text })),
        _ => Err(unexpected()),
    }
}

fn get_app_log(c: &Ctx) -> Handled {
    text(c, Op::AppLog { account: c.user.into(), name: required(c, "name")? })
}

fn list_jobs(c: &Ctx) -> Handled {
    let home = home(c)?;
    Ok(jobs(c)?.iter().map(|j| job(&home, j)).collect())
}

fn get_job_log(c: &Ctx) -> Handled {
    text(c, Op::JobLog { account: c.user.into(), id: number(c, "id")? })
}

fn cancel_job(c: &Ctx) -> Handled {
    call(c, Op::CancelJob { account: c.user.into(), id: number(c, "id")? }).map(|_| Value::Null)
}
