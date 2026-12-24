//! WordPress, repositories and apps, against the published shapes and our own.

use panelkeel_proto::apps::{Ask, Job};
use panelkeel_testing::Client;
use panelkeel_testing::FakeRunner;
use serde_json::{Value, json};
use std::sync::Arc;

/// Documented as null in prose, though the type says object.
const NULL: &[&str] = &[
    "PassengerApps/disable_application",
    "PassengerApps/enable_application",
    "PassengerApps/unregister_application",
    "UserTasks/delete",
    "VersionControl/delete",
    "VersionControlDeployment/delete",
];

const HISTORY: &[&str] = &[
    "PanelKeelApps/get_commit",
    "PanelKeelApps/get_repository_file",
    "PanelKeelApps/get_repository_names",
    "PanelKeelApps/list_commits",
    "PanelKeelApps/list_repository_folder",
];
const LIBRARIES: &[&str] = &[
    "PanelKeelApps/find_libraries",
    "PanelKeelApps/install_library",
    "PanelKeelApps/list_libraries",
    "PanelKeelApps/remove_library",
];

fn client() -> (Client, Arc<FakeRunner>) {
    let mut c = Client::new();
    for name in NULL {
        c.accept(name, ": null is not object");
    }
    c.accept("PassengerApps/ensure_deps", ".sse_url: missing");
    for f in ["VersionControl/create", "VersionControl/retrieve", "VersionControl/update"] {
        // No address for events exists here. Nothing is known of a repository that is being made,
        // and only a cloned one has a source.
        for at in [".tasks", ".source_repository: missing", ".branch: null", ".available_branches: should be a list"] {
            c.accept(f, at);
        }
        c.accept(f, ".last_deployment: should be an object");
        c.accept(f, ".last_update: ");
    }
    // `VersionControl` documents deploying as a task too.
    c.accept("UserTasks/retrieve", ".action: \"deploy\"");
    for f in ["VersionControlDeployment/create", "VersionControlDeployment/retrieve"] {
        c.accept(f, ".sse_url: missing");
        // Each deployment has only the times that it reached.
        c.accept(f, ".timestamps.");
        c.accept(f, ".repository_state: should be an object");
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut runner = None;
    c.system(|s| {
        runner = Some(s.apps.0.clone());
        s.domains.folders.extend(["shop", "api"].map(|f| format!("/home/alice/{f}")));
    });
    (c, runner.unwrap())
}

fn jobs(r: &FakeRunner) -> Vec<Job> {
    let asked = r.asked.lock().unwrap();
    let job = |a: &Ask| match a {
        Ask::Start { job, .. } | Ask::Run { job, .. } => Some(job.clone()),
        _ => None,
    };
    asked.iter().filter_map(job).collect()
}

const SITE: &[(&str, &str)] = &[
    ("domain", "alice.example"),
    ("title", "It's"),
    ("user", "admin"),
    ("password", "long-enough-1"),
    ("email", "a@alice.example"),
];

#[test]
fn wordpress() {
    let (mut c, r) = client();
    let c = &mut c;
    *r.busy.lock().unwrap() = true;
    let job = c.uapi_good("alice", "PanelKeelWordPress/install_site", SITE);
    assert_eq!((&job["kind"], &job["state"]), (&json!("install_site"), &json!("waiting")));
    let sites = c.uapi_good("alice", "PanelKeelWordPress/list_sites", &[]);
    assert_eq!((&sites[0]["installing"], &sites[0]["address"]), (&json!(1), &json!("http://alice.example")));
    let id = sites[0]["id"].to_string();
    let one = [("id", id.as_str())];
    assert!(c.uapi_bad("alice", "PanelKeelWordPress/get_site", &one).contains("at the moment"));
    assert!(c.uapi_bad("alice", "PanelKeelWordPress/install_site", SITE).contains("already"));
    *r.busy.lock().unwrap() = false;

    let site = c.uapi_good("alice", "PanelKeelWordPress/get_site", &one);
    assert_eq!((&site["installing"], &site["version"], &site["update"]), (&json!(0), &json!("6.9"), &json!("7.0")));
    let url = c.uapi_good("alice", "PanelKeelWordPress/create_sign_in_address", &one);
    assert!(url["url"].as_str().unwrap().starts_with("https://alice.example/panelkeel-sign-in-"));
    // Another account has no such site, and learns nothing about it.
    for f in ["get_site", "create_sign_in_address", "remove_site"] {
        assert_eq!(c.uapi_bad("bob", &format!("PanelKeelWordPress/{f}"), &one), "The account has no such WordPress.");
    }
    c.uapi_bad("alice", "PanelKeelWordPress/update_site", &one);
    c.uapi_good("alice", "PanelKeelWordPress/update_site", &[one[0], ("core", "1"), ("plugins", "1")]);

    let copy = |folder| [one[0], ("domain", "alice.example"), ("folder", folder)];
    c.uapi_bad("alice", "PanelKeelWordPress/copy_site", &copy(""));
    c.uapi_bad("alice", "PanelKeelWordPress/copy_site", &copy("../x"));
    c.uapi_good("alice", "PanelKeelWordPress/copy_site", &copy("test"));
    let sites = c.uapi_good("alice", "PanelKeelWordPress/list_sites", &[]);
    assert_eq!(
        (&sites[1]["path"], sites[1]["copy_of"].to_string()),
        (&json!("/home/alice/public_html/test"), id.clone())
    );
    let databases = c.uapi_good("alice", "Mysql/list_databases", &[]);
    assert_eq!(databases.as_array().unwrap().len(), 2);

    let found = c.uapi_good("alice", "PanelKeelWordPress/find_sites", &[]);
    assert_eq!((&found[2]["path"], &found[2]["database"]), (&json!("/home/alice/public_html/old"), &Value::Null));

    let second = sites[1]["id"].to_string();
    c.uapi_good("alice", "PanelKeelWordPress/remove_site", &[("id", &second)]);
    c.uapi("alice", "PanelKeelWordPress/remove_site", &[one[0], ("keep", "1")]);
    let left = c.uapi_good("alice", "PanelKeelWordPress/list_sites", &[]);
    assert_eq!(left.as_array().unwrap().len(), 1, "only the one that was found");
    // The kept site keeps its database.
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]).as_array().unwrap().len(), 1);
    let text = format!("{:?}", jobs(&r));
    assert!(!text.contains("long-enough-1"), "passwords cannot be printed");
    c.assert_all_checked([
        "PanelKeelWordPress/copy_site",
        "PanelKeelWordPress/create_sign_in_address",
        "PanelKeelWordPress/find_sites",
        "PanelKeelWordPress/get_site",
        "PanelKeelWordPress/install_site",
        "PanelKeelWordPress/list_sites",
        "PanelKeelWordPress/remove_site",
        "PanelKeelWordPress/update_site",
    ]);
}

#[test]
fn a_failed_installation_leaves_nothing() {
    let (mut c, r) = client();
    *r.fail.lock().unwrap() = Some("No room.\n".into());
    c.uapi_good("alice", "PanelKeelWordPress/install_site", SITE);
    let jobs = c.uapi_good("alice", "PanelKeelApps/list_jobs", &[]);
    assert_eq!((&jobs[0]["state"], &jobs[0]["message"]), (&json!("failed"), &json!("No room.")));
    assert_eq!(c.uapi_good("alice", "PanelKeelWordPress/list_sites", &[]), json!([]));
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]), json!([]));
    assert_eq!(c.uapi_good("alice", "Mysql/list_users", &[]), json!([]));
    // The same without the service.
    *r.gone.lock().unwrap() = true;
    assert_eq!(c.uapi_bad("alice", "PanelKeelWordPress/install_site", SITE), "This server is not set up for apps.");
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]), json!([]));
    for (name, value) in
        [("domain", "bob.example"), ("user", "a'b"), ("password", "x"), ("email", ""), ("title", "a\nb")]
    {
        let mut wrong: Vec<_> = SITE.to_vec();
        wrong.retain(|p| p.0 != name);
        wrong.push((name, value));
        c.uapi_bad("alice", "PanelKeelWordPress/install_site", &wrong);
    }
}

#[test]
fn libraries() {
    let (mut c, r) = client();
    let c = &mut c;
    for language in ["perl", "php"] {
        let language = ("language", language);
        c.uapi_good("alice", "PanelKeelApps/list_libraries", &[language]);
        c.uapi_good("alice", "PanelKeelApps/find_libraries", &[language, ("text", "Mail")]);
        c.uapi_good("alice", "PanelKeelApps/install_library", &[language, ("name", "Mail")]);
        c.uapi_good("alice", "PanelKeelApps/remove_library", &[language, ("name", "Mail")]);
        for bad in ["", "--help", "a b", "https://x.example/y.tar.gz", "../x", "/etc/passwd", ".", "A::", "x/y"] {
            c.uapi_bad("alice", "PanelKeelApps/install_library", &[language, ("name", bad)]);
        }
        for bad in ["x", "--help", "a b"] {
            c.uapi_bad("alice", "PanelKeelApps/find_libraries", &[language, ("text", bad)]);
        }
    }
    c.uapi_bad("alice", "PanelKeelApps/list_libraries", &[("language", "ruby")]);
    c.uapi_bad("alice", "PanelKeelApps/install_library", &[("language", "php"), ("name", "A::B")]);
    let last = c.uapi_good("alice", "PanelKeelApps/list_jobs", &[])[0].clone();
    assert_eq!((&last["kind"], &last["target"]), (&json!("remove_library"), &json!("Mail")));
    assert!(jobs(&r).iter().any(|j| matches!(j, Job::ChangeLibrary { remove: true, .. })));
    c.assert_all_checked(LIBRARIES.iter().copied());
}

#[test]
fn repositories() {
    let (mut c, r) = client();
    let c = &mut c;
    let source = r#"{"remote_name":"origin","url":"https://git.example/x.git"}"#;
    let new =
        [("repository_root", "/home/alice/code"), ("name", "Code"), ("type", "git"), ("source_repository", source)];
    *r.busy.lock().unwrap() = true;
    let one = c.uapi_good("alice", "VersionControl/create", &new);
    assert_eq!(one["tasks"][0]["action"], "create");
    let tasks = c.uapi_good("alice", "UserTasks/retrieve", &[]);
    assert_eq!(tasks[0]["args"], json!({ "repository_root": "/home/alice/code" }));
    *r.busy.lock().unwrap() = false;
    let all = c.uapi_good("alice", "VersionControl/retrieve", &[]);
    assert_eq!((&all[0]["branch"], &all[0]["deployable"]), (&json!("main"), &json!(1)));
    assert!(all[0].get("tasks").is_none());
    let few = c.uapi("alice", "VersionControl/retrieve", &[("fields", "name,repository_root")]);
    assert_eq!(few["data"][0], json!({ "name": "Code", "repository_root": "/home/alice/code" }));

    let root = new[0];
    c.uapi_good("alice", "PanelKeelApps/get_repository_names", &[root]);
    let log = [root, ("at", "v1"), ("path", "a b"), ("find", "fix"), ("skip", "50")];
    assert_eq!(c.uapi_good("alice", "PanelKeelApps/list_commits", &log)["more"], 1);
    c.uapi_good("alice", "PanelKeelApps/list_commits", &[root]);
    c.uapi_good("alice", "PanelKeelApps/get_commit", &[root, ("at", "main")]);
    c.uapi_good("alice", "PanelKeelApps/list_repository_folder", &[root]);
    c.uapi_good("alice", "PanelKeelApps/get_repository_file", &[root, ("path", "x")]);
    for bad in ["--output=/tmp/x", "a b", "a\nb"] {
        c.uapi_bad("alice", "PanelKeelApps/get_commit", &[root, ("at", bad)]);
    }
    c.uapi_bad("alice", "PanelKeelApps/list_commits", &[root, ("skip", "-1")]);
    c.assert_all_checked(HISTORY.iter().copied());
    c.uapi_bad("alice", "PanelKeelApps/get_commit", &[("repository_root", "/home/alice/other"), ("at", "main")]);
    c.uapi_bad("bob", "PanelKeelApps/get_commit", &[root, ("at", "main")]);
    c.uapi_good("alice", "VersionControl/update", &[root, ("name", "New"), ("branch", "main")]);
    c.uapi_bad("alice", "VersionControl/update", &[root, ("branch", "--upload-pack=x")]);
    c.uapi_bad("alice", "VersionControl/update", &[root, ("source_repository", source)]);
    let renamed = [root, ("source_repository", r#"{"remote_name":"up"}"#)];
    c.uapi_good("alice", "VersionControl/update", &renamed);
    let all = c.uapi_good("alice", "VersionControl/retrieve", &[]);
    assert_eq!((&all[0]["source_repository"]["remote_name"], &all[0]["name"]), (&json!("up"), &json!("New")));

    let made = c.uapi_good("alice", "VersionControlDeployment/create", &[root]);
    let list = c.uapi_good("alice", "VersionControlDeployment/retrieve", &[]);
    assert_eq!(list[0]["repository_state"]["branch"], "main");
    assert!(list[0]["timestamps"].get("succeeded").is_some());
    let all = c.uapi_good("alice", "VersionControl/retrieve", &[]);
    assert_eq!(all[0]["last_deployment"]["deployment_date"], 1_700_000_002);
    let id = made["deploy_id"].as_str().unwrap().to_owned();
    c.uapi_bad("bob", "VersionControlDeployment/delete", &[("deploy_id", &id)]);
    c.uapi_good("alice", "VersionControlDeployment/delete", &[("deploy_id", &id)]);
    assert_eq!(c.uapi_good("alice", "VersionControlDeployment/retrieve", &[]), json!([]));

    *r.busy.lock().unwrap() = true;
    c.uapi_good("alice", "VersionControlDeployment/create", &[root]);
    assert!(c.uapi_bad("alice", "VersionControl/delete", &[root]).contains("at the moment"));
    let tasks = c.uapi_good("alice", "UserTasks/retrieve", &[]);
    c.uapi_good("alice", "UserTasks/delete", &[("id", tasks[0]["id"].as_str().unwrap())]);
    let list = c.uapi_good("alice", "VersionControlDeployment/retrieve", &[]);
    assert!(list[0]["timestamps"].get("canceled").is_some());
    c.uapi_bad("bob", "VersionControl/delete", &[root]);
    c.uapi_good("alice", "VersionControl/delete", &[root]);

    for bad in ["/home/bob/x", "/etc/x", "../x", "a/../../bob", ".ssh", "mail/x", "a b", "x;y", ""] {
        c.uapi_bad("alice", "VersionControl/create", &[("repository_root", bad), new[1], new[2]]);
    }
    for bad in [
        "/etc",
        "file:///etc",
        "ext::sh -c id",
        "--upload-pack=x",
        "https://u:secret@git.example/x",
        "https://token@git.example/x",
        "ssh://-oProxyCommand=x/y",
        "-x@host:path",
    ] {
        let source = json!({ "remote_name": "origin", "url": bad }).to_string();
        let answer =
            c.uapi_bad("alice", "VersionControl/create", &[root, new[1], new[2], ("source_repository", &source)]);
        assert!(!answer.contains("secret"));
    }
}

#[test]
fn apps() {
    let (mut c, r) = client();
    let c = &mut c;
    let new = [("name", "Shop"), ("domain", "alice.example"), ("path", "shop"), ("base_uri", "/shop")];
    let more =
        [("envvar_name-1", "KEY"), ("envvar_value-1", "s3cret"), ("envvar_name-2", "EMPTY"), ("envvar_value-2", "")];
    let app = c.uapi_good("alice", "PassengerApps/register_application", &[new, more].concat());
    assert_eq!(app["Shop"]["path"], "/home/alice/shop");
    assert_eq!(app["Shop"]["envvars"], json!({ "KEY": "s3cret", "EMPTY": "" }));
    c.system(|s| {
        let site = &s.sites["alice"].websites[0];
        assert_eq!(site.apps[0].base_uri, "/shop");
    });
    let running = |r: &FakeRunner| {
        let asked = r.asked.lock().unwrap();
        let last = asked.iter().rev().find_map(|a| if let Ask::Apps(s) = a { Some(s.len()) } else { None });
        last.unwrap_or(0)
    };
    assert_eq!(running(&r), 1);
    let all = c.uapi_good("alice", "PassengerApps/list_applications", &[]);
    assert_eq!(all["Shop"]["deps"]["npm"], "cd /home/alice/shop && npm install");
    assert_eq!(c.uapi_good("alice", "PanelKeelApps/list_apps", &[])[0]["status"], "running");

    // The same name, the same address, a missing folder, foreign and strange values.
    let mut wrong = |name: &str, value: &str| {
        let mut p: Vec<_> = vec![("name", "Other"), ("domain", "alice.example"), ("path", "api"), ("base_uri", "/api")];
        p.retain(|(n, _)| *n != name);
        p.push((name, value));
        c.uapi_bad("alice", "PassengerApps/register_application", &p);
    };
    wrong("name", "Shop");
    wrong("name", "a/b");
    wrong("base_uri", "/shop/");
    wrong("base_uri", "/a\"b");
    wrong("path", "nothing");
    wrong("path", "/home/bob/x");
    wrong("domain", "bob.example");
    wrong("deployment_mode", "test");
    wrong("envvar_name", "ONLY_A_NAME");

    let name = [("name", "Shop")];
    let edit = [name[0], ("envvar_name", "B"), ("envvar_value", "2"), ("deployment_mode", "development")];
    let app = c.uapi_good("alice", "PassengerApps/edit_application", &edit);
    assert_eq!(app["Shop"]["envvars"], json!({ "KEY": "s3cret", "EMPTY": "", "B": "2" }));
    let edit = [name[0], ("clear_envvars", "1"), ("new_name", "New")];
    assert_eq!(c.uapi_good("alice", "PassengerApps/edit_application", &edit)["New"]["envvars"], json!({}));
    let name = [("name", "New")];
    c.uapi_bad("bob", "PanelKeelApps/get_app_log", &name);
    assert_eq!(c.uapi_good("alice", "PanelKeelApps/get_app_log", &name)["text"], "the end of logs/New.log\n");
    c.uapi_good("alice", "PanelKeelApps/restart_app", &name);
    let task = c.uapi_good("alice", "PassengerApps/ensure_deps", &[("app_path", "shop"), ("type", "npm")]);
    c.uapi_bad("alice", "PassengerApps/ensure_deps", &[("app_path", "shop"), ("type", "gem")]);
    let id = [("id", task["task_id"].as_str().unwrap())];
    c.uapi_good("alice", "PanelKeelApps/list_jobs", &[]);
    c.uapi_good("alice", "PanelKeelApps/get_job_log", &id);
    c.uapi_bad("bob", "PanelKeelApps/get_job_log", &id);
    c.uapi_good("alice", "PanelKeelApps/cancel_job", &id);

    c.uapi_good("alice", "PassengerApps/disable_application", &name);
    assert_eq!(running(&r), 0);
    c.uapi_bad("alice", "PanelKeelApps/restart_app", &name);
    c.uapi_good("alice", "PassengerApps/enable_application", &name);
    c.good("suspendacct", &[("user", "alice")]);
    assert_eq!(running(&r), 0);
    assert!(matches!(
        r.asked.lock().unwrap().iter().rev().find(|a| !matches!(a, Ask::Apps(_))),
        Some(Ask::Stop { .. })
    ));
    assert_eq!(c.uapi_bad("alice", "PanelKeelApps/get_app_log", &name), "The account is suspended.");
    c.good("unsuspendacct", &[("user", "alice")]);
    assert_eq!(running(&r), 1);
    // A restarted service has no apps, so it gets them again.
    *r.instance.lock().unwrap() = "second".into();
    let before = r.asked.lock().unwrap().len();
    c.uapi_good("alice", "PanelKeelApps/list_apps", &[]);
    assert!(r.asked.lock().unwrap()[before..].iter().any(|a| matches!(a, Ask::Apps(s) if s.len() == 1)));

    c.uapi_good("alice", "PassengerApps/unregister_application", &name);
    assert_eq!(running(&r), 0);
    let left = c.uapi_good("alice", "PassengerApps/register_application", &new);
    assert!(left["Shop"].is_object());
    c.good("removeacct", &[("user", "alice")]);
    assert_eq!(running(&r), 0);
    let all: Vec<String> = panelkeel_uapi::functions()
        .filter(|f| f.starts_with("PassengerApps") || f.starts_with("PanelKeelApps"))
        .filter(|f| !HISTORY.contains(&f.as_str()) && !LIBRARIES.contains(&f.as_str()))
        .collect();
    c.assert_all_checked(all.iter().map(String::as_str));
}
