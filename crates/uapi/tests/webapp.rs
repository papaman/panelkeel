//! Web applications, against the published shapes.

use panelkeel_proto::apps::{AppStatus, Ask, Job};
use panelkeel_proto::webapps::{self, DeployError, EnvStatus, Found, NeedsVersion, Report};
use panelkeel_testing::{Client, FakeRunner};
use serde_json::{Value, json};
use std::sync::Arc;

const NODE: &str = "WebApp/";

fn client() -> (Client, Arc<FakeRunner>) {
    let mut c = Client::new();
    for f in ["list", "configure", "stage", "stage [post]", "diagnose"] {
        let f = format!("{NODE}{f}");
        // The prose says that these are null when there is nothing to tell.
        for at in [
            "auto_recovery: null",
            "build_command: null",
            "container_name: null",
            ".db: should be an object",
            "deployname: null",
            "framework: null",
            ".health: should be an object",
            "healthy_at: null",
            "last_deploy: should be an object",
            ".memory: should be an object",
            ".mode: null",
            "runtime_range: null",
            "startup_command: null",
            ".branch: null",
            ".url: null",
            ".ssh_key_name: null",
            "output_dir: null",
            // In the source's look and after a new `appdir` only.
            ".confidence: missing",
            ".defaults: missing",
            ".restarts: missing",
        ] {
            c.accept(&f, at);
        }
    }
    // Documented in the prose as absent for success, and in part for each failure.
    for at in ["error_category", "error_detail", "error_phase", "error_reason", "runtime_requirement", "package"] {
        c.accept("WebApp/list", &format!("{at}: missing"));
        // Listed for `list` only, and they are as useful here.
        c.accept("WebApp/configure", &format!("{at}: not documented"));
    }
    // “A tier that could not be read is null.” Files have no program, and nothing here has a container.
    for tier in
        ["container", "loopback", "memory", "probe", "proxy", "public", "unit", "exit_status", "error", "status"]
    {
        c.accept("WebApp/diagnose", &format!(".{tier}: "));
    }
    // The same function, and the list leaves these out for one of its two forms.
    for at in [".db: not documented", ".health: not documented"] {
        c.accept("WebApp/stage [post]", at);
    }
    for f in ["WebApp/deploy", "WebApp/redeploy", "WebApp/redeploy [post]"] {
        // No address for events exists here, as for other tasks.
        c.accept(f, ".sse_url: missing");
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut runner = None;
    c.system(|s| runner = Some(s.apps.0.clone()));
    (c, runner.unwrap())
}

const ZIP: &[(&str, &str)] = &[("name", "shop"), ("source_type", "zip"), ("source", "up/shop.zip")];
const SHOP: &[(&str, &str)] = &[("name", "shop")];

fn with<'a>(one: &[(&'a str, &'a str)], more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    [one, more].concat()
}

/// Calls something that must fail, and returns the published name of the reason.
fn category(c: &mut Client, function: &str, pairs: &[(&str, &str)]) -> Value {
    let answer = c.uapi("alice", &format!("{NODE}{function}"), pairs);
    assert_eq!(answer["status"], 0, "{answer}");
    answer["metadata"]["error_category"].clone()
}

fn good(c: &mut Client, function: &str, pairs: &[(&str, &str)]) -> Value {
    c.uapi_good("alice", &format!("{NODE}{function}"), pairs)
}

fn bad(c: &mut Client, function: &str, pairs: &[(&str, &str)]) -> String {
    c.uapi_bad("alice", &format!("{NODE}{function}"), pairs)
}

/// The answer to a request that ends. The first look finds the build done, the second one the program running.
fn deployed(c: &mut Client, function: &str) -> Value {
    let started = good(c, function, SHOP);
    (0..2).for_each(|_| drop(good(c, "list", &[])));
    started
}

fn one(c: &mut Client) -> Value {
    good(c, "list", &[])[0].clone()
}

#[test]
fn an_application_from_its_source_to_its_end() {
    let (mut c, r) = client();
    let c = &mut c;
    assert_eq!(good(c, "has_feature", &[]), json!({ "has_feature": 1 }));
    let have = good(c, "get_available", &[]);
    assert_eq!(have["account"]["apps"], json!({ "available": 10, "limit": 10, "used": 0 }));
    assert_eq!(have["runtimes"]["nodejs"]["default_tag"], "22");
    assert_eq!(have["runtimes"]["nodejs"]["tags"]["20"], json!(["npm", "pnpm", "yarn"]));

    let app = good(c, "stage", ZIP);
    assert_eq!((&app["domain"], &app["status"]), (&json!("shop.alice.example"), &json!("created")));
    assert_eq!((&app["category"], &app["mode"]), (&json!("server"), &json!("production")));
    assert_eq!(app["defaults"]["startup_command"], "npm run start");
    assert_eq!((&app["runtime_range"], &app["framework"]), (&json!(">=20"), &json!("express")));
    assert_eq!(good(c, "get_owned_domains", &[]), json!([]), "nothing is served yet");
    for f in ["start", "stop", "restart"] {
        assert_eq!(category(c, f, SHOP), "not_deployed");
    }

    let app = good(
        c,
        "configure",
        &with(SHOP, &[("env", r#"{"A":"x y","N":3}"#), ("package_manager", "yarn"), ("auto_recovery", "1")]),
    );
    assert_eq!(app["env"], json!({ "A": "x y", "N": "3" }));
    assert_eq!(app["startup_command"], "yarn run start", "a suggestion follows the package manager");
    assert_eq!(app["auto_recovery"], 1);

    let started = deployed(c, "deploy");
    assert!(started["deploy_id"].as_str().unwrap().starts_with("dp-20"), "{started}");
    let app = one(c);
    assert_eq!((&app["status"], &app["deployed"]), (&json!("running"), &json!(true)));
    assert_eq!(
        (&app["last_deploy"]["result"], &app["last_deploy"]["deploy_id"]),
        (&json!("success"), &started["deploy_id"])
    );
    assert_eq!(app["container_name"].as_str().unwrap().split('.').take(2).collect::<Vec<_>>(), ["shop", "alice"]);
    assert_eq!(good(c, "get_owned_domains", &[]), json!([{ "domain": "shop.alice.example", "runtime": "nodejs" }]));
    let domains = c.uapi_good("alice", "DomainInfo/list_domains", &[]);
    assert!(domains["sub_domains"].to_string().contains("shop.alice.example"));

    assert_eq!(
        good(c, "set_mode", &with(SHOP, &[("mode", "development")])),
        json!({ "mode": "development", "restarted": 1 })
    );
    assert_eq!(good(c, "stop", SHOP), json!({ "status": "stopped" }));
    assert_eq!(good(c, "set_mode", &with(SHOP, &[("mode", "production")]))["restarted"], 0);
    assert_eq!(good(c, "start", SHOP), json!({ "status": "running" }));
    assert_eq!(good(c, "restart", SHOP), json!({ "status": "running" }));

    let log = good(c, "fetch_logs", &with(SHOP, &[("log_type", "app"), ("lines", "5")]));
    assert_eq!(log["lines"][0], "5 lines of .webapps/shop/app.log");
    let id = started["deploy_id"].as_str().unwrap();
    let log = good(c, "fetch_logs", &with(SHOP, &[("log_type", "build"), ("deploy_id", id)]));
    assert!(log["lines"][0].as_str().unwrap().contains("200 lines of "), "{log}");
    bad(c, "fetch_logs", &with(SHOP, &[("log_type", "build"), ("deploy_id", "dp-20200101-0001")]));
    bad(c, "fetch_logs", &with(SHOP, &[("log_type", "other")]));

    let found = good(c, "diagnose", SHOP);
    assert_eq!((&found["cause"], &found["evidence"]["three_way"]), (&json!("healthy"), &json!("ok")));
    assert_eq!(found["health"]["incidents"], 0);

    deployed(c, "redeploy");
    bad(c, "delete", SHOP);
    bad(c, "delete", &with(SHOP, &[("verify", "0")]));
    assert_eq!(good(c, "delete", &with(SHOP, &[("verify", "1")])), json!({ "database_removed": 0, "removed": 1 }));
    assert_eq!(good(c, "list", &[]), json!([]));
    assert_eq!(good(c, "get_owned_domains", &[]), json!([]));
    let domains = c.uapi_good("alice", "DomainInfo/list_domains", &[]);
    assert!(domains["sub_domains"].to_string().contains("shop.alice.example"), "the domain stays");
    // The service was told to run it, and then not any more.
    let asked = r.asked.lock().unwrap();
    let last = asked.iter().rev().find_map(|a| if let Ask::Apps(all) = a { Some(all.len()) } else { None });
    assert_eq!(last, Some(0));
    drop(asked);
    c.assert_all_checked(
        [
            "configure",
            "delete",
            "deploy",
            "diagnose",
            "fetch_logs",
            "get_available",
            "get_owned_domains",
            "has_feature",
            "list",
            "redeploy",
            "restart",
            "set_mode",
            "stage",
            "start",
            "stop",
        ]
        .map(|f| format!("{NODE}{f}"))
        .iter()
        .map(String::as_str),
    );
}

#[test]
fn files_without_a_program() {
    let (mut c, _) = client();
    let c = &mut c;
    let app = good(c, "stage", &with(ZIP, &[("appdir", "./site/")]));
    assert_eq!((&app["category"], &app["mode"]), (&json!("static"), &Value::Null));
    assert_eq!((&app["startup_command"], &app["defaults"]["output_dir"]), (&Value::Null, &json!("dist")));
    deployed(c, "deploy");
    let app = one(c);
    assert_eq!(app["status"], "running");
    for f in ["start", "stop", "restart"] {
        assert_eq!(category(c, f, SHOP), "invalid_category");
    }
    assert_eq!(category(c, "set_mode", &with(SHOP, &[("mode", "production")])), "invalid_category");
    // A new folder is looked at again, and what was chosen for the old one goes.
    let app = good(c, "configure", &with(SHOP, &[("appdir", "")]));
    assert_eq!((&app["category"], &app["confidence"]), (&json!("server"), &json!("high")));
}

#[test]
fn names_and_sources_are_checked() {
    let (mut c, r) = client();
    let c = &mut c;
    for name in ["Shop", "../x", "a b", "-a", "a_b", &"x".repeat(41)] {
        bad(c, "stage", &[("name", name), ZIP[1], ZIP[2]]);
    }
    for path in ["../other/x.zip", "a/../../x.zip", "a\nb.zip"] {
        assert_eq!(category(c, "stage", &[ZIP[0], ZIP[1], ("source", path)]), "source_invalid");
    }
    let git = |url| [ZIP[0], ("source_type", "git"), ("source", url)];
    for url in ["file:///home/bob/x", "/home/bob/x", "ext::sh -c id", "--upload-pack=id", "https://u:p@example.com/x"] {
        assert_eq!(category(c, "stage", &git(url)), "source_invalid", "{url}");
    }
    bad(c, "stage", &with(&git("https://example.com/a.git"), &[("ssh_key_name", "id_rsa")]));
    bad(c, "stage", &with(&git("git@example.com:a.git"), &[("ssh_key_name", "../id_rsa")]));
    bad(c, "stage", &with(&git("git@example.com:a.git"), &[("branch", "--x")]));
    bad(c, "stage", &with(ZIP, &[("ssh_key_name", "id_rsa")]));
    bad(c, "stage", &with(ZIP, &[("runtime", "python")]));
    bad(c, "stage", &with(ZIP, &[("mode", "test")]));
    bad(c, "stage", &with(ZIP, &[("parent", "bob.example")]));
    bad(c, "stage", &with(ZIP, &[("appdir", "../x")]));
    assert_eq!(good(c, "list", &[]), json!([]), "nothing of that left a trace");

    *r.web.lock().unwrap() = vec![(
        "Stage",
        Found::BadSource { category: "source_passphrase_required".into(), message: "It needs one.".into() },
    )];
    let key = with(&git("git@example.com:a.git"), &[("ssh_key_name", "deploy")]);
    assert_eq!(category(c, "stage", &key), "source_passphrase_required");
    r.web.lock().unwrap().clear();
    let app = c.uapi_good("alice", "WebApp/stage [post]", &key);
    assert_eq!(
        app["source"],
        json!({ "branch": "main", "ssh_key_name": "deploy", "type": "git", "url": "git@example.com:a.git" })
    );
}

#[test]
fn a_name_that_is_in_use_gets_a_number() {
    let (mut c, _) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    let again = c.uapi("alice", "WebApp/stage", ZIP);
    assert!(again["warnings"][0].as_str().unwrap().contains("replaced"), "{again}");
    deployed(c, "deploy");
    let next = c.uapi("alice", "WebApp/stage", ZIP);
    assert_eq!(next["data"]["name"], "shop-2");
    assert!(next["warnings"].to_string().contains("shop-2"));
    for n in 3..=10 {
        good(c, "stage", &with(&[("name", &format!("a{n}"))], &ZIP[1..]));
    }
    assert_eq!(category(c, "stage", &with(&[("name", "eleven")], &ZIP[1..])), "limit_exceeded");
}

#[test]
fn variables() {
    let (mut c, r) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    let set = |c: &mut Client, name: &str, text: &str| bad(c, "configure", &with(SHOP, &[(name, text)]));
    for text in ["[1]", "{", r#"{"A":{}}"#, r#"{"A-B":"1"}"#, r#"{"1A":"1"}"#, r#"{"PORT":"1"}"#, r#"{"A":"x\ny"}"#] {
        let why = set(c, "env", text);
        assert!(!why.contains("x\ny"));
    }
    set(c, "env_text", "A=1\nB");
    let long = format!("A={}", "x".repeat(4097));
    set(c, "env_text", &long);
    let many: String = (0..65).map(|n| format!("A{n}=1\n")).collect();
    set(c, "env_text", &many);
    bad(c, "configure", &with(SHOP, &[("env", "{}"), ("env_text", "A=1")]));
    let app = good(c, "configure", &with(SHOP, &[("env_text", "# x\n A=\"b\"\nA=2=3\n")]));
    assert_eq!(app["env"], json!({ "A": "2=3" }));
    assert_eq!(good(c, "configure", &with(SHOP, &[("env", "{}")]))["env"], json!({}));

    *r.web.lock().unwrap() = vec![("SetEnvironment", Found::NotEditable(EnvStatus::Tracked))];
    let change = with(SHOP, &[("env", r#"{"A":"1"}"#), ("mode", "development"), ("db", "create")]);
    assert_eq!(category(c, "configure", &change), "env_not_editable");
    let app = one(c);
    assert_eq!((&app["mode"], &app["db"]), (&json!("production"), &Value::Null), "nothing else changed either");
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]), json!([]));
}

#[test]
fn domains() {
    let (mut c, _) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    let to = |domain| with(SHOP, &[("domain", domain)]);
    assert_eq!(category(c, "configure", &to("alice.example")), "domain_unavailable");
    bad(c, "configure", &to("shop.bob.example"));
    bad(c, "configure", &to("not a domain"));
    let sure = with(&to("alice.example"), &[("use_existing_domain", "1")]);
    assert_eq!(good(c, "configure", &sure)["use_existing_domain"], 1);
    // The confirmation stays, and cannot be taken back for the same domain.
    assert_eq!(good(c, "configure", &to("alice.example"))["use_existing_domain"], 1);
    let not = with(&to("alice.example"), &[("use_existing_domain", "0")]);
    assert_eq!(category(c, "configure", &not), "domain_unavailable");
    deployed(c, "deploy");
    assert_eq!(one(c)["status"], "running");

    good(c, "stage", &with(&[("name", "two")], &ZIP[1..]));
    let two = [("name", "two"), ("domain", "alice.example"), ("use_existing_domain", "1")];
    assert_eq!(category(c, "configure", &two), "domain_in_use");
    // What serves a domain already cannot be joined by another kind of app.
    let node = [("name", "n"), ("domain", "alice.example"), ("path", "shop")];
    c.system(|s| {
        s.domains.folders.insert("/home/alice/shop".into());
    });
    assert!(c.uapi_bad("alice", "PassengerApps/register_application", &node).contains("web application"));
    assert_eq!(good(c, "configure", &to(""))["domain"], "shop.alice.example");
    // The change waits for the next deploy.
    assert_eq!(good(c, "get_owned_domains", &[])[0]["domain"], "alice.example");
    deployed(c, "redeploy");
    assert_eq!(good(c, "get_owned_domains", &[])[0]["domain"], "shop.alice.example");
}

#[test]
fn databases() {
    let (mut c, r) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    let db = |more: &[(&'static str, &'static str)]| with(SHOP, more);
    bad(c, "configure", &db(&[("db", "link")]));
    bad(c, "configure", &db(&[("db", "link"), ("db_name", "bob_x")]));
    bad(c, "configure", &db(&[("db", "remove")]));
    let app = good(c, "configure", &db(&[("db", "create")]));
    assert_eq!((&app["db"]["name"], &app["db"]["origin"]), (&json!("alice_shop"), &json!("create")));
    assert_eq!(app["db"]["env_keys"], json!(["DB_HOST", "DB_NAME", "DB_PASSWORD", "DB_PORT", "DB_USER"]));
    bad(c, "configure", &db(&[("db", "create")]));
    deployed(c, "deploy");
    let given = {
        let asked = r.asked.lock().unwrap();
        let spec = |a: &Ask| if let Ask::Apps(all) = a { all.first().cloned() } else { None };
        asked.iter().rev().find_map(spec).unwrap().environment
    };
    assert_eq!((given["DB_USER"].0.as_str(), given["DB_PASSWORD"].0.len()), ("alice_shop", 32));
    let text = one(c).to_string();
    assert!(!text.contains(&given["DB_PASSWORD"].0), "the password is never told");

    let end = with(SHOP, &[("verify", "1")]);
    assert!(bad(c, "delete", &end).contains("delete_database"));
    assert_eq!(good(c, "delete", &with(&end, &[("delete_database", "0")]))["database_removed"], 0);
    assert_eq!(c.uapi_good("alice", "Mysql/list_users", &[]), json!([]), "its user is gone");
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]).as_array().unwrap().len(), 1);

    good(c, "stage", ZIP);
    assert_eq!(category(c, "configure", &db(&[("db", "create")])), "database_exists");
    let link = [("db", "link"), ("db_name", "alice_shop")];
    let wrong = with(&db(&link), &[("db_engine", "postgresql")]);
    assert!(bad(c, "configure", &wrong).contains("db_engine=mysql"));
    let app = good(c, "configure", &db(&link));
    assert_eq!(app["db"]["origin"], "link");
    bad(c, "delete", &with(&end, &[("delete_database", "1")]));
    assert_eq!(good(c, "configure", &db(&[("db", "remove")]))["db"], Value::Null);
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]).as_array().unwrap().len(), 1, "it was there before");

    let app = good(c, "configure", &db(&[("db", "create"), ("db_engine", "postgresql")]));
    assert_eq!((&app["db"]["engine"], &app["db"]["port"]), (&json!("postgresql"), &json!(5432)));
    assert!(app["db"]["env_keys"].to_string().contains("DATABASE_URL"));
    assert_eq!(good(c, "delete", &with(&end, &[("delete_database", "1")]))["database_removed"], 1);
}

#[test]
fn deploys_that_fail_say_why() {
    let (mut c, r) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    let mut e = DeployError::new("build_failed", "build", "engine_mismatch", "It needs another version.");
    e.needs = Some(NeedsVersion { package: Some("old".into()), range: "<18".into() });
    *r.web.lock().unwrap() = vec![("Build", Found::NotBuilt(Box::new(e)))];
    deployed(c, "deploy");
    let app = one(c);
    assert_eq!((&app["status"], &app["deployed"]), (&json!("errored"), &json!(false)));
    let last = &app["last_deploy"];
    assert_eq!((&last["result"], &last["error_category"]), (&json!("failed"), &json!("build_failed")));
    assert_eq!(last["runtime_requirement"], json!({ "from_app": 0, "package": "old", "range": "<18" }));
    r.web.lock().unwrap().clear();

    let died = Report { status: AppStatus::Failed("It ended.".into()), exit: Some(1), ..Report::default() };
    *r.program.lock().unwrap() = Some(died);
    deployed(c, "deploy");
    let app = one(c);
    assert_eq!((&app["status"], &app["deployed"]), (&json!("errored"), &json!(true)));
    let last = &app["last_deploy"];
    assert_eq!((&last["error_category"], &last["error_reason"]), (&json!("start_failed"), &json!("nonzero_exit")));
    let found = good(c, "diagnose", SHOP);
    assert_eq!((&found["cause"], &found["action"]), (&json!("crash_on_boot"), &json!("notify")));
    assert_eq!((&found["evidence"]["three_way"], &found["evidence"]["public"]), (&json!("app"), &Value::Null));
    assert_eq!(good(c, "restart", SHOP)["status"], "errored");

    // Nothing says how to run it.
    *r.web.lock().unwrap() =
        vec![("Detect", Found::Detected { detected: Default::default(), look: Default::default() })];
    good(c, "configure", &with(SHOP, &[("appdir", "x")]));
    assert_eq!(category(c, "deploy", SHOP), "requires_build");
}

#[test]
fn only_one_deploy_at_a_time() {
    let (mut c, r) = client();
    let c = &mut c;
    good(c, "stage", ZIP);
    *r.busy.lock().unwrap() = true;
    let first = deployed(c, "deploy");
    assert_eq!(good(c, "deploy", SHOP), first);
    assert_eq!(c.uapi_good("alice", "WebApp/redeploy [post]", SHOP), first);
    assert_eq!(one(c)["status"], "deploying");
    bad(c, "configure", &with(SHOP, &[("mode", "development")]));
    assert_eq!(category(c, "delete", &with(SHOP, &[("verify", "1")])), "deploy_in_progress");
    *r.busy.lock().unwrap() = false;
    assert_eq!(one(c)["status"], "deploying", "its program has not answered yet");
    assert_eq!(one(c)["status"], "running");
}

#[test]
fn passphrases_do_not_wait_on_the_disk() {
    let (mut c, r) = client();
    let c = &mut c;
    let git = [ZIP[0], ("source_type", "git"), ("source", "git@example.com:a.git"), ("ssh_key_name", "deploy")];
    let secret = ("sshkeypass", "open-sesame");
    c.uapi_good("alice", "WebApp/stage [post]", &with(&git, &[secret]));
    c.uapi_good("alice", "WebApp/redeploy [post]", &with(SHOP, &[secret]));
    let asked = r.asked.lock().unwrap();
    let pulled =
        |a: &Ask| matches!(a, Ask::Run { job: Job::WebApp(webapps::Job::Pull { passphrase: Some(_), .. }), .. });
    assert!(asked.iter().any(pulled));
    let built = asked.iter().find_map(|a| match a {
        Ask::Start { job: Job::WebApp(webapps::Job::Build(b)), .. } => Some(b.pull.is_none()),
        _ => None,
    });
    assert_eq!(built, Some(true), "it was fetched before the job");
    assert!(!format!("{asked:?}").contains("open-sesame"));
}

#[test]
fn others_and_accounts_without_the_feature_get_nothing() {
    let (mut c, _) = client();
    good(&mut c, "stage", ZIP);
    for (f, more) in [("deploy", &[][..]), ("diagnose", &[]), ("delete", &[("verify", "1")]), ("configure", &[])] {
        let why = c.uapi_bad("bob", &format!("{NODE}{f}"), &with(SHOP, more));
        assert_eq!(why, "The account has no web application with this name.");
    }
    c.good("create_featurelist", &[("featurelist", "small")]);
    c.good("addpkg", &[("name", "tiny"), ("featurelist", "small")]);
    c.good("changepackage", &[("user", "alice"), ("pkg", "tiny")]);
    assert_eq!(good(&mut c, "has_feature", &[])["has_feature"], 0);
    good(&mut c, "get_owned_domains", &[]);
    // That the others need the feature is tested in the broker. These calls come from root.
}

#[test]
fn suspended_accounts_have_no_running_applications() {
    let (mut c, r) = client();
    good(&mut c, "stage", ZIP);
    deployed(&mut c, "deploy");
    let running = |r: &FakeRunner| {
        let asked = r.asked.lock().unwrap();
        asked.iter().rev().find_map(|a| if let Ask::Apps(all) = a { Some(all.len()) } else { None })
    };
    assert_eq!(running(&r), Some(1));
    c.good("suspendacct", &[("user", "alice")]);
    assert_eq!(running(&r), Some(0));
    c.good("unsuspendacct", &[("user", "alice")]);
    assert_eq!(running(&r), Some(1));
    c.good("removeacct", &[("username", "alice")]);
    assert_eq!(running(&r), Some(0));
}
