//! Moving accounts, against the published shapes. Two panels, and a thread that
//! passes requests between them through the functions of the other one.

use panelkeel_proto::backup::{self, Action, AgentOp, Place, Skip};
use panelkeel_proto::{Auth, Op, Reply, Request, transfer};
use panelkeel_testing::{Client, Direct, FakeSystem, Panel};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const KEY: &str = "SHA256:";

/// The same one each time. Its key is thrown away.
fn certificate() -> String {
    static MADE: LazyLock<String> =
        LazyLock::new(|| rcgen::generate_simple_self_signed(["old.example".to_owned()]).unwrap().cert.pem());
    MADE.clone()
}

/// What the web server of the other panel answers.
fn answer(old: &Arc<Panel<FakeSystem>>, path: &str, user: Option<&str>) -> Vec<u8> {
    let (at, query) = path.split_once('?').unwrap();
    let pairs: Vec<(String, String)> =
        query.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect();
    let get = |name: &str| pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).unwrap_or_default();
    if at == "transfer/archive" {
        let account = user.map_or_else(|| get("account"), Into::into);
        let op = Op::Transfer(transfer::Op::Send { account, id: get("id"), skip: Skip::default() });
        let (sent, file) = old.handle_with_file(Request { auth: Auth::LocalRoot, op }, true);
        sent.unwrap();
        let panel = old.clone();
        let sending = std::thread::spawn(move || panel.send_next());
        let mut text = Vec::new();
        file.unwrap().read_to_end(&mut text).unwrap();
        assert!(sending.join().unwrap());
        return text;
    }
    let params = panelkeel_api::Params::new(pairs);
    let broker = Direct(old.clone());
    let answer = if let Some(name) = at.strip_prefix("json-api/") {
        match panelkeel_admin::dispatch(name, &params, &|| Auth::LocalRoot, &broker) {
            panelkeel_admin::Response::Answer(a) => a,
            panelkeel_admin::Response::AccessDenied => panic!("{path}"),
        }
    } else {
        let (module, name) = at.strip_prefix("execute/").unwrap().split_once('/').unwrap();
        match panelkeel_uapi::dispatch(module, name, user.unwrap(), &params, &|| Auth::LocalRoot, &broker) {
            panelkeel_uapi::Response::Answer(a) => a,
            panelkeel_uapi::Response::AccessDenied => panic!("{path}"),
        }
    };
    answer.to_string().into_bytes()
}

fn connect(new: &Client, old: &Client) {
    for _ in 0..2 {
        let (new, old) = (new.broker.0.clone(), old.broker.0.clone());
        std::thread::spawn(move || {
            loop {
                let ask =
                    |op| new.handle_transport(Request { auth: Auth::Transport, op: Op::Backup(backup::Op::Agent(op)) });
                let (Ok(Reply::Backup(backup::Reply::Work(Some(w)))), file) = ask(AgentOp::Next) else { continue };
                let Place::Panel { user, admin, .. } = &w.destination.place else { panic!() };
                let mut host_key = None;
                match &w.action {
                    Action::Get { path } => {
                        file.unwrap().write_all(&answer(&old, path, (!admin).then_some(user))).unwrap();
                    }
                    _ => host_key = Some(certificate()),
                }
                let _ = ask(AgentOp::Finished { id: w.id, problem: None, host_key });
            }
        });
    }
    std::thread::sleep(Duration::from_millis(50));
}

const ROOT: &[(&str, &str)] = &[
    ("comm_transport", "https"),
    ("compressed", "1"),
    ("copy_reseller_privs", "1"),
    ("enable_custom_pkgacct", "0"),
    ("host", "old.example"),
    ("low_priority", "0"),
    ("restore_threads", "2"),
    ("transfer_threads", "2"),
    ("unencrypted", "0"),
    ("unrestricted_restore", "1"),
    ("use_backups", "0"),
    ("user", "root"),
];

fn with<'a>(base: &[(&'a str, &'a str)], more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let kept = base.iter().filter(|(k, _)| !more.iter().any(|(m, _)| m == k)).copied();
    kept.chain(more.iter().copied()).collect()
}

fn item(c: &mut Client, id: &str, n: usize) -> Value {
    c.good("panelkeel_transfer_sessions", &[("transfer_session_id", id)])["data"]["sessions"][0]["items"][n].clone()
}

#[test]
fn transfers_match_the_documentation() {
    let (mut c, mut old) = (Client::new(), Client::at("198.51.100.7"));
    let dir = tempfile::tempdir().unwrap();
    for (side, client) in [("new", &mut c), ("old", &mut old)] {
        let root = dir.path().join(side);
        let backups = root.join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        client.system(|s| s.backup.root = root.clone());
        let backups = backups.display().to_string();
        client.good(
            "backup_config_set",
            &[("backupdir", &backups), ("remote_restore_staging_dir", &backups), ("min_free_space", "0")],
        );
    }
    old.good("addpkg", &[("name", "small"), ("quota", "50")]);
    for user in ["alice", "bob"] {
        old.good("createacct", &[("username", user), ("domain", &format!("{user}.example")), ("plan", "small")]);
        let web = dir.path().join("old/home").join(user).join("public_html");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("index.html"), user).unwrap();
    }
    c.good("createacct", &[("username", "alice"), ("domain", "other.example")]);
    connect(&c, &old);

    // The other server has to be known before it gets a login.
    let seen = c.good("panelkeel_transfer_identify", &[("host", "old.example")])["data"].clone();
    let key = seen["fingerprint"].as_str().unwrap().to_owned();
    assert!(seen["trusted"] == 0 && key.starts_with(KEY), "{seen}");
    c.system(|s| s.backup.certificate = certificate());
    assert_eq!(c.good("panelkeel_transfer_fingerprint", &[])["data"]["fingerprint"], key.as_str());
    let why = c.bad("create_remote_root_transfer_session", &with(ROOT, &[("password", "pw-1")]));
    assert!(why.contains(&key), "{why}");
    let known = with(ROOT, &[("password", "pw-1"), ("tls_fingerprint", &key)]);
    c.good(
        "remote_basic_credential_check",
        &[("host", "old.example"), ("user", "root"), ("password", "pw-1"), ("tls_fingerprint", &key)],
    );
    for (name, value) in [
        ("comm_transport", "whostmgr"),
        ("unencrypted", "1"),
        ("use_backups", "1"),
        ("enable_custom_pkgacct", "1"),
        ("sshkey_name", "id"),
        ("root_password", "x"),
        ("api_token", "both"),
        ("port", "x"),
    ] {
        let why = c.bad("create_remote_root_transfer_session", &with(&known, &[(name, value)]));
        assert!(!why.contains("pw-1"), "{why}");
    }
    let answer = c.good("create_remote_root_transfer_session", &known);
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("low_priority"), "{answer}");
    assert!(answer["data"]["analyze_rawout"].as_str().unwrap().contains("2 accounts"), "{answer}");
    let id = answer["data"]["transfer_session_id"].as_str().unwrap().to_owned();
    let session = [("transfer_session_id", id.as_str())];
    c.good("analyze_transfer_session_remote", &session);
    let there = c.good("retrieve_transfer_session_remote_analysis", &session)["data"].clone();
    assert_eq!(there["remote"]["conflicts"], json!({ "alice": ["user"] }));
    c.good("panelkeel_transfer_login", &with(&session, &[("password", "pw-2")]));

    // What is moved.
    let modules = c.good("available_transfer_modules", &[])["data"]["modules"].clone();
    for module in modules.as_object().unwrap().keys() {
        c.good("transfer_module_schema", &[("module", module)]);
    }
    c.bad("transfer_module_schema", &[("module", "Nothing")]);
    let named = c.good("validate_system_user", &[("user", "alice")])["data"].clone();
    assert_eq!([&named["exists"], &named["valid_for_transfer"]], [&json!(1), &json!(1)]);
    assert_eq!(c.good("validate_system_user", &[("user", "root")])["data"]["valid_for_new"], 0);
    let add = |c: &mut Client, more: &[(&str, &str)]| c.call("enqueue_transfer_item", &with(&session, more));
    let account = [("module", "AccountRemoteRoot"), ("user", "bob"), ("localuser", "bob")];
    for (name, value) in
        [("overwrite", "1"), ("live_transfer", "1"), ("customip", "192.0.2.9"), ("module", "AccountRemoteUser")]
    {
        assert_eq!(add(&mut c, &with(&account, &[(name, value)]))["metadata"]["result"], 0, "{name}");
    }
    let taken = [("module", "AccountRemoteRoot"), ("user", "alice"), ("localuser", "alice")];
    assert_eq!(add(&mut c, &taken)["metadata"]["result"], 0);
    let package = with(&session, &[("module", "PackageRemoteRoot"), ("package", "small")]);
    c.good("enqueue_transfer_item", &package);
    let answer = c.good("enqueue_transfer_item", &with(&session, &with(&account, &[("mail_location", "far")])));
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("mail_location"), "{answer}");
    let state = |c: &mut Client| c.good("get_transfer_session_state", &session)["data"]["state_name"].clone();
    assert_eq!(state(&mut c), "PENDING");
    c.good("start_transfer_session", &session);
    c.good("pause_transfer_session", &session);
    assert_eq!(state(&mut c), "PAUSED");
    c.good("start_transfer_session", &session);
    while c.broker.0.move_next() {}
    assert_eq!(state(&mut c), "COMPLETED");
    let moved = item(&mut c, &id, 1);
    assert_eq!((&moved["state"], &moved["exists_here"]), (&json!("done"), &json!(1)), "{moved}");
    let read = |c: &mut Client, file: &str| {
        c.good("fetch_transfer_session_log", &with(&session, &[("logfile", file)]))["data"]["log"].clone()
    };
    assert!(read(&mut c, "master.log").as_str().unwrap().contains("bob"));
    assert!(read(&mut c, moved["log"].as_str().unwrap()).as_str().unwrap().contains("as they were"));
    assert_eq!(read(&mut c, "master.error_log"), "");
    c.bad("fetch_transfer_session_log", &with(&session, &[("logfile", "../../state.json")]));
    assert_eq!(c.good("accountsummary", &[("user", "bob")])["data"]["acct"][0]["plan"], "small");

    // The visitors, there and back, and the way back of the account.
    let bob = with(&session, &[("user", "bob")]);
    c.good("panelkeel_transfer_switch_dns", &bob);
    c.bad("panelkeel_transfer_undo", &bob);
    c.good("panelkeel_transfer_switch_dns", &with(&bob, &[("back", "1")]));
    c.good("panelkeel_transfer_undo", &bob);
    c.bad("accountsummary", &[("user", "bob")]);
    assert_eq!(item(&mut c, &id, 1)["state"], "undone");

    // Accounts that sign in themselves.
    let own = [("host", "old.example"), ("password", "pw-3"), ("unrestricted_restore", "0"), ("tls_fingerprint", &key)];
    let made = c.good("create_remote_user_transfer_session", &own)["data"]["transfer_session_id"].clone();
    let second = [("transfer_session_id", made.as_str().unwrap())];
    c.good("retrieve_transfer_session_remote_analysis", &second);
    let account = [("module", "AccountRemoteUser"), ("user", "alice"), ("localuser", "alison")];
    c.good("enqueue_transfer_item", &with(&second, &account));
    c.good("start_transfer_session", &second);
    while c.broker.0.move_next() {}
    let moved = item(&mut c, second[0].1, 0);
    assert_eq!(moved["state"], "done", "{moved}");
    let third = c.good("create_remote_user_transfer_session", &own)["data"]["transfer_session_id"].clone();
    c.good("abort_transfer_session", &[("transfer_session_id", third.as_str().unwrap())]);

    // The other side.
    let all = old.good("panelkeel_transfer_overview", &[]);
    assert!(all["data"]["overview"]["accounts"].as_array().unwrap().len() == 2 && !all.to_string().contains("$6$"));
    let sent =
        Op::Transfer(transfer::Op::Send { account: "bob".into(), id: "abcdefgh1".into(), skip: Skip::default() });
    let (sent, file) = old.broker.0.handle_with_file(Request { auth: Auth::LocalRoot, op: sent }, true);
    assert!(sent.is_ok());
    let receipt = |old: &mut Client| {
        old.good("panelkeel_transfer_receipt", &[("account", "bob"), ("id", "abcdefgh1")])["data"]["receipt"].clone()
    };
    assert_eq!(receipt(&mut old)["ended"], false);
    old.uapi_good("bob", "PanelKeel/transfer_receipt", &[("id", "abcdefgh1")]);
    old.uapi_bad("alice", "PanelKeel/transfer_receipt", &[("id", "abcdefgh1")]);
    drop(file);
    assert!(old.broker.0.send_next());
    assert_ne!(receipt(&mut old)["problem"], "", "nobody took it");
    old.good("panelkeel_transfer_readdress", &[("account", "bob"), ("from", "198.51.100.7"), ("to", "192.0.2.77")]);
    old.bad("panelkeel_transfer_readdress", &[("account", "bob"), ("from", "x"), ("to", "192.0.2.77")]);
    let ours = panelkeel_admin::transfer::FUNCTIONS.iter().map(|(n, _)| *n);
    let there = ["panelkeel_transfer_overview", "panelkeel_transfer_receipt", "panelkeel_transfer_readdress"];
    old.assert_all_checked(there);
    c.assert_all_checked(ours.filter(|n| !there.contains(n)));
}
