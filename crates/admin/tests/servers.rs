//! Several servers together, against the published shapes. Two panels, and a
//! thread that carries questions between them.

use panelkeel_api::Params;
use panelkeel_proto::backup::{self, Action, AgentOp, Place};
use panelkeel_proto::nodes::{self, Direction, Parent};
use panelkeel_proto::{Auth, Op, Reply, Request, transfer};
use panelkeel_testing::{Client, Direct};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the thread between the servers does.
#[derive(Default)]
struct Line {
    /// No authority vouches for the other server.
    unknown: AtomicBool,
    down: AtomicBool,
    /// Loses the second half of a mail folder.
    broken: AtomicBool,
    /// Answers with this instead of asking the other panel.
    lie: Mutex<Option<String>>,
    /// The keys that the transport was told to accept.
    keys: Mutex<Vec<String>>,
}

fn certificate() -> String {
    static MADE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        rcgen::generate_simple_self_signed(["mail.example".to_owned()]).unwrap().cert.pem()
    });
    MADE.clone()
}

/// The web server of the other panel: the token is the only login.
fn answer(there: &Direct, path: &str, form: Vec<(String, String)>, token: &str) -> Vec<u8> {
    let name = path.strip_prefix("json-api/").unwrap();
    let auth = || Auth::Token { user: "root".into(), token: token.into(), ip: "192.0.2.9".parse().unwrap() };
    match panelkeel_admin::dispatch(name, &Params::new(form), &auth, there) {
        panelkeel_admin::Response::Answer(a) => a.to_string().into_bytes(),
        panelkeel_admin::Response::AccessDenied => br#"{"cpanelresult":{"error":"Access denied"}}"#.to_vec(),
    }
}

/// The stream for a mail folder, as the web server of the other panel opens it.
fn open(there: &Direct, path: &str, login: &Option<transfer::Login>, direction: Direction) -> Result<File, String> {
    let query = path.strip_prefix("nodes/mail?").unwrap();
    let all: BTreeMap<_, _> = query.split('&').map(|p| p.split_once('=').unwrap()).collect();
    let from = Parent { id: all["server"].into(), host: all["host"].into() };
    let op = nodes::Op::Stream { from, account: all["account"].into(), id: all["id"].into(), direction };
    let Some(transfer::Login::Token(token)) = login else { panic!("{login:?}") };
    let auth = Auth::Token { user: "root".into(), token: token.0.clone(), ip: "192.0.2.9".parse().unwrap() };
    match there.0.handle_with_file(Request { auth, op: Op::Nodes(op) }, true) {
        (Ok(_), file) => Ok(file.unwrap()),
        (Err(e), _) => Err(format!("{e:?}")),
    }
}

/// The threads that the program has for moving mail.
fn movers(c: &Client) {
    let panel = c.broker.0.clone();
    std::thread::spawn(move || {
        loop {
            panel.next_mail_folder(Duration::from_millis(20));
            panel.next_mail_move(Duration::from_millis(20));
        }
    });
}

fn connect(here: &Client, there: &Client) -> Arc<Line> {
    let line = Arc::new(Line::default());
    for _ in 0..2 {
        let (here, there, line) = (here.broker.0.clone(), Direct(there.broker.0.clone()), line.clone());
        std::thread::spawn(move || {
            loop {
                let ask = |op| {
                    here.handle_transport(Request { auth: Auth::Transport, op: Op::Backup(backup::Op::Agent(op)) })
                };
                let (Ok(Reply::Backup(backup::Reply::Work(Some(w)))), file) = ask(AgentOp::Next) else { continue };
                let Place::Panel { login, fingerprint, .. } = &w.destination.place else { panic!() };
                let (mut host_key, mut problem) = (None, None);
                match &w.action {
                    _ if line.down.load(Ordering::SeqCst) => problem = Some("No answer.".into()),
                    Action::Ask { path, form } => {
                        line.keys.lock().unwrap().push(fingerprint.clone().unwrap_or_default());
                        let form = form.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect();
                        let Some(transfer::Login::Token(token)) = login else { panic!("{login:?}") };
                        let text = match line.lie.lock().unwrap().clone() {
                            Some(lie) => lie.into_bytes(),
                            None => answer(&there, path, form, &token.0),
                        };
                        file.unwrap().write_all(&text).unwrap();
                    }
                    Action::Get { path } => match open(&there, path, login, Direction::Back) {
                        Ok(mut from) => drop(std::io::copy(&mut from, &mut file.unwrap())),
                        Err(why) => problem = Some(why),
                    },
                    Action::Put { path, .. } => match open(&there, path, login, Direction::There) {
                        Ok(mut to) => {
                            let mut text = vec![];
                            file.unwrap().read_to_end(&mut text).unwrap();
                            let broken = line.broken.load(Ordering::SeqCst);
                            to.write_all(&text[..if broken { text.len() / 2 } else { text.len() }]).unwrap();
                        }
                        Err(why) => problem = Some(why),
                    },
                    _ => host_key = line.unknown.load(Ordering::SeqCst).then(certificate),
                }
                let _ = ask(AgentOp::Finished { id: w.id, problem, host_key });
            }
        });
    }
    std::thread::sleep(Duration::from_millis(50));
    line
}

fn token(c: &mut Client) -> String {
    c.good("api_token_create", &[("token_name", "parent")])["data"]["token"].as_str().unwrap().to_owned()
}

fn names(rows: &Value, field: &str) -> Vec<String> {
    rows.as_array().unwrap().iter().map(|r| r[field].as_str().unwrap().to_owned()).collect()
}

#[test]
fn links_match_the_documentation() {
    let (mut c, mut other) = (Client::new(), Client::at("198.51.100.7"));
    // Documented as an object without saying what is in it.
    c.accept("unlink_server_node", ".system_settings.");
    let line = connect(&c, &other);
    let key = token(&mut other);
    let login = [("hostname", "mail.example"), ("username", "root"), ("api_token", key.as_str())];
    let with = |more: &[(&'static str, &'static str)]| {
        login
            .iter()
            .copied()
            .filter(|(k, _)| !more.iter().any(|(m, _)| m == k))
            .chain(more.iter().copied())
            .collect::<Vec<_>>()
    };

    let seen = c.good("get_server_node_status", &login)["data"].clone();
    assert_eq!([&seen["tls_verified"], &seen["remote_node_linkages"]], [&json!(1), &json!([])], "{seen}");
    assert_eq!(seen["system_settings"], json!({ "Mail": { "globalspamassassin": 0 } }));
    c.bad("get_server_node_status", &with(&[("hostname", "198.51.100.7")]));
    c.good("get_server_node_status", &with(&[("hostname", "198.51.100.7"), ("skip_tls_verification", "1")]));

    // What must not be linked.
    for wrong in [
        with(&[("alias", "a b")]),
        with(&[("alias", "")]),
        with(&[("alias", "x"), ("hostname", "198.51.100.7")]),
        with(&[("alias", "x"), ("hostname", "127.0.0.1"), ("skip_tls_verification", "1")]),
        with(&[("alias", "x"), ("hostname", "-oProxy.example")]),
        with(&[("alias", "x"), ("username", "root:x")]),
        with(&[("alias", "x"), ("api_token", "wrong")]),
        with(&[("alias", "x"), ("api_token", "a\nb")]),
    ] {
        let why = c.bad("link_server_node_with_api_token", &wrong);
        assert!(!why.contains(&key), "{why}");
    }
    c.good("link_server_node_with_api_token", &with(&[("alias", "mail-1")]));
    for again in [with(&[("alias", "mail-1"), ("hostname", "b.example")]), with(&[("alias", "two")])] {
        c.bad("link_server_node_with_api_token", &again);
    }
    // The same server under another name.
    let why = c.bad("link_server_node_with_api_token", &with(&[("alias", "two"), ("hostname", "b.example")]));
    assert!(why.contains("mail-1"), "{why}");

    let all = c.good("list_linked_server_nodes", &[])["data"]["payload"].clone();
    assert_eq!(names(&all, "alias"), ["mail-1"]);
    assert!(!all.to_string().contains(&key));
    let one = c.good("get_linked_server_node", &[("alias", "mail-1")])["data"].clone();
    assert_eq!(one["version"], c.good("version", &[])["data"]["version"]);
    c.bad("get_linked_server_node", &[("alias", "nobody")]);
    assert_eq!(c.good("list_user_child_nodes", &[])["data"]["payload"], json!([]));
    c.bad("force_dedistribution_from_node", &[("node_alias", "mail-1"), ("user", "alice")]);

    // One that does not answer stays, with what it said last.
    line.down.store(true, Ordering::SeqCst);
    let late = c.good("get_linked_server_node", &[("alias", "mail-1")]);
    assert_eq!(late["data"], one);
    assert!(late["metadata"]["reason"].as_str().unwrap().contains("No answer."), "{late}");
    c.bad("update_linked_server_node", &[("alias", "mail-1"), ("username", "root")]);
    // Its token cannot end now, so nothing changes.
    c.bad("unlink_server_node", &[("alias", "mail-1"), ("handle_api_token", "expire_24h")]);
    line.down.store(false, Ordering::SeqCst);
    assert_eq!(c.good("get_linked_server_node", &[("alias", "mail-1")])["metadata"]["reason"], "OK");

    // A server that tells stories.
    let about = json!({ "id": "f".repeat(64), "version": "99.0.0", "services": ["x\u{1b}[2J"], "links": [] });
    let lie = |about: Value| {
        *line.lie.lock().unwrap() =
            Some(json!({ "metadata": { "result": 1 }, "data": { "about": about } }).to_string());
    };
    lie(about.clone());
    let late = c.good("get_linked_server_node", &[("alias", "mail-1")]);
    assert!(late["metadata"]["reason"].as_str().unwrap().contains("Another server"), "{late}");
    let shown = c.good("get_server_node_status", &login)["data"].clone();
    assert!(!shown.to_string().contains("u001b"), "{shown}");
    let mut old = about.clone();
    old["version"] = json!("0.0.0");
    lie(old);
    let why = c.bad("link_server_node_with_api_token", &with(&[("alias", "old"), ("hostname", "old.example")]));
    assert!(why.contains("0.0.0"), "{why}");
    let mut parent = about;
    parent["links"] = json!([{ "alias": "x" }]);
    lie(parent);
    c.bad("link_server_node_with_api_token", &with(&[("alias", "p"), ("hostname", "p.example")]));
    for text in ["", "{}", "<html>", r#"{"metadata":{"result":1},"data":{"about":{"id":"x"}}}"#] {
        *line.lie.lock().unwrap() = Some(text.into());
        c.bad("get_server_node_status", &login);
    }
    *line.lie.lock().unwrap() = None;

    // A server that no authority vouches for keeps the key that it had.
    line.unknown.store(true, Ordering::SeqCst);
    c.good("update_linked_server_node", &[("alias", "mail-1"), ("skip_tls_verification", "1")]);
    assert_eq!(c.good("get_linked_server_node", &[("alias", "mail-1")])["data"]["tls_verified"], 0);
    line.unknown.store(false, Ordering::SeqCst);
    line.keys.lock().unwrap().clear();
    c.good("update_linked_server_node", &[("alias", "mail-1"), ("username", "root")]);
    assert!(line.keys.lock().unwrap().iter().all(|k| !k.is_empty()), "the accepted key was given up");
    c.good("update_linked_server_node", &[("alias", "mail-1"), ("skip_tls_verification", "0")]);
    assert!(line.keys.lock().unwrap().last().unwrap().is_empty());

    // Only a standard server has others, and only while none works for it.
    let why = c.bad("start_profile_activation", &[("code", "DNSNODE")]);
    assert!(why.contains("Unlink"), "{why}");

    c.bad("unlink_server_node", &[("alias", "mail-1"), ("handle_api_token", "burn")]);
    let gone = c.good("unlink_server_node", &[("alias", "mail-1"), ("handle_api_token", "expire_24h")])["data"].clone();
    assert_eq!(gone["alias"], "mail-1");
    let tokens = other.good("api_token_list", &[])["data"]["tokens"]["parent"].clone();
    let left = tokens["expires_at"].as_i64().unwrap() - tokens["create_time"].as_i64().unwrap();
    assert!((86_000..=86_500).contains(&left), "{tokens}");
    c.bad("unlink_server_node", &[("alias", "mail-1")]);
}

#[test]
fn mail_moves_to_a_linked_server_and_back() {
    let (mut c, mut other) = (Client::new(), Client::at("198.51.100.7"));
    c.accept("unlink_server_node", ".system_settings.");
    let dir = tempfile::tempdir().unwrap();
    for (side, client) in [("here", &mut c), ("there", &mut other)] {
        client.system(|s| {
            s.backup.root = dir.path().join(side);
            s.mail.host = Some(format!("{side}.example"));
        });
        movers(client);
    }
    let line = connect(&c, &other);
    let key = token(&mut other);
    let link = [("alias", "mail-1"), ("hostname", "there.example"), ("username", "root"), ("api_token", &key)];
    c.good("link_server_node_with_api_token", &link);
    let nodes = |c: &mut Client, user: &str| {
        c.good("accountsummary", &[("user", user)])["data"]["acct"][0]["child_nodes"].clone()
    };
    let away = json!([{ "alias": "mail-1", "workload": "Mail" }]);

    // From the beginning.
    c.bad("createacct", &[("username", "alice"), ("domain", "alice.example"), ("mail_node_alias", "mail-2")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("mail_node_alias", "mail-1")]);
    assert_eq!(nodes(&mut c, "alice"), away);
    let list = c.good("list_user_child_nodes", &[])["data"]["payload"].clone();
    assert_eq!(list, json!([{ "alias": "mail-1", "type": "Mail", "user": "alice" }]));
    let kept = other.good("panelkeel_list_kept_accounts", &[])["data"]["accounts"].clone();
    assert_eq!(kept, json!([{ "account": "alice", "domain": "alice.example", "host": "here.example" }]));

    // One with messages.
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    assert_eq!(nodes(&mut c, "bob"), json!([]));
    let mailbox = [("email", "info"), ("domain", "bob.example"), ("password", "Long-enough-77-words")];
    c.uapi_good("bob", "Email/add_pop", &mailbox);
    let place = |side: &str| dir.path().join(side).join("home/bob/mail/bob.example/info/cur");
    std::fs::create_dir_all(place("here")).unwrap();
    for n in 0..50 {
        std::fs::write(place("here").join(format!("{n}.message:2,S")), format!("{n} ").repeat(n * 50)).unwrap();
    }
    let to = |c: &mut Client, alias: &str| c.call("modifyacct", &[("user", "bob"), ("mail_node_alias", alias)]);
    // It breaks off, and everything stays.
    line.broken.store(true, Ordering::SeqCst);
    let failed = to(&mut c, "mail-1");
    assert_eq!(failed["metadata"]["result"], 0, "{failed}");
    line.broken.store(false, Ordering::SeqCst);
    assert_eq!(nodes(&mut c, "bob"), json!([]));
    c.broker.0.follow_keepers();
    assert_eq!(other.good("panelkeel_list_kept_accounts", &[])["data"]["accounts"].as_array().unwrap().len(), 1);

    c.good("modifyacct", &[("user", "bob"), ("mail_node_alias", "mail-1")]);
    assert_eq!(nodes(&mut c, "bob"), away);
    assert_eq!(std::fs::read_dir(place("there")).unwrap().count(), 50);
    // A change goes there at once, and one that cannot go there is reported.
    c.uapi_good("bob", "Email/add_pop", &[mailbox[1], mailbox[2], ("email", "second")]);
    let overview = other.op(Op::Mail(panelkeel_proto::mail::Op::Overview { account: "bob".into() }));
    assert!(format!("{overview:?}").contains("second@bob.example"), "{overview:?}");
    line.down.store(true, Ordering::SeqCst);
    let why = c.uapi_bad("bob", "Email/add_pop", &[mailbox[1], mailbox[2], ("email", "third")]);
    assert!(why.contains("No answer."), "{why}");
    let row = &c.good("panelkeel_list_mail_nodes", &[])["data"]["accounts"][1];
    assert!(row["account"] == "bob" && row["problem"] != "", "{row}");
    line.down.store(false, Ordering::SeqCst);
    c.broker.0.follow_keepers();
    let overview = other.op(Op::Mail(panelkeel_proto::mail::Op::Overview { account: "bob".into() }));
    assert!(format!("{overview:?}").contains("third@bob.example"), "{overview:?}");
    // What needs the messages is asked there.
    c.uapi_good("bob", "Mailboxes/get_mailbox_status_list", &[("account", "info@bob.example")]);

    // What must not happen while mail is there.
    c.bad("unlink_server_node", &[("alias", "mail-1")]);
    c.bad("modifyacct", &[("user", "bob"), ("newuser", "robert")]);
    c.uapi_bad(
        "bob",
        "Email/add_list",
        &[("list", "all"), ("domain", "bob.example"), ("password", "Long-enough-77-w")],
    );
    other.bad("modifyacct", &[("user", "bob"), ("maxpop", "5")]);
    other.bad("link_server_node_with_api_token", &link);

    // Only the server that has the accounts gets an answer.
    let stranger = json!({ "id": "f".repeat(64), "host": "here.example" }).to_string();
    let question = json!({ "folders": { "account": "bob", "address": "info@bob.example" } }).to_string();
    other.bad("panelkeel_node_ask", &[("from", &stranger), ("account", "bob"), ("op", &question)]);
    other.bad("panelkeel_node_ask", &[("from", "x"), ("account", "bob"), ("op", &question)]);
    other.bad("panelkeel_node_receipt", &[("from", &stranger), ("id", &"a".repeat(32))]);
    other.call("panelkeel_node_drop", &[("from", &stranger), ("account", "bob")]);
    other.bad("panelkeel_node_keep", &[("from", &stranger), ("record", "{}"), ("new", "1")]);
    assert_eq!(std::fs::read_dir(place("there")).unwrap().count(), 50);

    // And back.
    c.good("modifyacct", &[("user", "bob"), ("mail_node_alias", ".local")]);
    assert_eq!(nodes(&mut c, "bob"), json!([]));
    assert_eq!(std::fs::read_dir(place("here")).unwrap().count(), 50);
    c.broker.0.follow_keepers();
    let kept = other.good("panelkeel_list_kept_accounts", &[])["data"]["accounts"].clone();
    assert_eq!(names(&kept, "account"), ["alice"]);

    // New accounts of a reseller follow the reseller.
    c.good("setupreseller", &[("user", "alice"), ("makeowner", "1")]);
    c.good("createacct", &[("username", "carol"), ("domain", "carol.example"), ("owner", "alice")]);
    assert_eq!(nodes(&mut c, "carol"), away);

    // In an emergency without the messages.
    c.bad("force_dedistribution_from_node", &[("node_alias", "mail-1"), ("user", "bob")]);
    line.down.store(true, Ordering::SeqCst);
    let all = [("node_alias", "mail-1"), ("user", "carol"), ("user", "alice")];
    let done = c.good("force_dedistribution_from_node", &all)["data"].clone();
    assert_eq!(names(&done["user_info"], "username"), ["carol", "alice"]);
    assert_eq!(c.good("list_user_child_nodes", &[])["data"]["payload"], json!([]));
    line.down.store(false, Ordering::SeqCst);
    c.broker.0.follow_keepers();
    // The messages can be the only copy, so they stay until that server's administrator removes them.
    let why = c.call("modifyacct", &[("user", "alice"), ("mail_node_alias", "mail-1")]);
    assert!(why["metadata"]["reason"].as_str().unwrap().contains("from an earlier time"), "{why}");
    for user in ["alice", "carol"] {
        other.good("removeacct", &[("username", user)]);
    }
    assert_eq!(other.good("panelkeel_list_kept_accounts", &[])["data"]["accounts"], json!([]));
    c.good("unlink_server_node", &[("alias", "mail-1")]);
}

#[test]
fn a_group_gets_the_same_settings() {
    let (mut c, mut other) = (Client::new(), Client::at("198.51.100.7"));
    let line = connect(&c, &other);
    let key = token(&mut other);
    c.bad("add_configclusterserver", &[("name", "mail.example"), ("user", "root"), ("key", "wrong")]);
    let added = c.good("add_configclusterserver", &[("name", "mail.example"), ("user", "root"), ("key", &key)]);
    let signature = added["metadata"]["signature"].as_str().unwrap().to_owned();
    assert_eq!((signature.len(), signature.matches(':').count()), (47, 15), "{signature}");
    c.bad("add_configclusterserver", &[("name", "mail.example"), ("user", "root"), ("key", &key)]);
    let all = c.good("list_configclusterservers", &[])["data"].clone();
    assert_eq!(all, json!({ "mail.example": { "user": "root", "signature": signature } }));
    let same = c.good("update_configclusterserver", &[("name", "mail.example"), ("key", &key)]);
    assert_eq!(same["metadata"]["signature"], signature.as_str());
    c.bad("update_configclusterserver", &[("name", "nobody.example"), ("key", &key)]);

    let setting = [("module", "Main"), ("key", "allowparkhostnamedomainsubdomains")];
    let value = |c: &mut Client| c.good("get_tweaksetting", &setting)["data"]["tweaksetting"]["value"].clone();
    let before = value(&mut other);
    let new = if before == "1" { "0" } else { "1" };
    c.good("set_tweaksetting", &[setting[0], setting[1], ("value", new)]);
    let sent = c.good("panelkeel_push_settings", &[])["data"]["servers"][0].clone();
    assert_eq!([&sent["problem"], &sent["changed"]], [&json!(""), &json!([setting[1].1])], "{sent}");
    assert_eq!(value(&mut other), new);
    assert_eq!(
        c.good("panelkeel_push_settings", &[("name", "mail.example")])["data"]["servers"][0]["changed"],
        json!([])
    );
    line.down.store(true, Ordering::SeqCst);
    let sent = c.good("panelkeel_push_settings", &[])["data"]["servers"][0].clone();
    assert!(sent["problem"].as_str().unwrap().contains("No answer."), "{sent}");
    c.bad("panelkeel_push_settings", &[("name", "nobody.example")]);
    let gone = c.good("delete_configclusterserver", &[("name", "mail.example")]);
    assert_eq!(gone["metadata"]["name"], "mail.example");
    c.bad("delete_configclusterserver", &[("name", "mail.example")]);
    c.bad("panelkeel_push_settings", &[]);

    // A damaged list changes nothing.
    let lists = [
        format!(
            r#"[["main","{}","{}"],["main","{}","many"]]"#,
            setting[1].1,
            before.as_str().unwrap(),
            "chkservd_check_interval"
        ),
        "[1]".into(),
        "x".into(),
    ];
    for text in lists {
        other.bad("panelkeel_take_settings", &[("settings", &text)]);
        assert_eq!(value(&mut other), new);
    }
}

#[test]
fn a_saved_configuration_comes_back() {
    let mut c = Client::new();
    let key = "allowparkhostnamedomainsubdomains";
    let value = |c: &mut Client| {
        c.good("get_tweaksetting", &[("module", "Main"), ("key", key)])["data"]["tweaksetting"]["value"].clone()
    };
    let before = value(&mut c);
    let new = if before == "1" { "0" } else { "1" };
    let text = format!("# saved\n{key}={new}\nnothing_like_this=1\n");
    let done = c.good("restore_config_from_upload", &[("module", "Main"), ("file", &text)]);
    let reason = done["metadata"]["reason"].as_str().unwrap();
    assert!(reason.contains(key) && reason.contains("nothing_like_this"), "{reason}");
    assert_eq!(value(&mut c), new);
    let done = c.good("restore_config_from_upload", &[("module", "Main"), ("file", &format!("{{\"{key}\":{new}}}"))]);
    assert!(done["metadata"]["reason"].as_str().unwrap().starts_with("Nothing"), "{done}");
    // One wrong value, and nothing changes.
    let damaged = format!("{key}={}\nchkservd_check_interval=many\n", before.as_str().unwrap());
    for (module, text) in [("Main", damaged.as_str()), ("main", "a=1"), ("Main", "no pairs"), ("Main", "{\"a\":[1]}")] {
        c.bad("restore_config_from_upload", &[("module", module), ("file", text)]);
    }
    c.bad("restore_config_from_upload", &[("file", &text)]);
    assert_eq!(value(&mut c), new);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("saved");
    std::fs::write(&path, format!("{key}={}", before.as_str().unwrap())).unwrap();
    let path = path.display().to_string();
    c.good("restore_config_from_file", &[("module", "Main"), ("path", &path)]);
    assert_eq!(value(&mut c), before);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    for path in ["saved", "/nowhere", &link.display().to_string(), &format!("{}/../x", dir.path().display())] {
        c.bad("restore_config_from_file", &[("module", "Main"), ("path", path)]);
    }
}

#[test]
fn profiles_match_the_documentation() {
    let mut c = Client::new();
    c.system(|s| {
        let units = &mut s.server.now.lock().unwrap().units;
        for id in ["panelkeel-ftp", "pdns", "spamd"] {
            let unit = units[0].clone();
            units.push(panelkeel_broker::server::machine::Unit { id: format!("{id}.service"), ..unit });
        }
    });
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let all = c.good("get_available_profiles", &[])["data"]["profiles"].clone();
    assert_eq!(names(&all, "code"), ["STANDARD", "MAILNODE", "DNSNODE", "DATABASENODE"]);
    assert_eq!(names(&all[2]["enabled_roles"], "module"), ["DNS", "MailLocal", "MailSend"]);
    let now = c.good("get_current_profile", &[])["data"].clone();
    assert_eq!(now["code"], "STANDARD");
    assert_eq!(c.good("is_role_enabled", &[("role", "WebServer")])["data"]["enabled"], 1);
    c.bad("is_role_enabled", &[("role", "webserver")]);
    for wrong in [
        [("code", "MAIL"), ("optional", "{}")],
        [("code", "MAILNODE"), ("optional", "DNS")],
        [("code", "MAILNODE"), ("optional", r#"{"FTP":1}"#)],
        [("code", "MAILNODE"), ("optional", r#"{"DNS":"perhaps"}"#)],
        [("code", "MAILNODE"), ("optional", r#"{"MySQL":1,"MySQLClient":0}"#)],
    ] {
        c.bad("start_profile_activation", &wrong);
    }
    c.bad("panelkeel_profile_progress", &[]);
    let lost = c.good("panelkeel_profile_losses", &[("code", "MAILNODE")])["data"]["losses"].clone();
    assert!(names(&lost, "module").contains(&"WebServer".to_owned()), "{lost}");

    let finish = |c: &mut Client, id: &str| {
        c.broker.0.activate_next(Duration::ZERO);
        c.good("panelkeel_profile_progress", &[("log_id", id)])["data"].clone()
    };
    let mail = [("code", "MAILNODE"), ("optional", r#"{"SpamFilter":1}"#)];
    let id = c.good("start_profile_activation", &mail)["data"]["log_id"].as_str().unwrap().to_owned();
    c.bad("start_profile_activation", &[("code", "STANDARD")]);
    let done = finish(&mut c, &id);
    assert_eq!([&done["running"], &done["problem"]], [&json!(0), &json!("")], "{done}");
    assert_eq!(c.good("get_current_profile", &[])["data"]["code"], "MAILNODE");
    for (role, on) in [("FTP", 0), ("DNS", 0), ("SpamFilter", 1), ("MailReceive", 1)] {
        assert_eq!(c.good("is_role_enabled", &[("role", role)])["data"]["enabled"], on, "{role}");
    }
    // Nobody can use what is gone, also not the administrator.
    let why = c.uapi_bad("alice", "Ftp/add_ftp", &[("user", "x"), ("pass", "a-long-password-1")]);
    assert!(why.contains("FTP"), "{why}");
    c.uapi_good(
        "alice",
        "Email/add_pop",
        &[("email", "x"), ("password", "a-long-password-1"), ("domain", "alice.example")],
    );
    let id = c.good("start_profile_activation", &[("code", "STANDARD")])["data"]["log_id"].as_str().unwrap().to_owned();
    assert_eq!(finish(&mut c, &id)["problem"], "");
    assert_eq!(c.good("is_role_enabled", &[("role", "FTP")])["data"]["enabled"], 1);
    let answer = c.uapi("alice", "Ftp/add_ftp", &[("user", "x"), ("pass", "a-long-password-1")]);
    assert_eq!(answer["status"], 1, "{answer}");

    c.assert_all_checked(panelkeel_admin::profile::FUNCTIONS.iter().map(|(n, _)| *n));
}
