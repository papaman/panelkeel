//! Tokens, sessions and account facts, against the published shapes.

use panelkeel_api::Params;
use panelkeel_proto::{Auth, Op, Reply, session};
use panelkeel_testing::Client;
use serde_json::{Value, json};

const FUNCTIONS: &[&str] = &[
    "ActiveSessions/list_active_sessions",
    "ResourceUsage/get_usages",
    "Tokens/create_full_access",
    "Tokens/list",
    "Tokens/rename",
    "Tokens/revoke",
    "Users/change_password",
    "Variables/get_user_information",
];

fn client() -> Client {
    let mut c = Client::new();
    c.good("addpkg", &[("name", "gold"), ("quota", "500"), ("maxsql", "3")]);
    c.good(
        "createacct",
        &[("username", "alice"), ("domain", "alice.example"), ("password", "first-pass"), ("plan", "gold")],
    );
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

#[test]
fn every_function_matches_the_documentation() {
    let mut c = client();
    // Nothing on this server answers to these three.
    for name in [".cpanel_root_directory", ".created_in_version", ".last_modified"] {
        c.accept("Variables/get_user_information", name);
    }
    // The published shape describes maps with any key this way.
    c.accept("Variables/get_user_information", ".additionalProperties");
    c.accept("Variables/get_user_information", ".mxcheck.alice.example");
    let all = c.uapi_good("alice", "Variables/get_user_information", &[]);
    assert_eq!((&all["disk_block_limit"], &all["maximum_databases"]), (&json!(512000), &json!(3)));
    assert_eq!(all["maximum_ftp_accounts"], "unlimited");
    assert_eq!(
        c.uapi("alice", "Variables/get_user_information", &[("name-1", "home"), ("name-2", "domain")])["data"],
        json!({"home": "/home/alice", "domain": "alice.example"})
    );
    c.uapi_bad("alice", "Variables/get_user_information", &[("name", "created_in_version")]);

    // There are no screens to link to.
    c.accept("ResourceUsage/get_usages", ".url");
    // Documented as null when there is none.
    c.accept("ResourceUsage/get_usages", ".error");
    let usage = c.uapi_good("alice", "ResourceUsage/get_usages", &[]);
    assert_eq!((&usage[0]["usage"], &usage[0]["maximum"]), (&json!(14 << 20), &json!(500 << 20)));

    c.uapi_good("alice", "Tokens/create_full_access", &[("name", "one")]);
    c.uapi_good(
        "alice",
        "Tokens/create_full_access",
        &[("name", "two"), ("expires_at", "4102444800"), ("readonly", "1")],
    );
    c.uapi_bad("alice", "Tokens/create_full_access", &[("name", "one")]);
    c.uapi_bad("alice", "Tokens/create_full_access", &[("name", "no spaces")]);
    c.uapi_bad("alice", "Tokens/create_full_access", &[("name", "old"), ("expires_at", "1000")]);
    c.uapi_good("alice", "Tokens/rename", &[("name", "one"), ("new_name", "uno")]);
    c.uapi_bad("alice", "Tokens/rename", &[("name", "two"), ("new_name", "uno")]);
    let tokens = c.uapi_good("alice", "Tokens/list", &[]);
    assert_eq!(
        (&tokens[0]["name"], &tokens[0]["readonly"], &tokens[0]["expires_at"]),
        (&json!("two"), &json!(1), &json!(4102444800u64))
    );
    assert_eq!(
        (&tokens[1]["name"], &tokens[1]["readonly"], &tokens[1]["expires_at"]),
        (&json!("uno"), &json!(0), &Value::Null)
    );
    assert_eq!(c.uapi_good("bob", "Tokens/list", &[]), json!([]));
    assert_eq!(c.uapi_good("alice", "Tokens/revoke", &[("name", "uno")]), 1);
    assert_eq!(c.uapi_good("alice", "Tokens/revoke", &[("name", "never-existed")]), 1);

    let (session, _) = sign_in(&c);
    let list = answer(&c, "ActiveSessions/list_active_sessions", "alice", &session);
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    assert_eq!((&list["data"][0]["is_current"], &list["data"][1]["is_current"]), (&json!(1), &json!(0)));
    assert_eq!((&list["data"][0]["ip_address"], &list["data"][0]["is_possessed"]), (&json!("192.0.2.7"), &json!(0)));
    c.uapi_good("alice", "ActiveSessions/list_active_sessions", &[]);

    c.uapi_bad("alice", "Users/change_password", &[("oldpass", "wrong-pass"), ("newpass", "second-pass")]);
    let both = [("oldpass", "first-pass"), ("newpass", "second-pass")];
    c.uapi_bad("alice", "Users/change_password", &[both[0], both[1], ("enablemysql", "1")]);
    // Documented as null, though its type says object.
    c.accept("Users/change_password", ": null is not object");
    c.uapi_good("alice", "Users/change_password", &both);
    assert_eq!(answer(&c, "Tokens/list", "alice", &session), "denied", "its sessions ended");

    c.assert_all_checked(FUNCTIONS.iter().copied());
    for f in FUNCTIONS {
        assert!(panelkeel_uapi::functions().any(|n| n == *f), "{f}");
    }
}

/// Two sessions of alice.
fn sign_in(c: &Client) -> (Auth, Auth) {
    let one = || {
        let service = session::Service::Customer;
        let ip = "192.0.2.7".parse().unwrap();
        let auth = Auth::Password { user: "alice".into(), password: "first-pass".into(), service, ip };
        let request = panelkeel_proto::Request { auth, op: Op::Session(session::Op::SignIn) };
        match c.broker.0.handle(request, false) {
            Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) => {
                Auth::Session { id: id.0, security_token: security_token.0, service, ip }
            }
            other => panic!("{other:?}"),
        }
    };
    (one(), one())
}

fn answer(c: &Client, function: &str, user: &str, auth: &Auth) -> Value {
    let (module, name) = function.split_once('/').unwrap();
    let auth = || serde_json::from_value(serde_json::to_value(auth).unwrap()).unwrap();
    match panelkeel_uapi::dispatch(module, name, user, &Params::default(), &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(a) => a,
        panelkeel_uapi::Response::AccessDenied => json!("denied"),
    }
}

#[test]
fn customers_reach_only_their_own_account() {
    let c = client();
    let (session, _) = sign_in(&c);
    for f in FUNCTIONS {
        // These need parameters; the broker's own tests cover them.
        if f.starts_with("Tokens/") && *f != "Tokens/list" || f.starts_with("Users/") {
            continue;
        }
        assert_eq!(answer(&c, f, "alice", &session)["status"], 1, "{f}");
        assert_eq!(answer(&c, f, "bob", &session)["status"], 0, "{f}");
        assert_eq!(answer(&c, f, "root", &session)["status"], 0, "{f}");
    }
}

#[test]
fn output_controls_and_their_metadata() {
    let mut c = client();
    for name in ["b", "a", "c"] {
        c.uapi_good("alice", "Tokens/create_full_access", &[("name", name)]);
    }
    let query = [
        ("api.sort", "1"),
        ("api.sort_column", "name"),
        ("api.sort_reverse", "1"),
        ("api.paginate", "1"),
        ("api.paginate_size", "2"),
    ];
    let page = c.uapi("alice", "Tokens/list", &query);
    assert_eq!((&page["data"][0]["name"], &page["data"][1]["name"]), (&json!("c"), &json!("b")));
    assert_eq!(
        (&page["metadata"]["paginate"]["total_results"], &page["metadata"]["transformed"]),
        (&json!(3), &json!(1))
    );
    let answer = c.uapi("alice", "Tokens/list", &[("api.columns", "1")]);
    assert!(answer["warnings"][0].as_str().unwrap().contains("api.columns"));
    c.uapi_bad("alice", "Tokens/list", &[("api.filter", "1")]);
}

#[test]
fn webmail_sessions() {
    let mut c = Client::new();
    for user in ["alice", "eve"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c.uapi_good("alice", "Email/add_pop", &[("email", "info"), ("password", "one-Secret-1")]);
    let info = [("login", "info"), ("domain", "alice.example")];
    let with = |more: (&'static str, &'static str)| [info[0], info[1], more];

    let made =
        c.uapi_good("alice", "Session/create_webmail_session_for_mail_user", &with(("remote_address", "192.0.2.1")));
    assert!(made["session"].as_str().unwrap().starts_with("info@alice.example:"), "{made}");
    assert!(made["token"].as_str().unwrap().starts_with("/cpsess"), "{made}");
    c.uapi_good("alice", "Session/create_webmail_session_for_self", &[]);
    c.uapi_good(
        "alice",
        "Session/create_webmail_session_for_mail_user_check_password",
        &with(("password", "one-Secret-1")),
    );
    let checked = "Session/create_webmail_session_for_mail_user_check_password";
    c.uapi_bad("alice", checked, &with(("password", "wrong")));
    c.uapi_bad("eve", checked, &with(("password", "one-Secret-1")));
    c.uapi_bad("eve", "Session/create_webmail_session_for_mail_user", &info);
    c.uapi_bad("alice", "Session/create_webmail_session_for_mail_user", &with(("remote_address", "x")));
    c.uapi_bad(
        "alice",
        "Session/create_webmail_session_for_mail_user",
        &[("login", "no"), ("domain", "alice.example")],
    );
    c.uapi("alice", "Email/suspend_login", &[("email", "info@alice.example")]);
    c.uapi_bad("alice", "Session/create_webmail_session_for_mail_user", &info);

    let refused = c.uapi_bad("alice", "Session/create_temp_user", &[]);
    assert!(refused.contains("sign in on their own"), "{refused}");

    let apps = c.uapi_good("alice", "WebmailApps/list_webmail_apps", &[]);
    assert_eq!(apps[0]["id"], "roundcube");
    c.assert_all_checked([
        "Session/create_webmail_session_for_mail_user",
        "Session/create_webmail_session_for_mail_user_check_password",
        "Session/create_webmail_session_for_self",
        "WebmailApps/list_webmail_apps",
    ]);
}
