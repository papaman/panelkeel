//! `Ftp`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::ftp::FUNCTIONS;
use serde_json::{Value, json};
use std::path::PathBuf;

const A: &str = "alice";
const NULL: &[&str] = &[
    "add_ftp",
    "delete_ftp",
    "ftp_exists",
    "kill_session",
    "passwd",
    "set_anonymous_ftp",
    "set_anonymous_ftp_incoming",
    "set_homedir",
    "set_quota",
    "set_welcome_message",
];

fn client() -> (Client, PathBuf) {
    let mut c = Client::new();
    // The shape is an object, and nothing says what is in it.
    for name in NULL {
        c.accept(&format!("Ftp/{name}"), ": null is not object");
    }
    c.good("addpkg", &[("name", "two"), ("maxftp", "2"), ("quota", "500")]);
    c.good("createacct", &[("username", A), ("domain", "alice.example"), ("plan", "two")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut home = PathBuf::new();
    c.system(|s| home = s.files.0.home(A, "/home/alice").root);
    (c, home)
}

fn api2(c: &Client, function: &str, pairs: &[(&str, &str)]) -> Value {
    let params = panelkeel_api::Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let auth = || panelkeel_proto::Auth::LocalRoot;
    match panelkeel_uapi::api2::dispatch("Ftp", function, A, &params, &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(a) => a["cpanelresult"].clone(),
        panelkeel_uapi::Response::AccessDenied => panic!("denied"),
    }
}

#[test]
fn every_function_matches_the_documentation() {
    let (mut c, home) = client();
    let c = &mut c;
    let web = ("user", "web");
    let pass = ("pass", "a long password");
    c.uapi_bad(A, "Ftp/add_ftp", &[web]);
    c.uapi_bad(A, "Ftp/add_ftp", &[web, pass, ("pass_hash", "$6$a$b")]);
    c.uapi_bad(A, "Ftp/add_ftp", &[web, pass, ("domain", "bob.example")]);
    c.uapi_good(A, "Ftp/add_ftp", &[("user", "we.b"), pass, ("quota", "42")]);
    // Documented: dots go, and the folder has the login's name.
    assert!(home.join("web").is_dir());
    assert_eq!(std::fs::read_to_string(home.join("web/.ftpquota")).unwrap(), "0 0\n");
    c.uapi_bad(A, "Ftp/add_ftp", &[web, pass]);
    c.uapi_good(A, "Ftp/ftp_exists", &[web]);
    c.uapi_bad(A, "Ftp/ftp_exists", &[("user", "nobody")]);
    c.uapi_bad("bob", "Ftp/ftp_exists", &[("user", "web@alice.example")]);
    assert_eq!(c.uapi_good(A, "Ftp/get_quota", &[("account", "web")]), "42");

    std::fs::write(home.join("web/file"), vec![1; 2 << 20]).unwrap();
    // The example in the documentation has an account without this folder.
    c.accept("Ftp/list_ftp_with_disk", ".htmldir: null is not string");
    let all = c.uapi_good(A, "Ftp/list_ftp_with_disk", &[]);
    assert_eq!((&all[0]["accttype"], &all[0]["diskquota"]), (&json!("main"), &json!("500.00")));
    let row = &all[1];
    assert_eq!((&row["login"], &row["serverlogin"]), (&json!("web"), &json!("web@alice.example")));
    assert_eq!(
        (&row["diskused"], &row["_diskquota"], &row["dir"]),
        (&json!("2.00"), &json!("42.00"), &json!("/home/alice/web"))
    );
    let list = c.uapi_good(A, "Ftp/list_ftp", &[("skip_acct_types", "main|anonymous")]);
    assert_eq!(list, json!([{ "homedir": "/home/alice/web", "type": "sub", "user": "web" }]));
    c.uapi_bad(A, "Ftp/list_ftp", &[("include_acct_types", "other")]);

    c.uapi_good(A, "Ftp/set_quota", &[web, ("quota", "5")]);
    assert_eq!(std::fs::read_to_string(home.join("web/.ftpquota")).unwrap(), "1 2097152\n");
    c.uapi_good(A, "Ftp/set_quota", &[web, ("kill", "1"), ("quota", "5")]);
    assert_eq!(c.uapi_good(A, "Ftp/get_quota", &[("account", "web")]), "unlimited");
    c.uapi_bad(A, "Ftp/set_quota", &[web, ("quota", "some")]);
    c.uapi_good(A, "Ftp/passwd", &[web, ("pass", "another password")]);
    c.uapi_bad(A, "Ftp/passwd", &[("user", "nobody"), pass]);
    c.uapi_good(A, "Ftp/set_homedir", &[web, ("homedir", "sites/one")]);
    assert!(home.join("sites/one").is_dir());
    c.uapi_bad(A, "Ftp/set_homedir", &[web, ("homedir", "../bob")]);
    std::fs::write(home.join("plain"), "").unwrap();
    c.uapi_bad(A, "Ftp/set_homedir", &[web, ("homedir", "plain")]);
    assert_eq!(c.uapi_good(A, "Ftp/list_ftp", &[])[1]["homedir"], "/home/alice/sites/one", "the old one stays");

    assert_eq!(c.uapi_good(A, "Ftp/get_ftp_daemon_info", &[])["enabled"], 1);
    assert_eq!(c.uapi_good(A, "Ftp/get_port", &[])["port"], 21);
    assert_eq!(c.uapi_good(A, "Ftp/server_name", &[]), "pure-ftpd");
    assert_eq!(c.uapi_good(A, "Ftp/get_welcome_message", &[]), "");
    c.uapi_good(A, "Ftp/set_welcome_message", &[("message", "Hello")]);
    assert_eq!(c.uapi_good(A, "Ftp/get_welcome_message", &[]), "Hello");
    for function in ["allows_anonymous_ftp", "allows_anonymous_ftp_incoming"] {
        assert_eq!(c.uapi_good(A, &format!("Ftp/{function}"), &[])["allows"], 0);
    }
    c.uapi_good(A, "Ftp/set_anonymous_ftp", &[("set", "1")]);
    assert_eq!(c.uapi_good(A, "Ftp/allows_anonymous_ftp", &[])["allows"], 1);
    assert_eq!(c.uapi_good("bob", "Ftp/allows_anonymous_ftp", &[])["allows"], 0);
    assert!(home.join("public_ftp").is_dir());
    c.uapi_good(A, "Ftp/set_anonymous_ftp", &[("set", "0")]);
    assert_eq!(c.uapi_good(A, "Ftp/allows_anonymous_ftp", &[])["allows"], 0);
    c.uapi_good(A, "Ftp/set_anonymous_ftp_incoming", &[("set", "0")]);
    c.uapi_bad(A, "Ftp/set_anonymous_ftp_incoming", &[("set", "1")]);

    // The first user of the pretended system.
    let uid = 1001;
    let open = panelkeel_proto::ftp::Session {
        pid: 77,
        login: "web@alice.example".into(),
        since: 1_700_000_000,
        state: panelkeel_proto::ftp::State::Upload,
        file: "a.zip".into(),
        from: "192.0.2.7".into(),
    };
    c.system(|s| s.ftp.sessions.push((uid, open)));
    assert_eq!(c.uapi_good(A, "Ftp/list_sessions", &[])[0]["status"], "UL");
    assert_eq!(api2(c, "listftpsessions", &[])["data"][0]["pid"], "77");
    assert_eq!(c.uapi_good("bob", "Ftp/list_sessions", &[]), json!([]));
    c.uapi_good("bob", "Ftp/kill_session", &[]);
    c.uapi_good(A, "Ftp/kill_session", &[("login", "web@alice.example")]);
    assert_eq!(c.uapi_good(A, "Ftp/list_sessions", &[]), json!([]));

    let ok = json!([{ "reason": "OK", "result": 1 }]);
    assert_eq!(api2(c, "addftp", &[("user", "all"), pass])["data"], ok);
    assert!(api2(c, "addftp", &[("user", "third"), pass])["error"].as_str().unwrap().contains("package"));
    assert_eq!(api2(c, "listftp", &[])["data"][1]["homedir"], "/home/alice");
    assert_eq!(api2(c, "setquota", &[("user", "all"), ("quota", "9")])["data"], ok);
    assert_eq!(api2(c, "passwd", &[("user", "all"), ("pass", "yet another one")])["data"], ok);
    let row = api2(c, "listftpwithdisk", &[("include_acct_types", "sub"), ("dirhtml", "x")])["data"][0].clone();
    assert_eq!((&row["_diskquota"], &row["htmldir"]), (&json!(9.0), &json!("x/home/alice")));
    c.uapi_bad(A, "Ftp/delete_ftp", &[("user", "all"), ("destroy", "1")]);
    assert_eq!(api2(c, "delftp", &[("user", "all"), ("destroy", "0")])["data"], ok);
    c.uapi_good(A, "Ftp/delete_ftp", &[web, ("destroy", "1")]);
    assert!(!home.join("sites/one").exists() && home.join("sites").exists());

    let names: Vec<_> = FUNCTIONS.iter().map(|(f, _)| format!("Ftp/{f}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}
