//! `DirectoryPrivacy`, `DirectoryIndexes` and `SSH`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::{folders, ssh};
use serde_json::{Value, json};
use std::path::PathBuf;

const A: &str = "alice";

fn client() -> (Client, PathBuf) {
    let mut c = Client::new();
    c.good("addpkg", &[("name", "shell"), ("hasshell", "1")]);
    c.good("createacct", &[("username", A), ("domain", "alice.example"), ("plan", "shell")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut home = PathBuf::new();
    c.system(|s| home = s.files.0.home(A, "/home/alice").root);
    (c, home)
}

fn api2(c: &Client, module: &str, function: &str, pairs: &[(&str, &str)]) -> Value {
    let params = panelkeel_api::Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let auth = || panelkeel_proto::Auth::LocalRoot;
    match panelkeel_uapi::api2::dispatch(module, function, A, &params, &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(a) => a["cpanelresult"].clone(),
        panelkeel_uapi::Response::AccessDenied => panic!("denied"),
    }
}

fn all_checked(c: &Client, module: &str, functions: &[(&str, panelkeel_uapi::Handler)]) {
    let names: Vec<_> = functions.iter().map(|(f, _)| format!("{module}/{f}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn passwords_for_folders() {
    let (mut c, home) = client();
    let c = &mut c;
    let dir = ("dir", "public_html");
    let off = c.uapi_good(A, "DirectoryPrivacy/is_directory_protected", &[dir]);
    assert_eq!((&off["protected"], &off["auth_type"]), (&json!(0), &json!("None")));
    let on = [dir, ("enabled", "1"), ("authname", "Members only")];
    c.uapi_bad(A, "DirectoryPrivacy/configure_directory_protection", &on[..2]);
    c.uapi_bad(A, "DirectoryPrivacy/configure_directory_protection", &[dir]);
    let state = c.uapi_good(A, "DirectoryPrivacy/configure_directory_protection", &on);
    assert_eq!((&state["protected"], &state["auth_name"]), (&json!(1), &json!("Members only")));
    assert_eq!(state["passwd_file"], "/home/alice/.htpasswds/public_html/passwd");

    c.uapi_bad(A, "DirectoryPrivacy/add_user", &[dir, ("user", "visitor")]);
    c.uapi_bad(A, "DirectoryPrivacy/add_user", &[dir, ("user", "a:b"), ("password", "secret words")]);
    c.uapi_good(A, "DirectoryPrivacy/add_user", &[dir, ("user", "visitor"), ("password", "secret words")]);
    let text = std::fs::read_to_string(home.join(".htpasswds/public_html/passwd")).unwrap();
    assert!(text.starts_with("visitor:$6$") && !text.contains("secret"), "{text}");
    assert_eq!(c.uapi_good(A, "DirectoryPrivacy/list_users", &[dir]), json!(["visitor"]));
    for function in ["listuser", "listusers"] {
        assert_eq!(api2(c, "Htaccess", function, &[dir])["data"], json!([{ "user": "visitor" }]));
    }
    c.uapi_good(A, "DirectoryPrivacy/delete_user", &[dir, ("user", "visitor")]);
    assert_eq!(c.uapi_good(A, "DirectoryPrivacy/list_users", &[dir]), json!([]));

    let around = c.uapi_good(A, "DirectoryPrivacy/list_directories", &[("dir", "/home/alice")]);
    let children = around["children"].as_array().unwrap();
    let child = children.iter().find(|c| c["path"] == "/home/alice/public_html").unwrap();
    assert_eq!(child["state"]["protected"], 1);
    c.uapi_good(A, "DirectoryPrivacy/configure_directory_protection", &[dir, ("enabled", "0")]);
    assert_eq!(c.uapi_good(A, "DirectoryPrivacy/is_directory_protected", &[dir])["protected"], 0);
    for outside in ["/home/bob", "../bob", "/etc"] {
        c.uapi_bad(A, "DirectoryPrivacy/is_directory_protected", &[("dir", outside)]);
    }
    all_checked(c, "DirectoryPrivacy", folders::PRIVACY);
}

/// Lines of the web server's log: this visitor, from so many places.
fn sign_ins(user: &str, path: &str, places: std::ops::Range<u8>, minutes_ago: i64, code: u16) -> String {
    let at = (chrono::Local::now() - chrono::Duration::minutes(minutes_ago)).format("%d/%b/%Y:%H:%M:%S %z");
    let line = |n: u8| format!("203.0.113.{n} - {user} [{at}] \"GET {path} HTTP/1.1\" {code} 10 \"-\" \"Mozilla\"\n");
    places.map(line).collect()
}

#[test]
fn leech_protection() {
    let (mut c, home) = client();
    let c = &mut c;
    std::fs::create_dir_all(home.join("public_html/members/deep")).unwrap();
    let dir = ("dir", "public_html/members");
    let logins = ("logins", "2");
    let close = [dir, logins, ("action", "close"), ("email", "owner@alice.example")];
    let why = c.uapi_bad(A, "PanelKeelFiles/set_leech_protection", &close);
    assert!(why.to_string().contains("nobody for a password"), "{why}");
    c.uapi_good(
        A,
        "DirectoryPrivacy/configure_directory_protection",
        &[dir, ("enabled", "1"), ("authname", "Members")],
    );
    for user in ["ann", "ben", "cat"] {
        c.uapi_good(A, "DirectoryPrivacy/add_user", &[dir, ("user", user), ("password", "secret words")]);
    }
    let url = |to: &'static str| [dir, logins, ("action", "redirect"), ("url", to)];
    for bad in [
        &[dir, ("logins", "0"), close[2]][..],
        &[dir, logins, ("action", "tell")],
        &[dir, logins, ("action", "tell"), ("email", "x\ny")],
        &[dir, logins, ("action", "close"), ("url", "https://x.example/")],
        &[dir, logins, ("action", "other")],
        &[dir, logins, ("action", "redirect")],
        &url("https://alice.example/members/stop.html"),
        &url("http://WWW.alice.example/%6dembers/"),
        &url("javascript:alert(1)"),
        &url("https://x.example/\nRequire all granted"),
        &[("dir", "../bob"), logins, close[2]],
        &[("dir", "/home/alice"), logins, close[2]],
    ] {
        c.uapi_bad(A, "PanelKeelFiles/set_leech_protection", bad);
    }
    let set = c.uapi_good(A, "PanelKeelFiles/set_leech_protection", &close);
    assert_eq!((&set["enabled"], &set["logins"], &set["action"]), (&json!(1), &json!(2), &json!("close")));
    let around = c.uapi_good(A, "DirectoryProtection/list_directories", &[("dir", "public_html")]);
    assert_eq!(around["children"][0]["state"]["has_leech_protection"], 1);
    assert_eq!(around["current"]["state"]["has_leech_protection"], 0);

    let count = |c: &Client, more: &str| {
        c.system(|s| s.stats.logs.entry("alice.example".to_owned()).or_default().push_str(more));
        c.broker.0.count_visits();
    };
    let look = |c: &mut Client| c.uapi_good(A, "PanelKeelFiles/get_leech_protection", &[dir]);
    count(
        c,
        &[
            sign_ins("ann", "/members/deep/x", 1..3, 0, 200),
            // The same places again, too long ago, refused, elsewhere, and names that are none.
            sign_ins("ann", "/members/", 1..3, 1, 304),
            sign_ins("ann", "/members/", 10..20, 130, 200),
            sign_ins("ann", "/members/", 10..20, 0, 401),
            sign_ins("ann", "/members/../else", 10..20, 0, 200),
            sign_ins("ann", "/membersonly/", 10..20, 0, 200),
            sign_ins("-", "/members/", 10..20, 0, 200),
            sign_ins("a b", "/members/", 10..20, 0, 200),
            sign_ins("ben", "/%6dembers/x", 1..3, 0, 200),
        ]
        .concat(),
    );
    assert_eq!(look(c)["closed"], json!([]));
    count(c, &sign_ins("ben", "//members/./x", 3..4, 0, 200));
    assert_eq!(look(c)["closed"], json!(["ben"]));
    let messages = |c: &Client| {
        let mut all = Vec::new();
        c.system(|s| all = s.server.now.lock().unwrap().messages.clone());
        all
    };
    let told = messages(c);
    let (to, text) = told.last().unwrap();
    assert!(to == "owner@alice.example" && text.contains("ben") && text.contains("closed now"), "{to} {text}");
    // The new password works, and what was counted before is over.
    c.uapi_good(A, "DirectoryPrivacy/add_user", &[dir, ("user", "ben"), ("password", "other words")]);
    count(c, &sign_ins("ben", "/members/", 1..3, 0, 200));
    assert_eq!(look(c)["closed"], json!([]));

    let away = "https://alice.example/stop.html";
    c.uapi_good(A, "PanelKeelFiles/set_leech_protection", &url(away));
    count(c, &sign_ins("cat", "/members/", 1..4, 0, 200));
    let now = look(c);
    assert_eq!(now["over"][0]["user"], "cat");
    let file = home.join("public_html/members/.htaccess");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("^(cat)$") && text.contains(away), "{text}");
    let gone = c.uapi_good(A, "PanelKeelFiles/delete_leech_protection", &[dir]);
    assert_eq!((&gone["enabled"], &gone["action"]), (&json!(0), &json!("")));
    assert!(!std::fs::read_to_string(&file).unwrap().contains("PanelKeel"));
    c.uapi_bad(A, "PanelKeelFiles/delete_leech_protection", &[dir]);
}

#[test]
fn lists_of_files() {
    let (mut c, _) = client();
    let c = &mut c;
    let dir = ("dir", "public_html");
    assert_eq!(c.uapi_good(A, "DirectoryIndexes/get_indexing", &[dir]), "inherit");
    for kind in ["disabled", "standard", "fancy", "inherit", "disabled"] {
        assert_eq!(c.uapi_good(A, "DirectoryIndexes/set_indexing", &[dir, ("type", kind)]), kind);
        assert_eq!(c.uapi_good(A, "DirectoryIndexes/get_indexing", &[dir]), kind);
    }
    c.uapi_bad(A, "DirectoryIndexes/set_indexing", &[dir, ("type", "other")]);
    let around = c.uapi_good(A, "DirectoryIndexes/list_directories", &[dir]);
    assert_eq!(around["current"]["state"]["index_type"], "disabled");
    all_checked(c, "DirectoryIndexes", folders::INDEXES);
}

#[test]
fn ssh_keys() {
    let (mut c, home) = client();
    let c = &mut c;
    // Documented: only for a key without a passphrase.
    c.accept("SSH/genkey", ".warnings: missing");
    // Documented in words: null without the parameter, and null for a private key.
    c.accept("SSH/delkey", ".leave_authorized: null is not integer");
    c.accept("SSH/listkeys", ".auth: null fits none");
    assert_eq!(c.uapi_good(A, "SSH/get_port", &[])["port"], 22);
    let shell = c.uapi_good(A, "SSH/get_shell", &[]);
    assert_eq!(
        (&shell["has_terminal_access"], &shell["shell"]),
        (&json!(true), &json!("/usr/libexec/panelkeel/jailshell"))
    );
    assert_eq!(c.uapi_good("bob", "SSH/get_shell", &[])["has_terminal_access"], false);

    c.uapi_bad(A, "SSH/genkey", &[("type", "dsa")]);
    c.uapi_bad(A, "SSH/genkey", &[("bits", "1024")]);
    c.uapi_bad(A, "SSH/genkey", &[("bits", "many")]);
    let small = ("bits", "2048");
    let closed = c.uapi_good(A, "SSH/genkey", &[small, ("name", "work"), ("passphrase", "open sesame")]);
    assert_eq!(closed.get("warnings"), None);
    assert!(c.uapi_good(A, "SSH/genkey", &[small])["warnings"].is_string());

    let public = c.uapi_good(A, "SSH/listkeys", &[("pub", "1")]);
    assert_eq!(public.as_array().unwrap().len(), 2);
    let row = |list: &Value| list.as_array().unwrap().iter().find(|k| k["name"] == "id_rsa").unwrap().clone();
    assert_eq!((&row(&public)["authstatus"], &row(&public)["key"]), (&json!("not authorized"), &json!("id_rsa.pub")));
    let private = c.uapi_good(A, "SSH/listkeys", &[]);
    assert_eq!((&row(&private)["haspub"], &row(&private)["auth"]), (&json!(1), &Value::Null));

    let done = api2(c, "SSH", "authkey", &[("key", "id_rsa"), ("action", "authorize")]);
    assert_eq!(done["data"][0]["status"], "authorized", "{done}");
    assert_eq!(row(&c.uapi_good(A, "SSH/listkeys", &[("types", "pub")]))["auth"], 1);
    assert!(api2(c, "SSH", "authkey", &[("key", "id_rsa"), ("action", "open")])["error"].is_string());

    let text = c.uapi_good(A, "SSH/fetchkey", &[("name", "../id_rsa"), ("pub", "1")]);
    assert_eq!(text[0]["name"], "id_rsa.pub");
    assert!(text[0]["key"].as_str().unwrap().starts_with("ssh-rsa "));
    c.uapi_bad(A, "SSH/fetchkey", &[("name", "..")]);
    let secret = c.uapi_good(A, "SSH/fetchkey", &[("name", "id_rsa")])[0]["key"].as_str().unwrap().to_owned();

    // Documented: leaving out the name chooses one.
    let brought = api2(c, "SSH", "importkey", &[("name", "brought"), ("key", &secret)]);
    assert_eq!(brought["data"], json!([{ "name": "brought" }]), "{brought}");
    let made = api2(c, "SSH", "genkey", &[small, ("name", "third")]);
    assert_eq!(made["data"][0]["result"], 1, "{made}");
    assert!(made["data"][0]["reason"].as_str().unwrap().contains("/home/alice/.ssh/third"));
    assert_eq!(api2(c, "SSH", "genkey_legacy", &[small, ("name", "fourth")])["event"]["result"], 1);

    let gone = c.uapi_good(A, "SSH/delkey", &[("name", "id_rsa.pub"), ("leave_authorized", "1")]);
    assert_eq!(gone[0]["leave_authorized"], 1);
    assert!(std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap().contains("ssh-rsa"));
    c.uapi_good(A, "SSH/delkey", &[("name", "brought"), ("pub", "1")]);
    let left = std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap_or_default();
    assert!(!left.contains("ssh-rsa"), "{left}");
    assert!(home.join(".ssh/id_rsa").exists());
    c.uapi_bad(A, "SSH/delkey", &[("name", "nothing")]);
    all_checked(c, "SSH", ssh::FUNCTIONS);
}
