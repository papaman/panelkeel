//! `Mysql`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::mysql::FUNCTIONS;
use serde_json::json;

/// Functions whose `data` the documentation describes as null, though its type says object.
const NULL: &[&str] = &[
    "add_host",
    "add_host_note",
    "create_database",
    "create_user",
    "delete_database",
    "delete_host",
    "delete_user",
    "rename_database",
    "rename_user",
    "revoke_access_to_database",
    "set_privileges_on_database",
    "update_privileges",
];

fn client() -> Client {
    let mut c = Client::new();
    for name in NULL {
        c.accept(&format!("Mysql/{name}"), ": null is not object");
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

#[test]
fn databases_and_users_match_the_documentation() {
    let mut c = client();
    let c = &mut c;
    let limits = c.uapi_good("alice", "Mysql/get_restrictions", &[]);
    assert_eq!(limits, json!({"prefix": "alice_", "max_database_name_length": 64, "max_username_length": 47}));
    assert_eq!(c.uapi_good("alice", "Mysql/get_server_information", &[])["version"], "10.11.14");
    assert_eq!(c.uapi_good("alice", "Mysql/locate_server", &[])["is_remote"], 0);
    assert_eq!(c.uapi_good("alice", "Mysql/get_host_notes", &[]), json!({}));
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[]), json!([]));

    c.uapi_good("alice", "Mysql/create_database", &[("name", "newdb"), ("prefix-size", "16")]);
    c.uapi_good("alice", "Mysql/create_database", &[("name", "alice_two")]);
    c.uapi_good("alice", "Mysql/create_user", &[("name", "dbuser"), ("password", "12345luggage")]);
    c.uapi_bad("alice", "Mysql/create_user", &[("name", "dbuser"), ("password", "12345luggage")]);
    c.uapi_bad("alice", "Mysql/create_database", &[("name", "x"), ("prefix-size", "9")]);

    let pair = [("database", "alice_newdb"), ("user", "alice_dbuser")];
    let set = |p| [pair[0], pair[1], ("privileges", p)];
    assert_eq!(c.uapi_good("alice", "Mysql/get_privileges_on_database", &pair), json!([]));
    c.uapi_bad("alice", "Mysql/set_privileges_on_database", &pair);
    c.uapi_bad("alice", "Mysql/set_privileges_on_database", &set("SELECT,SUPER"));
    c.uapi_good("alice", "Mysql/set_privileges_on_database", &set("DELETE,UPDATE,CREATE,ALTER"));
    let now = c.uapi_good("alice", "Mysql/get_privileges_on_database", &pair);
    assert_eq!(now, json!(["ALTER", "CREATE", "DELETE", "UPDATE"]));
    c.uapi_good("alice", "Mysql/set_privileges_on_database", &set("ALL PRIVILEGES"));
    assert_eq!(c.uapi_good("alice", "Mysql/get_privileges_on_database", &pair), json!(["ALL PRIVILEGES"]));
    c.uapi_good("alice", "Mysql/update_privileges", &[]);

    let databases = c.uapi_good("alice", "Mysql/list_databases", &[]);
    assert_eq!(databases[0], json!({"database": "alice_newdb", "disk_usage": 16384, "users": ["alice_dbuser"]}));
    assert_eq!(databases[1]["users"], json!([]));
    let users = c.uapi_good("alice", "Mysql/list_users", &[]);
    assert_eq!(users, json!([{"user": "alice_dbuser", "shortuser": "dbuser", "databases": ["alice_newdb"]}]));

    c.uapi_good("alice", "Mysql/check_database", &[("name", "alice_newdb")]);
    c.uapi_good("alice", "Mysql/repair_database", &[("name", "alice_newdb")]);
    c.uapi_good("alice", "Mysql/dump_database_schema", &[("dbname", "alice_newdb")]);
    let routines = c.uapi_good("alice", "Mysql/list_routines", &[("database_user", "alice_dbuser")]);
    assert_eq!(routines[0], "alice_newdb.by_alice_dbuser");

    let password = [("user", "alice_dbuser"), ("password", "another-one")];
    assert_eq!(c.uapi_good("alice", "Mysql/set_password", &password), json!({"failures": []}));
    c.uapi_good("alice", "Mysql/rename_user", &[("oldname", "alice_dbuser"), ("newname", "alice_me")]);
    c.uapi_bad("alice", "Mysql/rename_database", &[("oldname", "alice_newdb"), ("newname", "shop")]);
    c.uapi_good("alice", "Mysql/rename_database", &[("oldname", "alice_newdb"), ("newname", "alice_shop")]);
    let databases = c.uapi_good("alice", "Mysql/list_databases", &[]);
    assert_eq!(databases[0]["users"], json!(["alice_me"]));

    c.uapi_good("alice", "Mysql/revoke_access_to_database", &[("database", "alice_shop"), ("user", "alice_me")]);
    c.uapi_good("alice", "Mysql/delete_user", &[("name", "alice_me")]);
    c.uapi_good("alice", "Mysql/delete_database", &[("name", "alice_shop")]);
    c.uapi_bad("alice", "Mysql/delete_database", &[("name", "alice_shop")]);

    let made = c.uapi_good("alice", "Mysql/setup_db_and_user", &[("prefix", "wp")]);
    assert!(made["database"].as_str().unwrap().starts_with("alice_wp_"));
    c.uapi_bad("alice", "Mysql/setup_db_and_user", &[("prefix", "toolong")]);

    let host = ("host", "192.0.2.0/24");
    c.uapi_bad("alice", "Mysql/add_host_note", &[host, ("note", "office")]);
    c.uapi_good("alice", "Mysql/add_host", &[host]);
    c.uapi_good("alice", "Mysql/add_host_note", &[host, ("note", "office")]);
    assert_eq!(c.uapi_good("alice", "Mysql/get_host_notes", &[]), json!({"192.0.2.0/24": "office"}));
    c.uapi_good("alice", "Mysql/delete_host", &[host]);
    let checked: Vec<String> = FUNCTIONS.iter().map(|(n, _)| format!("Mysql/{n}")).collect();
    c.assert_all_checked(checked.iter().map(String::as_str));
}

#[test]
fn the_record_decides_not_the_name() {
    let mut c = client();
    c.uapi_good("alice", "Mysql/create_database", &[("name", "shop")]);
    c.uapi_good("alice", "Mysql/create_user", &[("name", "app"), ("password", "12345luggage")]);
    c.uapi_bad("bob", "Mysql/delete_database", &[("name", "alice_shop")]);
    c.uapi_bad("bob", "Mysql/set_password", &[("user", "alice_app"), ("password", "stolen-pass")]);
    c.uapi_bad("bob", "Mysql/dump_database_schema", &[("dbname", "alice_shop")]);
    assert_eq!(c.uapi_good("bob", "Mysql/list_databases", &[]), json!([]));
    assert_eq!(c.uapi_good("bob", "Mysql/list_users", &[]), json!([]));
    assert_eq!(c.uapi_good("bob", "Mysql/list_routines", &[]), json!([]));
    c.uapi_bad("nobody", "Mysql/list_users", &[]);
}

#[test]
fn hosts_apply_to_every_user_of_the_account_and_no_other() {
    let mut c = client();
    let hosts = |c: &Client, user: &str| {
        let mut all = vec![];
        c.system(|s| all = s.db.hosts.get(user).cloned().unwrap_or_default());
        all.sort();
        all
    };
    let user = |name| [("name", name), ("password", "12345luggage")];
    c.uapi_good("alice", "Mysql/create_user", &user("app"));
    c.uapi_good("bob", "Mysql/create_user", &user("app"));
    // The customer must know that a host on the list may still not get in.
    let answer = c.uapi("alice", "Mysql/add_host", &[("host", "192.0.2.0/24")]);
    assert!(answer["warnings"][0].as_str().unwrap().contains("no connections from other computers"), "{answer}");
    c.system(|s| s.db.open = true);
    assert!(c.uapi("alice", "Mysql/add_host", &[("host", "10.%")])["warnings"].is_null());
    c.uapi_good("alice", "Mysql/create_user", &user("later"));
    let both = ["10.%", "192.0.2.0/255.255.255.0"];
    assert_eq!(
        (hosts(&c, "alice_app"), hosts(&c, "alice_later")),
        (both.map(String::from).into(), both.map(String::from).into())
    );
    assert!(hosts(&c, "bob_app").is_empty());

    for host in ["10.%", "localhost", "127.0.0.1", "a_b", "x'--", ""] {
        c.uapi_bad("alice", "Mysql/add_host", &[("host", host)]);
    }
    c.uapi_bad("bob", "Mysql/delete_host", &[("host", "10.%")]);
    c.uapi_bad("bob", "Mysql/add_host_note", &[("host", "10.%"), ("note", "mine")]);
    assert_eq!(c.uapi_good("bob", "Mysql/get_host_notes", &[]), json!({}));

    // A failure must not leave a host open that is not on the list.
    c.system(|s| s.db.fail_hosts = true);
    c.uapi_bad("alice", "Mysql/add_host", &[("host", "%")]);
    c.uapi_bad("alice", "Mysql/create_user", &user("third"));
    c.system(|s| s.db.fail_hosts = false);
    assert_eq!(c.uapi_good("alice", "Mysql/get_host_notes", &[]), json!({"10.%": "", "192.0.2.0/24": ""}));
    assert_eq!(c.uapi_good("alice", "Mysql/list_users", &[]).as_array().unwrap().len(), 2);

    c.good("removeacct", &[("username", "alice")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    assert_eq!(c.uapi_good("alice", "Mysql/get_host_notes", &[]), json!({}));
}
