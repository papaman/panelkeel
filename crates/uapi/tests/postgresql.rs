//! `Postgresql`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::postgresql::FUNCTIONS;
use serde_json::json;

fn client() -> Client {
    let mut c = Client::new();
    // The documentation describes their `data` as null too.
    for (name, _) in FUNCTIONS.iter().filter(|(n, _)| !n.starts_with("list_") && !n.starts_with("get_")) {
        c.accept(&format!("Postgresql/{name}"), ": null is not");
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

#[test]
fn postgresql_matches_the_documentation() {
    let mut c = client();
    let c = &mut c;
    let limits = c.uapi_good("alice", "Postgresql/get_restrictions", &[]);
    assert_eq!(limits, json!({"prefix": "alice_", "max_database_name_length": 63, "max_username_length": 63}));
    c.uapi_good("alice", "Postgresql/create_database", &[("name", "alice_shop")]);
    c.uapi_good("alice", "Postgresql/create_user", &[("name", "alice_app"), ("password", "12345luggage")]);
    c.uapi_bad("alice", "Postgresql/create_user", &[("name", "alice_app"), ("password", "12345luggage")]);
    let pair = [("database", "alice_shop"), ("user", "alice_app")];
    c.uapi_good("alice", "Postgresql/grant_all_privileges", &pair);
    let databases = json!([{"database": "alice_shop", "disk_usage": 7000000, "users": ["alice_app"]}]);
    assert_eq!(c.uapi_good("alice", "Postgresql/list_databases", &[]), databases);

    let rename = [("oldname", "alice_app"), ("newname", "alice_me")];
    c.uapi_bad("alice", "Postgresql/rename_user", &rename);
    c.uapi_good("alice", "Postgresql/rename_user", &[rename[0], rename[1], ("password", "a-new-one")]);
    c.uapi_good("alice", "Postgresql/rename_user_no_password", &[("oldname", "alice_me"), ("newname", "alice_x")]);
    assert_eq!(c.uapi_good("alice", "Postgresql/list_users", &[]), json!(["alice_x"]));
    c.uapi_good("alice", "Postgresql/set_password", &[("user", "alice_x"), ("password", "another-one")]);
    let stolen = ["md50123456789abcdef0123456789abcdef", "SCRAM-SHA-256$4096:x$y:z"];
    for hash in stolen {
        c.uapi_bad("alice", "Postgresql/set_password", &[("user", "alice_x"), ("password", hash)]);
    }
    c.uapi_bad("alice", "Postgresql/rename_database", &[("oldname", "alice_shop"), ("newname", "store")]);
    c.uapi_good("alice", "Postgresql/rename_database", &[("oldname", "alice_shop"), ("newname", "alice_store")]);
    assert_eq!(c.uapi_good("alice", "Postgresql/list_databases", &[])[0]["users"], json!(["alice_x"]));
    c.uapi_good("alice", "Postgresql/update_privileges", &[]);
    let pair = [("database", "alice_store"), ("user", "alice_x")];
    c.uapi_good("alice", "Postgresql/revoke_all_privileges", &pair);
    c.system(|s| assert!(s.pg.access.is_empty()));
    c.uapi_good("alice", "Postgresql/delete_user", &[("name", "alice_x")]);
    c.uapi_good("alice", "Postgresql/delete_database", &[("name", "alice_store")]);

    let checked: Vec<String> = FUNCTIONS.iter().map(|(n, _)| format!("Postgresql/{n}")).collect();
    c.assert_all_checked(checked.iter().map(String::as_str));
}

#[test]
fn the_record_decides_and_follows_the_account() {
    let mut c = client();
    c.uapi_good("alice", "Postgresql/create_database", &[("name", "shop")]);
    c.uapi_good("alice", "Postgresql/create_user", &[("name", "app"), ("password", "12345luggage")]);
    let mine = [("database", "alice_shop"), ("user", "alice_app")];
    c.uapi_bad("bob", "Postgresql/grant_all_privileges", &mine);
    c.uapi_bad("bob", "Postgresql/delete_database", &[("name", "alice_shop")]);
    c.uapi_bad("bob", "Postgresql/set_password", &[("user", "alice_app"), ("password", "stolen-pass")]);
    assert_eq!(c.uapi_good("bob", "Postgresql/list_databases", &[]), json!([]));
    assert_eq!(c.uapi_good("bob", "Postgresql/list_users", &[]), json!([]));
    for name in ["alice_x", "bob_", "bob_a\"b", "bob_é", &format!("bob_{}", "x".repeat(60))] {
        assert!(!c.uapi_bad("bob", "Postgresql/rename_database", &[("oldname", "x"), ("newname", name)]).is_empty());
        if name != "alice_x" {
            c.uapi_bad("bob", "Postgresql/create_database", &[("name", name)]);
        }
    }

    c.good("suspendacct", &[("user", "alice")]);
    c.system(|s| assert!(s.pg.users["alice_app"].1));
    c.good("unsuspendacct", &[("user", "alice")]);
    c.system(|s| assert!(!s.pg.users["alice_app"].1));
    // An account that uses this server keeps its record while the server is away.
    c.system(|s| s.pg.missing = true);
    c.good("removeacct", &[("username", "bob")]);
    c.bad("removeacct", &[("username", "alice")]);
    c.system(|s| s.pg.missing = false);
    c.good("removeacct", &[("username", "alice")]);
    c.system(|s| assert!(s.pg.users.is_empty() && s.pg.databases.is_empty()));
}

#[test]
fn the_package_counts_each_type_of_database_on_its_own() {
    let mut c = client();
    c.good("addpkg", &[("name", "one"), ("maxsql", "1")]);
    c.good("changepackage", &[("user", "alice"), ("pkg", "one")]);
    c.uapi_good("alice", "Postgresql/create_database", &[("name", "a")]);
    c.uapi_bad("alice", "Postgresql/create_database", &[("name", "b")]);
    assert_eq!(c.uapi("alice", "Mysql/create_database", &[("name", "a")])["status"], 1);
}
