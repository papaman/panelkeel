//! Databases for administrators, against the published shapes.

use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn administration_of_databases_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    for account in ["alice", "bob"] {
        assert_eq!(c.uapi(account, "Mysql/create_database", &[("name", "shop")])["status"], 1);
        assert_eq!(c.uapi(account, "Mysql/create_user", &[("name", "app"), ("password", "12345luggage")])["status"], 1);
    }
    let grant = [("database", "alice_shop"), ("user", "alice_app"), ("privileges", "ALL PRIVILEGES")];
    assert_eq!(c.uapi("alice", "Mysql/set_privileges_on_database", &grant)["status"], 1);

    let version = c.good("current_mysql_version", &[]);
    assert_eq!(version["data"], json!({"server": "mariadb", "version": "10.11"}));
    let all = c.good("list_databases", &[]);
    assert_eq!(all["data"]["payload"][1], json!({"cpuser": "bob", "engine": "mysql", "name": "bob_shop"}));
    let users = c.good("list_database_users", &[]);
    assert_eq!(users["data"]["payload"][0]["name"], "alice_app");
    let one = c.good("list_mysql_databases_and_users", &[("user", "alice")]);
    assert_eq!(one["data"]["mysql_databases"], json!({"alice_shop": ["alice_app"]}));
    c.bad("list_mysql_databases_and_users", &[("user", "nobody")]);

    // The named account must be the recorded owner.
    let password = |user, owner| [("user", user), ("password", "123456luggage"), ("cpuser", owner)];
    c.bad("set_mysql_password", &password("alice_app", "bob"));
    c.good("set_mysql_password", &password("alice_app", "alice"));
    c.good("set_mysql_password", &password("alice_app", "")[..2]);
    c.bad("rename_mysql_database", &[("oldname", "alice_shop"), ("newname", "bob_other")]);
    c.good("rename_mysql_database", &[("oldname", "alice_shop"), ("newname", "alice_store"), ("cpuser", "alice")]);
    c.bad("rename_mysql_user", &[("oldname", "alice_app"), ("newname", "alice_x"), ("cpuser", "bob")]);
    c.good("rename_mysql_user", &[("oldname", "alice_app"), ("newname", "alice_x")]);
    let one = c.good("list_mysql_databases_and_users", &[("user", "alice")]);
    assert_eq!(one["data"]["mysql_databases"], json!({"alice_store": ["alice_x"]}));

    assert_eq!(c.uapi("alice", "Postgresql/create_database", &[("name", "shop")])["status"], 1);
    assert_eq!(
        c.uapi("alice", "Postgresql/create_user", &[("name", "app"), ("password", "12345luggage")])["status"],
        1
    );
    let all = c.good("list_databases", &[]);
    let last = |v: &serde_json::Value| v["data"]["payload"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last(&all), json!({"cpuser": "alice", "engine": "postgresql", "name": "alice_shop"}));
    assert_eq!(last(&c.good("list_database_users", &[]))["name"], "alice_app");
    let to = |from, to| [("oldname", from), ("newname", to), ("password", "123456luggage"), ("cpuser", "bob")];
    c.bad("rename_postgresql_database", &to("alice_shop", "alice_x"));
    c.bad("rename_postgresql_user", &to("alice_app", "alice_x"));
    c.good("rename_postgresql_database", &to("alice_shop", "alice_x")[..2]);
    c.good("rename_postgresql_user", &to("alice_app", "alice_x")[..3]);
    c.bad("set_postgresql_password", &password("alice_x", "bob"));
    c.good("set_postgresql_password", &password("alice_x", "alice"));

    let installed = json!({"server": "mariadb", "version": "10.11"});
    let version = |v: &str| json!({"server": "mariadb", "version": v});
    assert_eq!(c.good("latest_available_mysql_version", &[])["data"], version("12.3"));
    let all = c.good("installable_mysql_versions", &[])["data"]["versions"].clone();
    assert_eq!(all, json!([installed, version("11.4"), version("11.8"), version("12.3")]));
    let advice = c.good("get_database_optimizations", &[]);
    assert_eq!(advice["data"]["payload"][0]["name"], "innodb_buffer_pool_size");

    let now = c.good("panelkeel_database_settings", &[]);
    let pool = json!({"name": "innodb_buffer_pool_size", "value": "134217728", "changed": 0});
    assert_eq!(now["data"]["settings"], json!([pool]));

    let good = r#"[{"name": "max_allowed_packet", "section": "mysqld", "value": "268435456"},
                          {"name": "bind_address", "section": "mysqld", "value": "0.0.0.0"}]"#;
    c.good("update_sql_config", &[("data", good)]);
    c.good(
        "update_sql_config",
        &[("data", r#"[{"name": "max_allowed_packet", "section": "mysqld", "remove": true}]"#)],
    );
    c.system(|s| assert_eq!(s.db.settings, [("bind-address".into(), "0.0.0.0".into())].into()));
    for bad in [
        "[]",
        "x",
        r#"{"name": "max_connections"}"#,
        r#"[{"name": "max_connections", "section": "mysqld"}]"#,
        r#"[{"name": "max_connections", "section": "client", "value": "5"}]"#,
        r#"[{"name": "init_file", "section": "mysqld", "value": "x"}]"#,
        r#"[{"name": "symbolic-links", "section": "mysqld", "value": "1"}]"#,
        r#"[{"name": "sql_mode", "section": "mysqld", "value": "x\nplugin-load=y"}]"#,
        r#"[{"name": "sql_mode", "section": "mysqld", "value": "x", "extra": 1}]"#,
    ] {
        c.bad("update_sql_config", &[("data", bad)]);
    }
    let set = c.good("set_local_mysql_root_password", &[("password", "long-enough-one"), ("update_config", "1")]);
    assert!(set["metadata"]["reason"].as_str().unwrap().contains("had no effect"));
    c.bad("set_local_mysql_root_password", &[("password", "short")]);

    other_servers(&mut c);
    upgrades(&mut c);
    screens(&mut c);

    c.assert_all_checked(panelkeel_admin::db::FUNCTIONS.iter().map(|(n, _)| *n));
}

fn other_servers(c: &mut Client) {
    let seen = |problems: Vec<String>| panelkeel_broker::db::Seen {
        version: "11.8.2".into(),
        seen_as: "192.0.2.1".into(),
        problems,
    };
    let mut far = Default::default();
    c.system(|s| far = s.db.far.clone());
    far.servers.lock().unwrap().insert("192.0.2.50".into(), ("far-pass".into(), seen(vec![])));
    let profile = |name, host| {
        [
            ("name", name),
            ("mysql_host", host),
            ("mysql_port", "3306"),
            ("mysql_user", "admin"),
            ("mysql_pass", "far-pass"),
        ]
    };
    let made = c.good("remote_mysql_create_profile", &profile("far", "192.0.2.50"));
    assert_eq!(made["data"]["profile_details"]["setup_via"], "User provided MySQL credentials");
    let mut more = profile("dead", "192.0.2.66").to_vec();
    more.push(("cpcloud", "1"));
    let made = c.good("remote_mysql_create_profile", &more);
    assert!(made["metadata"]["reason"].as_str().unwrap().contains("“cpcloud” had no effect"));
    for bad in [profile("far", "192.0.2.51"), profile("x", "192.0.2.50"), profile("x", "localhost")] {
        c.bad("remote_mysql_create_profile", &bad);
    }
    c.bad("remote_mysql_update_profile", &[("name", "far")]);
    c.bad("remote_mysql_update_profile", &[("name", "far"), ("mysql_port", "0")]);
    let changed = c.good("remote_mysql_update_profile", &[("name", "far"), ("setup_via", "by hand")]);
    assert_eq!(changed["data"]["profile_details"]["setup_via"], "by hand");
    let all = c.good("remote_mysql_read_profiles", &[]);
    assert_eq!(all["data"]["localhost"]["is_localhost_profile"], 1);
    assert_eq!(all["data"]["far"]["mysql_version_is_supported"], 0, "not tested yet");
    assert_eq!(
        c.good("remote_mysql_read_profile", &[("name", "far")])["data"]["profile_details"]["mysql_pass"],
        "far-pass"
    );
    c.bad("remote_mysql_read_profile", &[("name", "none")]);

    // Not documented: what these are when there is no such job.
    c.accept("remote_mysql_monitor_profile_activation", ".data.job_in_progress: should be an object");
    c.accept("remote_mysql_monitor_profile_activation", ".data.last_job_details: should be an object");
    assert_eq!(c.good("remote_mysql_monitor_profile_activation", &[])["data"]["last_job_details"], json!(null));
    c.good("remote_mysql_validate_profile", &[("name", "far")]);
    c.bad("remote_mysql_validate_profile", &[("name", "dead")]);
    c.bad("remote_mysql_initiate_profile_activation", &[("name", "dead")]);
    let last = c.good("remote_mysql_monitor_profile_activation", &[])["data"]["last_job_details"].clone();
    assert_eq!((&last["status"], &last["profile_name"]), (&json!("FAILED"), &json!("dead")));
    c.good("remote_mysql_initiate_profile_activation", &[("name", "far")]);
    let last = c.good("remote_mysql_monitor_profile_activation", &[])["data"]["last_job_details"].clone();
    assert_eq!((&last["status"], &last["steps"][1]["status"]), (&json!("DONE"), &json!("DONE")));
    let where_ = c.uapi("alice", "Mysql/locate_server", &[])["data"].clone();
    assert_eq!(where_, json!({"is_remote": 1, "remote_host": "192.0.2.50"}));
    c.bad("get_database_optimizations", &[]);
    c.bad("remote_mysql_delete_profile", &[("name", "far")]);

    let ours = c.good("panelkeel_database_servers", &[]);
    assert!(!ours.to_string().contains("far-pass"));
    assert_eq!(ours["data"]["servers"][0]["databases"], 2);

    let ssh = |login: (&'static str, &'static str)| {
        [("name", "third"), ("host", "192.0.2.70"), ("port", "22"), ("user", "root"), login]
    };
    let ready = |port: &str| vec!["192.0.2.1\n".into(), format!("11.8.2-MariaDB\t{port}\t0\t*\n"), String::new()];
    c.bad("remote_mysql_create_profile_via_ssh", &ssh(("cpcloud", "0")));
    c.bad("remote_mysql_create_profile_via_ssh", &ssh(("sshkey_name", "../../etc/shadow")));
    *far.answers.lock().unwrap() = ready("3307");
    let made = c.good("remote_mysql_create_profile_via_ssh", &ssh(("password", "ssh-pass")));
    assert_eq!(made["data"]["profile_details"]["mysql_port"], 3307);
    assert_eq!(made["data"]["profile_details"]["setup_via"], "Created via SSH");
    assert!(made["metadata"]["reason"].as_str().unwrap().contains("SHA256:abc"));
    let mut su = ssh(("password", "ssh-pass")).to_vec();
    (su[0].1, su[1].1, su[3].1) = ("fourth", "192.0.2.71", "admin");
    c.bad("remote_mysql_create_profile_via_ssh", &su);
    su.extend([("root_escalation_method", "sudo")]);
    *far.answers.lock().unwrap() = ready("3306");
    c.good("remote_mysql_create_profile_via_ssh", &su);
    let root = far.asked.lock().unwrap().last().unwrap().root.clone().unwrap();
    assert_eq!(root.password.0, "ssh-pass", "sudo gets the user's own password");

    c.good("remote_mysql_initiate_profile_activation", &[("name", "localhost")]);
    c.good("remote_mysql_delete_profile", &[("name", "far")]);
}

fn upgrades(c: &mut Client) {
    c.bad("start_background_mysql_upgrade", &[("version", "10.6")]);
    let id = c.good("start_background_mysql_upgrade", &[("version", "11.8")])["data"]["upgrade_id"].clone();
    let id = id.as_str().unwrap();
    let status = c.good("background_mysql_upgrade_status", &[("upgrade_id", id)]);
    assert_eq!(status["data"]["state"], "in progress");
    c.bad("background_mysql_upgrade_checker_run", &[]);
    assert_eq!(c.good("panelkeel_database_upgrades", &[])["data"]["upgrade_id"], id);
    let end = |progress| {
        c.system(|s| s.db.far.upgrades.lock().unwrap().values_mut().for_each(|(_, f)| f.progress = progress));
    };
    end(panelkeel_proto::db::Progress::Failed);
    let status = c.good("background_mysql_upgrade_status", &[("upgrade_id", id)]);
    assert_eq!((&status["data"]["state"], &status["data"]["error"]), (&json!("failed"), &json!(4)));
    c.good("background_mysql_upgrade_checker_run", &[]);
    c.bad("background_mysql_upgrade_status", &[("upgrade_id", "../../x")]);
}

fn screens(c: &mut Client) {
    let all = c.good("panelkeel_database_processes", &[]);
    assert_eq!(all["data"]["processes"][0]["statement"], "SELECT 1");
    let check = [("user", "bob"), ("database", "bob_shop"), ("repair", "1")];
    assert_eq!(c.good("panelkeel_check_database", &check)["data"]["messages"][0]["text"], "OK");
    c.bad("panelkeel_check_database", &[("user", "alice"), ("database", "bob_shop")]);
    c.good("panelkeel_set_database_hosts", &[("host-0", "192.0.2.7"), ("host-1", "198.51.100.0/24")]);
    c.bad("panelkeel_set_database_hosts", &[("host-0", "x y")]);
    assert_eq!(c.good("panelkeel_database_hosts", &[])["data"]["hosts"], json!(["192.0.2.7", "198.51.100.0/24"]));
    c.system(|s| s.db.databases.extend(["legacy".to_owned()]));
    assert_eq!(c.good("panelkeel_unowned_databases", &[])["data"]["databases"], json!(["legacy"]));
    c.good("panelkeel_adopt_databases", &[("user", "bob"), ("database", "legacy")]);
    c.bad("panelkeel_adopt_databases", &[("user", "alice"), ("database", "legacy")]);
}
