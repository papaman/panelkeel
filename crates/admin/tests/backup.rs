//! Backups and restores of accounts, against the published shapes.

use panelkeel_testing::{Client, Lane};
use serde_json::json;
use std::path::Path;

fn folder(at: &Path, name: &str) -> String {
    let path = at.join(name);
    std::fs::create_dir_all(&path).unwrap();
    path.display().to_string()
}

#[test]
fn backups_match_the_documentation() {
    let mut c = Client::new();
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path();
    let (backups, copies, packed) = (folder(at, "backups"), folder(at, "copies"), folder(at, "packed"));
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
        folder(at, &format!("root/home/{user}/public_html"));
    }
    c.system(|s| s.backup.root = at.join("root"));

    // Settings.
    let before = c.good("backup_config_get", &[])["data"]["backup_config"].clone();
    assert_eq!((&before["backupenable"], &before["backupdays"]), (&json!(0), &json!("0,2,4,6")));
    let set = [
        ("backupenable", "1"),
        ("backupdir", backups.as_str()),
        ("remote_restore_staging_dir", backups.as_str()),
        ("backupdays", "0,1,2,3,4,5,6"),
        ("backup_daily_retention", "3"),
        ("min_free_space", "1"),
        ("min_free_space_unit", "MB"),
        ("prebackup", "1"),
        ("backuplogs", "0"),
    ];
    let answer = c.good("backup_config_set", &set);
    let reason = answer["metadata"]["reason"].as_str().unwrap();
    assert!(reason.contains("prebackup") && !reason.contains("backuplogs"), "{reason}");
    let after = c.good("backup_config_get", &[])["data"]["backup_config"].clone();
    assert_eq!((&after["backup_daily_retention"], &after["backupdir"]), (&json!(3), &json!(backups)));
    assert_eq!((&after["prebackup"], &after["maximum_timeout"]), (&json!(0), &before["maximum_timeout"]));
    c.bad("backup_config_set", &[("backuptype", "incremental")]);
    c.bad("backup_config_set", &[("mysqlbackup", "both")]);
    c.bad("backup_config_set", &[("backupdays", "7")]);
    c.bad("backup_config_set", &[("backupdir", "/etc")]);
    c.bad("backup_config_set", &[("keeplocal", "0")]);

    // Who takes part.
    c.good("backup_skip_users_all", &[("backupversion", "backup"), ("state", "0")]);
    c.bad("backup_skip_users_all", &[("backupversion", "legacy"), ("state", "1")]);
    assert_eq!(c.good("backup_skip_users_all_status", &[])["data"]["reason"]["running"], 0);
    c.good("listaccts", &[]);
    assert_eq!(c.good("toggle_user_backup_state", &[("user", "alice")])["data"]["toggle_status"], 1);
    c.bad("toggle_user_backup_state", &[("user", "alice"), ("legacy", "1")]);
    c.bad("toggle_user_backup_state", &[("user", "nobody")]);

    // Destinations of every type. Only the local one works without the program that carries backups.
    let local = [("type", "Local"), ("name", "Second disk"), ("path", copies.as_str()), ("mount", "1")];
    let added = c.good("backup_destination_add", &local);
    assert!(added["metadata"]["reason"].as_str().unwrap().contains("mount"), "{added}");
    let local = added["data"]["id"].as_str().unwrap().to_owned();
    let remote: &[&[(&str, &str)]] = &[
        &[("type", "FTP"), ("host", "ftp.example.net"), ("username", "u"), ("password", "FTP-secret"), ("path", "a")],
        &[
            ("type", "SFTP"),
            ("host", "ssh.example.net"),
            ("username", "u"),
            ("authtype", "password"),
            ("password", "s"),
        ],
        &[("type", "WebDAV"), ("host", "dav.example.net"), ("username", "u"), ("password", "s"), ("ssl", "0")],
        &[
            ("type", "AmazonS3"),
            ("bucket", "backups"),
            ("aws_access_key_id", "KEY"),
            ("password", "s"),
            ("folder", "f"),
        ],
        &[
            ("type", "S3Compatible"),
            ("host", "s3.example.net"),
            ("bucket", "backups"),
            ("aws_access_key_id", "KEY"),
            ("password", "s"),
            ("timeout", "60"),
        ],
        &[
            ("type", "Custom"),
            ("script", "/usr/bin/true"),
            ("host", "h"),
            ("username", "u"),
            ("password", "s"),
            ("path", "p"),
        ],
    ];
    let mut ids = vec![];
    for one in remote {
        let with = [*one, &[("name", "Away"), ("disabled", "1")]].concat();
        ids.push(c.good("backup_destination_add", &with)["data"]["id"].as_str().unwrap().to_owned());
        // The secret never comes back.
        let shown = c.good("backup_destination_get", &[("id", ids.last().unwrap())])["data"].clone();
        assert!(shown["type"] == one[0].1 && shown.get("password").is_none(), "{shown}");
    }
    let defaults = |c: &mut Client, n: usize| {
        c.good("backup_destination_get", &[("id", &ids[n])])["data"]["port"].as_u64().unwrap()
    };
    assert_eq!([0, 1, 2].map(|n| defaults(&mut c, n)), [21, 22, 80]);
    c.good("backup_destination_set", &[("id", &ids[0]), ("type", "FTP"), ("path", "b"), ("passive", "0")]);
    let shown = c.good("backup_destination_get", &[("id", &ids[0])])["data"].clone();
    assert_eq!(
        [&shown["path"], &shown["passive"], &shown["host"], &shown["name"]],
        [&json!("b"), &json!(0), &json!("ftp.example.net"), &json!("Away")]
    );
    c.bad("backup_destination_set", &[("id", &ids[0]), ("type", "Local"), ("path", &copies)]);
    c.bad("backup_destination_add", &[("type", "Rsync"), ("name", "x"), ("host", "h")]);
    c.bad(
        "backup_destination_add",
        &[("type", "FTP"), ("name", "x"), ("host", "h; id"), ("username", "u"), ("password", "p")],
    );
    c.bad("backup_destination_add", &[("type", "FTP"), ("name", "x"), ("host", "h")]);
    assert_eq!(c.good("backup_destination_list", &[])["data"]["destination_list"].as_array().unwrap().len(), 7);
    c.good("backup_destination_validate", &[("id", &local), ("disableonfail", "0")]);
    c.bad("backup_destination_validate", &[("id", &ids[0]), ("disableonfail", "0")]);
    for id in &ids {
        c.good("backup_destination_delete", &[("id", id)]);
    }
    c.bad("backup_destination_delete", &[("id", &ids[0])]);

    // A scheduled backup of alice. Bob takes no part.
    std::fs::write(at.join("root/home/alice/public_html/index.html"), "hello").unwrap();
    c.op(panelkeel_proto::Op::Backup(panelkeel_proto::backup::Op::Run { force: true }));
    assert!(c.broker.0.run_next_job(Lane::Server));
    let dates = c.good("backup_date_list", &[])["data"]["backup_set"].clone();
    let today = dates[0].as_str().unwrap().to_owned();
    assert_eq!(dates, json!([today]));
    let expected = json!([{ "user": "alice", "backup_date": [today] }]);
    assert_eq!(c.good("backup_set_list", &[])["data"]["backup_set"], expected);
    let all = c.good("backup_set_list_combined", &[])["data"].clone();
    let expected = json!([{ "when": today, "where": "local" }, { "when": today, "where": "remote" }]);
    assert_eq!((&all["backup_set"]["alice"], &all["backup_set"]["bob"]), (&expected, &json!(null)));
    assert_eq!(all["destination_legend"][&local], json!({ "name": "Second disk", "type": "Local" }));
    let expected = json!([
        { "username": "alice", "status": "active" }, { "username": "bob", "status": "no_backup" },
    ]);
    // Also as the documentation's examples write a date.
    for day in [today.clone(), format!("{today}T00:00:00.000Z")] {
        assert_eq!(c.good("backup_user_list", &[("restore_point", &day)])["data"]["user"], expected);
    }
    c.bad("backup_user_list", &[("restore_point", "yesterday")]);
    let sent = c.good("backup_list_transported", &[("transport", &local)])["data"]["remote_backups"].clone();
    assert_eq!(sent, json!({ &local: { "alice": [today] } }));
    let all = c.good("backup_get_transport_status", &[("state", "completed"), ("transport_id", &local)]);
    assert_eq!(all["data"]["transport_status"][0]["user"], "alice", "{all}");
    assert_eq!(c.good("backup_get_transport_status", &[("state", "failed")])["data"]["transport_status"], json!([]));
    assert_eq!(c.good("get_users_with_backup_metadata", &[])["data"]["accounts"], json!(["alice"]));
    let owners = c.good("get_users_and_domains_with_backup_metadata", &[])["data"].clone();
    assert_eq!(owners, json!({ "alice": "alice.example" }));

    // The queue of restores.
    let add = |c: &mut Client, more: &[(&str, &str)]| {
        let task = [&[("user", "alice"), ("restore_point", today.as_str())], more].concat();
        c.good("restore_queue_add_task", &task)["data"]["queue_id"].as_str().unwrap().to_owned()
    };
    let first = add(&mut c, &[("mysql", "1")]);
    let pending = c.good("restore_queue_list_pending", &[])["data"]["restore_job"].clone();
    assert_eq!(
        pending[0]["options"],
        json!({ "destid": "local", "give_ip": 0, "mail_config": 0, "mysql": 1, "subdomains": 0 })
    );
    c.bad("restore_queue_add_task", &[("user", "bob"), ("restore_point", &today)]);
    c.bad("restore_queue_add_task", &[("user", "alice"), ("restore_point", &today), ("give_ip", "1")]);
    c.bad("restore_queue_add_task", &[("user", "alice"), ("restore_point", &today), ("destid", "nowhere")]);
    assert!(!c.broker.0.run_next_job(Lane::Restores), "nothing starts by itself");
    c.good("restore_queue_activate", &[]);
    std::fs::remove_file(at.join("root/home/alice/public_html/index.html")).unwrap();
    assert!(c.broker.0.run_next_job(Lane::Restores));
    assert_eq!(std::fs::read(at.join("root/home/alice/public_html/index.html")).unwrap(), b"hello");
    c.good("restore_queue_list_active", &[]);
    assert_eq!(c.good("restore_queue_is_active", &[])["data"]["is_active"], 0);
    let done = c.good("restore_queue_list_completed", &[])["data"]["restore_job"][0].clone();
    let status = &done["status_info"];
    assert_eq!((&status["result"], &status["transfer_session_id"]), (&json!(2), &json!(first)), "{done}");
    assert!(status["log"].as_str().unwrap().contains("Mail is left out, as asked."), "{done}");
    let state = c.good("restore_queue_state", &[])["data"].clone();
    assert_eq!((state["completed"].as_array().unwrap().len(), &state["pending"]), (1, &json!([])));
    let session = [("transfer_session_id", first.as_str())];
    assert_eq!(c.good("get_transfer_session_state", &session)["data"]["state_name"], "COMPLETED");
    let started = status["started"].as_str().unwrap().to_owned();
    c.good("restore_queue_clear_completed_task", &[("user", "alice"), ("start_time", &started)]);
    c.bad("restore_queue_clear_completed_task", &[("user", "alice"), ("start_time", &started)]);
    add(&mut c, &[("destid", &local)]);
    c.good("restore_queue_clear_pending_task", &[("user", "alice")]);
    c.bad("restore_queue_clear_pending_task", &[("user", "alice")]);
    for all in ["pending_tasks", "completed_tasks", "failed_tasks", "tasks"] {
        c.good(&format!("restore_queue_clear_all_{all}"), &[]);
    }

    // The newest backup of a kind.
    c.bad("restoreaccount", &[("user", "alice"), ("type", "daily")]);
    c.bad("restoreaccount", &[("user", "alice"), ("type", "weekly"), ("mail", "1")]);
    let reason = c.bad("restoreaccount", &[("user", "alice"), ("type", "daily"), ("all", "1")]);
    assert!(reason.contains("exists"), "{reason}");
    c.good("restoreaccount", &[("user", "alice"), ("type", "daily"), ("mysql", "1")]);
    assert!(c.broker.0.run_next_job(Lane::Restores));

    // One archive, and an account made from it.
    let pack = [("user", "alice"), ("tarroot", packed.as_str()), ("compressionsetting", "compress"), ("skiplogs", "0")];
    let answer = c.good("start_background_pkgacct", &pack);
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("skiplogs"), "{answer}");
    let session = [("session_id", answer["data"]["session_id"].as_str().unwrap())];
    assert_eq!(c.good("get_pkgacct_session_state", &session)["data"]["state"], "RUNNING");
    assert!(c.broker.0.run_next_job(Lane::Server));
    assert_eq!(c.good("get_pkgacct_session_state", &session)["data"]["state"], "COMPLETED");
    assert!(!c.good("fetch_pkgacct_master_log", &session)["data"]["log"].as_str().unwrap().is_empty());
    c.bad("start_background_pkgacct", &[("user", "alice"), ("incremental", "1")]);
    c.bad("start_background_pkgacct", &[("user", "alice"), ("split", "1")]);
    c.bad("fetch_pkgacct_master_log", &[("session_id", "../../etc/passwd")]);
    c.good("removeacct", &[("user", "alice")]);
    c.good("verify_new_username_for_restore", &[("user", "alice")]);
    c.bad("verify_new_username_for_restore", &[("user", "bob")]);
    let archive = std::fs::read_dir(&packed).unwrap().next().unwrap().unwrap().path().display().to_string();
    c.bad("start_local_cpmove_restore", &[("cpmovepath", &archive), ("dedicated_ip", "1")]);
    c.bad("start_local_cpmove_restore", &[("cpmovepath", "/no/such/file.tar.gz")]);
    let answer = c.good("start_local_cpmove_restore", &[("cpmovepath", &archive), ("mail_location", "far-away")]);
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("mail_location"), "{answer}");
    let id = answer["data"]["transfer_session_id"].as_str().unwrap().to_owned();
    assert_eq!(c.good("get_transfer_session_state", &[("transfer_session_id", &id)])["data"]["state_name"], "PENDING");
    assert!(c.broker.0.run_next_job(Lane::Restores));
    assert_eq!(c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0]["domain"], "alice.example");
    let log = |c: &mut Client, file: &str| {
        c.good("fetch_transfer_session_log", &[("transfer_session_id", &id), ("logfile", file)])["data"]["log"].clone()
    };
    assert!(log(&mut c, "master.log").as_str().unwrap().contains("alice"));
    log(&mut c, "master.error_log");
    c.bad("fetch_transfer_session_log", &[("transfer_session_id", &id), ("logfile", "../state.json")]);

    let modules = c.good("restore_modules_summary", &[])["data"]["modules"].clone();
    assert!(modules.as_array().unwrap().iter().any(|m| m["module"] == "Mysql"));
    // No login for that service is kept here, and none can be made yet.
    let client = ("client_id", "x");
    assert_eq!(c.good("backup_does_client_id_have_google_credentials", &[client])["data"]["exists"], 0);
    let address = "backup_generate_google_oauth_uri";
    assert!(c.bad(address, &[client, ("client_secret", "y")]).contains("not supported"));
    c.assert_all_checked(panelkeel_admin::backup::FUNCTIONS.iter().map(|(n, _)| *n).filter(|n| *n != address));
}
