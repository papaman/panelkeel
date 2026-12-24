//! `Backup`, `BackupInfo`, `Restore` and the lists of `Email` that go with them, against the published shapes.

use panelkeel_proto::backup::{self, Action, AgentOp, Settings, Work};
use panelkeel_proto::{Auth, Op, Reply, Request};
use panelkeel_testing::{Client, Lane};
use panelkeel_uapi::backup::{BACKUP, BACKUP_INFO, RESTORE};
use serde_json::{Value, json};

/// Plays the program that carries backups.
fn carrier(c: &Client, op: AgentOp) -> Option<Work> {
    let request = Request { auth: Auth::Transport, op: Op::Backup(backup::Op::Agent(op)) };
    match c.broker.0.handle_transport(request).0 {
        Ok(Reply::Backup(backup::Reply::Work(work))) => work.map(|w| *w),
        _ => None,
    }
}

#[test]
fn customers_back_up_and_restore() {
    let mut c = Client::new();
    let c = &mut c;
    // Documented as null when nothing runs, in the text only.
    for at in [".startedAtEpoch: null", ".finishedAtEpoch: null"] {
        c.accept("BackupInfo/progress", at);
        c.accept("BackupInfo/list", at);
    }
    // Documented to be there only for files, and only if asked for.
    for at in [".fileSize: missing", ".exists: missing"] {
        c.accept("Restore/query_file_info", at);
    }
    let dir = tempfile::tempdir().unwrap();
    let home = |user: &str| dir.path().join("root/home").join(user);
    let backups = dir.path().join("backups").display().to_string();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
        std::fs::create_dir_all(home(user).join("public_html")).unwrap();
    }
    std::fs::write(home("alice").join("public_html/index.html"), "hello").unwrap();
    c.system(|s| s.backup.root = dir.path().join("root"));
    let state = |c: &mut Client| c.uapi_good("alice", "BackupInfo/progress", &[]);

    // Full backups.
    assert_eq!(state(c)["state"], "none");
    assert_eq!(c.uapi_good("alice", "Backup/list_backups", &[]), json!([]));
    c.uapi_good("alice", "Backup/fullbackup_to_homedir", &[("email", "me@else.example")]);
    let busy = c.uapi_bad("alice", "Backup/fullbackup_to_homedir", &[]);
    assert!(busy.contains("already"), "{busy}");
    assert_eq!(state(c)["state"], "inprogress");
    assert_eq!(c.uapi_good("alice", "BackupInfo/list", &[])[0]["status"], "inprogress");
    assert!(c.broker.0.run_next_job(Lane::Customers));
    let done = state(c);
    assert_eq!((&done["state"], &done["estimatedPercent"]), (&json!("complete"), &json!(100)));
    let list = c.uapi_good("alice", "BackupInfo/list", &[]);
    assert_eq!((&list[0]["status"], &list[0]["startedAtEpoch"]), (&json!("ready"), &Value::Null));
    let old = c.api2_good("alice", "Backups/listfullbackups", &[]);
    assert_eq!((&old[0]["status"], &old[0]["file"]), (&json!("complete"), &list[0]["name"]));
    let dates = c.uapi("alice", "Backup/list_backups", &[]);
    assert_eq!((dates["data"].as_array().unwrap().len(), &dates["metadata"]["cnt"]), (1, &json!(1)));
    assert_eq!(c.uapi_good("alice", "BackupInfo/reset", &[]), json!({ "cleared": true }));
    assert_eq!(state(c)["state"], "none");
    assert_eq!(c.uapi_good("bob", "BackupInfo/list", &[]), json!([]));
    c.uapi_bad("alice", "Backup/fullbackup_to_homedir", &[("homedir", "maybe")]);

    // To other servers.
    let server = [("host", "backup.example.net"), ("directory", "/a")];
    let login = [("username", "u"), ("password", "pass-Word1")];
    std::fs::create_dir_all(home("alice").join(".ssh")).unwrap();
    std::fs::write(home("alice").join(".ssh/mykey"), "-----BEGIN PRIVATE KEY-----\n").unwrap();
    let ftp = [&server[..], &login[..]].concat();
    let reason = c.uapi_bad("alice", "Backup/fullbackup_to_ftp", &ftp);
    assert!(reason.contains("does not run"), "{reason}");
    // Any question tells the broker that the program is there.
    carrier(c, AgentOp::Finished { id: 0, problem: None, host_key: None });
    for (function, more) in [
        ("Backup/fullbackup_to_ftp", &[login[0], login[1], ("variant", "active")][..]),
        ("Backup/fullbackup_to_scp_with_password", &[login[0], login[1], ("port", "2222")]),
        ("Backup/fullbackup_to_scp_with_key", &[("key_name", "mykey"), ("key_passphrase", "abcd")]),
    ] {
        c.uapi_good("alice", function, &[&server[..], more].concat());
        let sent = std::thread::scope(|threads| {
            threads.spawn(|| assert!(c.broker.0.run_next_job(Lane::Customers)));
            let Some(work) = carrier(c, AgentOp::Next) else { panic!("nothing to carry") };
            carrier(c, AgentOp::Finished { id: work.id, problem: Some("it is down".into()), host_key: None });
            work
        });
        assert!(sent.untrusted && matches!(sent.action, Action::Put { .. }), "{sent:?}");
        let failed = c.uapi("alice", "BackupInfo/progress", &[]);
        assert_eq!(failed["data"]["state"], "none");
        let warning = failed["warnings"][0].as_str().unwrap();
        assert!(warning.contains("it is down") && !warning.contains("pass-Word1"), "{warning}");
    }
    for bad in [("host", "-oProxyCommand=id"), ("directory", "../../etc"), ("port", "99999")] {
        let with = [&server[..], &login[..], &[bad]].concat();
        c.uapi_bad("alice", "Backup/fullbackup_to_ftp", &with);
    }

    // Parts from files in the home directory.
    let put = |name: &str, text: &str| std::fs::write(home("alice").join(name), text).unwrap();
    put("alice_shop.sql", "CREATE TABLE t (a int);\n");
    put("aliases-alice.example", "info@alice.example: me@else.example\n");
    put("filters.yaml", r#"{"account":[],"mailboxes":{}}"#);
    let restore = |c: &mut Client, what: &str, more: &[(&str, &str)]| {
        c.uapi_good("alice", &format!("Backup/restore_{what}"), more)["messages"].to_string()
    };
    let text =
        restore(c, "databases", &[("backup-1", "home/alice/alice_shop.sql"), ("timeout", "60"), ("verbose", "1")]);
    assert!(text.contains("shop"), "{text}");
    assert_eq!(c.uapi_good("alice", "Mysql/list_databases", &[])[0]["database"], "alice_shop");
    restore(c, "email_forwarders", &[("backup", "/home/alice/aliases-alice.example")]);
    restore(c, "email_filters", &[("backup", "filters.yaml")]);
    let archive = list[0]["name"].as_str().unwrap().to_owned();
    restore(c, "files", &[("backup", &archive), ("directory", "/home/alice/old")]);
    assert_eq!(std::fs::read(home("alice").join("old/public_html/index.html")).unwrap(), b"hello");
    c.uapi_bad("alice", "Backup/restore_files", &[]);
    c.uapi_bad("alice", "Backup/restore_files", &[("backup", "/etc/shadow")]);
    c.uapi_bad("bob", "Backup/restore_files", &[("backup", &format!("/home/alice/{archive}"))]);
    let domains = c.uapi_good("alice", "Email/list_forwarders_backups", &[]);
    assert_eq!(domains, json!([{ "domain": "alice.example" }]));
    assert_eq!(c.uapi_good("alice", "Email/list_filters_backups", &[]), json!([]));

    // Files from the server's own backups.
    assert_eq!(c.uapi_good("alice", "Restore/get_users", &[]), json!([]));
    let settings = Settings {
        folder: backups.clone(),
        staging: backups,
        min_free: 1,
        min_free_percent: false,
        ..Settings::default()
    };
    c.op(Op::Backup(backup::Op::ChangeSettings(Box::new(settings))));
    c.op(Op::Backup(backup::Op::Run { force: true }));
    assert!(c.broker.0.run_next_job(Lane::Server));
    assert_eq!(c.uapi_good("alice", "Restore/get_users", &[]), json!(["alice"]));
    let index = home("alice").join("public_html/index.html");
    std::fs::remove_file(&index).unwrap();
    let found = c.uapi_good("alice", "Restore/directory_listing", &[("path", "/public_html/")]);
    let expected =
        json!([{ "name": "index.html", "type": "file", "exists": 0, "onDiskType": "unknown", "conflict": 0 }]);
    assert_eq!(found, expected);
    c.uapi_bad("alice", "Restore/directory_listing", &[("path", "/public_html")]);
    c.uapi_bad("alice", "Restore/directory_listing", &[("path", "/../bob/")]);
    let path = ("path", "/public_html/index.html");
    let info = c.uapi_good("alice", "Restore/query_file_info", &[path, ("exists", "1")]);
    assert_eq!((&info[0]["fileSize"], &info[0]["exists"], &info[0]["path"]), (&json!(5), &json!(0), &json!(path.1)));
    c.uapi_good("alice", "Restore/query_file_info", &[("path", "/public_html")]);
    let set = ("backupID", info[0]["backupID"].as_str().unwrap());
    c.uapi_good("alice", "Restore/restore_file", &[path, set, ("overwrite", "0")]);
    assert_eq!(std::fs::read(&index).unwrap(), b"hello");
    c.uapi_bad("alice", "Restore/restore_file", &[path, set, ("overwrite", "0")]);
    c.uapi_bad("alice", "Restore/restore_file", &[path, ("backupID", "incremental"), ("overwrite", "1")]);
    c.uapi_bad("bob", "Restore/restore_file", &[path, set, ("overwrite", "1")]);

    let names = |module: &str, all: &[(&str, panelkeel_uapi::Handler)]| {
        all.iter().map(|(n, _)| format!("{module}/{n}")).collect::<Vec<_>>()
    };
    let all = [names("Backup", BACKUP), names("BackupInfo", BACKUP_INFO), names("Restore", RESTORE)].concat();
    c.assert_all_checked(all.iter().map(String::as_str));
    c.assert_all_checked(["Email/list_filters_backups", "Email/list_forwarders_backups"]);
}
