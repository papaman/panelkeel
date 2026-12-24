//! `WebsiteBackup`, `WordPressBackup`, `WordPressRestore` and `WordPressSite`, against the published shapes.

use panelkeel_testing::{Client, Lane};
use panelkeel_uapi::sites::{WEBSITE_BACKUP, WORDPRESS_BACKUP, WORDPRESS_RESTORE, WORDPRESS_SITE};
use serde_json::json;
use std::path::PathBuf;

fn client() -> (Client, tempfile::TempDir) {
    let mut c = Client::new();
    let dir = tempfile::tempdir().unwrap();
    for user in ["alice", "bob"] {
        let email = format!("me@{user}.example");
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example")), ("contactemail", &email)]);
        std::fs::create_dir_all(home(&dir, user).join("public_html")).unwrap();
    }
    std::fs::write(home(&dir, "alice").join("public_html/index.html"), "hello").unwrap();
    c.system(|s| s.backup.root = dir.path().join("root"));
    (c, dir)
}

fn home(dir: &tempfile::TempDir, user: &str) -> PathBuf {
    dir.path().join("root/home").join(user)
}

fn run(c: &Client) {
    assert!(c.broker.0.run_next_job(Lane::Sites));
}

const SITE: (&str, &str) = ("domain", "alice.example");

#[test]
fn websites() {
    let (mut c, dir) = client();
    let c = &mut c;
    // Documented to be there only when they are known, or when something went wrong.
    for f in ["WebsiteBackup/list_operations", "WebsiteBackup/operation_status"] {
        for at in [
            ".subStatus: missing",
            ".progressPct: missing",
            ".extractPath: missing",
            ".error: missing",
            ".warnings: missing",
        ] {
            c.accept(f, at);
        }
    }
    c.accept("WebsiteBackup/delete_backup", ".error: missing");
    // Documented as null in the text.
    c.accept("Mysql/create_database", ": null is not object");
    c.uapi_good("alice", "Mysql/create_database", &[("name", "alice_shop")]);

    let space = c.uapi_good("alice", "WebsiteBackup/disk_quota_check", &[SITE]);
    assert_eq!((&space["ok"], &space["unlimited"]), (&json!(1), &json!(0)));
    assert!(space["availableBytes"].as_u64().unwrap() > 1 << 30);
    assert!(space["estimatedBytes"].as_u64().unwrap() > 0);
    c.uapi_bad("bob", "WebsiteBackup/disk_quota_check", &[SITE]);

    let all = [SITE, ("database", "alice_shop"), ("email", "me@else.example")];
    let id = c.uapi_good("alice", "WebsiteBackup/create_backup", &all)["operationId"].as_str().unwrap().to_owned();
    c.uapi_bad("alice", "WebsiteBackup/create_backup", &all);
    let running = c.uapi_good("alice", "WebsiteBackup/list_operations", &[SITE]);
    assert_eq!((&running[0]["operationId"], &running[0]["kind"]), (&json!(id), &json!("create")));
    run(c);
    assert_eq!(c.uapi_good("alice", "WebsiteBackup/list_operations", &[SITE]), json!([]));
    let state =
        |c: &mut Client, id: &str| c.uapi_good("alice", "WebsiteBackup/operation_status", &[("operationId", id)]);
    let ended = state(c, &id);
    assert_eq!((&ended["status"], &ended["progressPct"]), (&json!("ready"), &json!(100)));
    c.uapi_bad("bob", "WebsiteBackup/operation_status", &[("operationId", &id)]);

    let list = c.uapi_good("alice", "WebsiteBackup/list_backups", &[SITE]);
    let one = &list[0];
    assert_eq!((&one["databaseNames"], &one["includesDatabases"]), (&json!(["alice_shop"]), &json!(1)));
    let backup = ("id", one["id"].as_str().unwrap());
    assert_eq!(c.uapi_good("bob", "WebsiteBackup/list_backups", &[("domain", "bob.example")]), json!([]));

    std::fs::write(home(&dir, "alice").join("public_html/index.html"), "bad").unwrap();
    let restore = [SITE, backup, ("clean", "1"), ("restore_databases", "0"), ("database", "alice_shop")];
    let answer = c.uapi("alice", "WebsiteBackup/restore_backup", &restore);
    assert!(answer["warnings"][0].as_str().unwrap().contains("no effect"));
    run(c);
    assert_eq!(std::fs::read(home(&dir, "alice").join("public_html/index.html")).unwrap(), b"hello");
    c.uapi_good("alice", "WebsiteBackup/restore_backup", &[SITE, backup]);
    run(c);
    c.uapi_bad("alice", "WebsiteBackup/restore_backup", &[SITE, backup, ("database", "alice_other")]);
    c.uapi_bad("bob", "WebsiteBackup/restore_backup", &[("domain", "bob.example"), backup]);

    c.uapi_good("alice", "WebsiteBackup/extract_backup", &[SITE, backup, ("path", "/old")]);
    let running = c.uapi_good("alice", "WebsiteBackup/list_operations", &[SITE]);
    assert_eq!(running[0]["extractPath"], "old");
    run(c);
    assert_eq!(std::fs::read(home(&dir, "alice").join("old/files/index.html")).unwrap(), b"hello");
    c.uapi_bad("alice", "WebsiteBackup/extract_backup", &[SITE, backup, ("path", "../bob")]);
    c.uapi_bad("bob", "WebsiteBackup/extract_backup", &[("domain", "bob.example"), backup, ("path", "x")]);

    std::fs::write(home(&dir, "alice").join(one["relativePath"].as_str().unwrap()), "damaged").unwrap();
    let id = c.uapi_good("alice", "WebsiteBackup/restore_backup", &[SITE, backup])["operationId"]
        .as_str()
        .unwrap()
        .to_owned();
    run(c);
    let failed = state(c, &id);
    assert!(failed["status"] == "failed" && !failed["error"].as_str().unwrap().is_empty(), "{failed}");

    let gone = c.uapi_good(
        "alice",
        "WebsiteBackup/delete_backup",
        &[("ids-1", backup.1), ("ids-2", "nothing"), ("ids-3", "")],
    );
    assert_eq!((gone.as_array().unwrap().len(), &gone[0]["ok"], &gone[1]["ok"]), (2, &json!(1), &json!(0)));
    c.uapi_bad("alice", "WebsiteBackup/delete_backup", &[("ids", "")]);
    c.assert_all_checked(
        WEBSITE_BACKUP.iter().map(|(n, _)| format!("WebsiteBackup/{n}")).collect::<Vec<_>>().iter().map(String::as_str),
    );
}

#[test]
fn wordpress() {
    let (mut c, dir) = client();
    let c = &mut c;
    // This server has no address for events.
    c.accept("WordPressBackup/any_running", ".sse_url: missing");
    c.accept("WordPressBackup/start", ".sse_url: missing");
    // Documented as always null, in the text.
    c.accept("WordPressBackup/any_running", ".id: null");
    c.accept("WordPressRestore/any_running", "\"id\":null");
    c.accept("PanelKeelWordPress/delete_backups", ".error: missing");

    assert_eq!(c.uapi_good("alice", "WordPressSite/retrieve", &[]), json!([]));
    let made = c.uapi_good("alice", "WordPressSite/create", &[]);
    assert_eq!(made["details"]["domain"], "alice.example", "{made}");
    // Only one fits there.
    c.uapi_bad("alice", "WordPressSite/create", &[]);
    c.broker.0.tend_apps();
    assert_eq!(c.uapi_good("alice", "WordPressSite/retrieve", &[])[0]["install_status"], "installed");

    let site = ("site", "alice.example");
    let any = |c: &mut Client, m: &str| c.uapi_good("alice", &format!("{m}/any_running"), &[]);
    assert_eq!(any(c, "WordPressBackup")["any_running"], 0);
    assert_eq!(any(c, "WordPressRestore")["items"]["last_outcome"]["have_outcome"], 0);
    c.uapi_bad("alice", "WordPressBackup/start", &[("site", "bob.example")]);
    c.uapi_bad("bob", "WordPressBackup/start", &[site]);
    c.uapi_good("alice", "WordPressBackup/start", &[site]);
    assert_eq!(c.uapi_good("alice", "WordPressBackup/cleanup", &[site])["ok"], 0);
    assert_eq!(c.uapi_good("alice", "WordPressBackup/cancel", &[site])["ok"], 1);
    assert_eq!(c.uapi_good("alice", "WordPressBackup/cancel", &[site])["ok"], 0);
    let id = c.uapi_good("alice", "WordPressBackup/start", &[site])["backup_id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("alice.example__20"), "{id}");
    assert_eq!(
        c.uapi_good("alice", "WordPressBackup/is_running", &[site]),
        json!({ "is_running": 1, "action_id": id })
    );
    assert_eq!(any(c, "WordPressBackup")["sites"], json!([{ "id": null, "site": "alice.example", "type": "backup" }]));
    run(c);
    assert_eq!(c.uapi_good("alice", "WordPressBackup/is_running", &[site])["is_running"], 0);
    let done = c.uapi_good("alice", "PanelKeelWordPress/list_backup_jobs", &[]);
    assert_eq!(done.as_array().unwrap().last().unwrap()["state"], "succeeded", "{done}");
    assert_eq!(c.uapi_good("alice", "WordPressBackup/cleanup", &[site])["ok"], 1);

    let all = c.uapi_good("alice", "WordPressBackup/get_available_backups", &[site]);
    let path = all["available"][0]["path"].as_str().unwrap().to_owned();
    assert_eq!(path, format!("/home/alice/wordpress-backups/{id}.tar.gz"));
    std::fs::write(home(&dir, "alice").join("public_html/index.html"), "bad").unwrap();
    let started = c.uapi_good("alice", "WordPressRestore/start", &[site, ("backup_path", &path)]);
    assert_eq!(started["restore_id"], json!(id));
    assert_eq!(any(c, "WordPressRestore")["items"]["any_running"], 1);
    assert_eq!(c.uapi_good("alice", "WordPressRestore/cleanup", &[site]), 0);
    run(c);
    let last = any(c, "WordPressRestore")["items"]["last_outcome"].clone();
    assert_eq!((&last["status"], &last["error"]), (&json!("success"), &json!("")), "{last}");
    assert_eq!(std::fs::read(home(&dir, "alice").join("public_html/index.html")).unwrap(), b"hello");
    assert_eq!(c.uapi_good("alice", "WordPressRestore/cleanup", &[site]), 1);
    c.uapi_bad("alice", "WordPressRestore/start", &[site, ("backup_path", "/etc/passwd")]);

    assert_eq!(c.uapi_good("alice", "PanelKeelWordPress/list_backups", &[])[0]["id"], json!(id));
    c.uapi_good("alice", "PanelKeelWordPress/extract_backup", &[("id", &id), ("path", "old")]);
    run(c);
    assert!(home(&dir, "alice").join("old/files/index.html").exists());
    // The functions for websites leave these alone.
    c.accept("WebsiteBackup/delete_backup", ".error: missing");
    assert_eq!(c.uapi_good("alice", "WebsiteBackup/delete_backup", &[("ids", &id)])[0]["ok"], 0);
    assert_eq!(c.uapi_good("alice", "PanelKeelWordPress/delete_backups", &[("ids", &id)])[0]["ok"], 1);

    let names = |module: &str, all: &[(&str, _)]| all.iter().map(|(n, _)| format!("{module}/{n}")).collect::<Vec<_>>();
    let mut all = names("WordPressBackup", WORDPRESS_BACKUP);
    all.extend(names("WordPressRestore", WORDPRESS_RESTORE));
    all.extend(names("WordPressSite", WORDPRESS_SITE));
    c.assert_all_checked(all.iter().map(String::as_str));
}
