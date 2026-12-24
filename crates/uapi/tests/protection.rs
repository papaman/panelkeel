//! Greylisting for customers, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::{protection::*, viruses, waiting};
use serde_json::json;

#[test]
fn greylisting_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    assert_eq!(c.uapi_good("alice", "cPGreyList/has_greylisting_enabled", &[]), json!({ "enabled": 0 }));
    c.good("enable_cpgreylist", &[]);
    assert_eq!(c.uapi_good("alice", "cPGreyList/has_greylisting_enabled", &[]), json!({ "enabled": 1 }));
    let domain = [("domains", "alice.example")];
    assert_eq!(c.uapi_good("alice", "cPGreyList/disable_domains", &domain)[0]["enabled"], 0);
    c.uapi_bad("bob", "cPGreyList/disable_domains", &domain);
    c.uapi_bad("bob", "cPGreyList/disable_domains", &[]);
    let list = c.uapi("alice", "cPGreyList/list_domains", &[]);
    assert_eq!(list["metadata"]["cPGreyList"], json!({ "total_enabled": 0, "total_disabled": 1 }));
    c.uapi_good("alice", "cPGreyList/list_domains", &[]);
    assert_eq!(c.uapi_good("alice", "cPGreyList/enable_domains", &domain)[0]["enabled"], 1);
    assert_eq!(c.uapi_good("alice", "cPGreyList/disable_all_domains", &[])[0]["enabled"], 0);
    assert_eq!(c.uapi_good("alice", "cPGreyList/enable_all_domains", &[])[0]["type"], "main");
    let names: Vec<String> = GREYLIST.iter().map(|(name, _)| format!("cPGreyList/{name}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn the_virus_scanner_matches_the_documentation() {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c.system(|s| {
        for (user, name, text) in [("alice", "a.txt", "good"), ("alice", "b.txt", "VIRUS"), ("bob", "c.txt", "VIRUS")] {
            std::fs::write(s.files.0.home(user, "/home/x").root.join(name), text).unwrap();
        }
    });
    // Documented as one object, for a function that gives several.
    c.accept("ClamScanner/get_scan_paths", ": should be an object");
    // Documented as null, in a way that the published types cannot say.
    c.accept("ClamScanner/start_scan", ": null is not object");
    let ids = |v: serde_json::Value| v.as_array().unwrap().iter().map(|a| a["id"].clone()).collect::<Vec<_>>();
    assert_eq!(
        ids(c.uapi_good("alice", "ClamScanner/get_scan_paths", &[])),
        ["home", "mail", "public_html", "public_ftp"]
    );
    c.own("panelkeel_set_virus_settings", &[("scan_paths", "home")]);
    assert_eq!(ids(c.uapi_good("alice", "ClamScanner/get_scan_paths", &[])), ["home"]);
    c.uapi_bad("alice", "ClamScanner/start_scan", &[("scan_type", "mail")]);
    c.uapi_bad("alice", "ClamScanner/start_scan", &[("scan_type", "../bob")]);
    c.uapi_bad("alice", "ClamScanner/get_scan_status", &[]);

    let home = [("scan_type", "home")];
    c.uapi_good("alice", "ClamScanner/start_scan", &home);
    c.uapi_bad("alice", "ClamScanner/start_scan", &home);
    let delete = [("actions", r#"{"b.txt":"delete"}"#)];
    c.uapi_bad("alice", "ClamScanner/disinfect_files", &delete);
    assert_eq!(c.uapi_good("alice", "ClamScanner/get_scan_status", &[])["scan_complete"], 0);
    c.uapi_good("bob", "ClamScanner/start_scan", &home);
    assert_eq!(c.uapi("bob", "PanelKeelViruses/stop", &[])["status"], 1);
    c.uapi_bad("bob", "PanelKeelViruses/stop", &[]);
    c.finish_scans();
    let status = c.uapi_good("alice", "ClamScanner/get_scan_status", &[]);
    assert_eq!((&status["scan_complete"], &status["scanned_file_count"]), (&json!(1), &json!(2)));
    let infected = c.uapi_good("alice", "ClamScanner/list_infected_files", &[]);
    assert_eq!(infected, json!([{ "file": "/home/alice/b.txt", "virus_type": "Test.Virus" }]));

    c.uapi_bad("alice", "ClamScanner/check_disinfection_status", &[]);
    for wrong in [r#"{"a.txt":"delete"}"#, r#"{"/home/bob/c.txt":"delete"}"#, r#"{"b.txt":"burn"}"#, "b.txt"] {
        c.uapi_bad("alice", "ClamScanner/disinfect_files", &[("actions", wrong)]);
    }
    c.uapi_good("alice", "ClamScanner/disinfect_files", &delete);
    let done = c.uapi_good("alice", "ClamScanner/check_disinfection_status", &[]);
    assert_eq!((&done["details"][0]["state"], &done["status"]), (&json!("deleted"), &json!("done")));
    let rest = c.uapi_good("alice", "ClamScanner/check_disinfection_status", &[("last_id", "1")]);
    assert_eq!(rest["details"].as_array().unwrap().len(), 1);
    assert_eq!(c.uapi_good("alice", "ClamScanner/list_infected_files", &[]), json!([]));
    let names: Vec<String> = viruses::SCANNER.iter().map(|(name, _)| format!("ClamScanner/{name}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn waiting_mail_matches_the_documentation() {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    let new = [("email", "me"), ("domain", "alice.example"), ("password", "correct-horse")];
    c.uapi_good("alice", "Email/add_pop", &new);
    let me = ("email", "me@alice.example");
    // Two real messages, as the mail server hands them over.
    let hello = "From: Sam <sam@s.example>\nTo: me@alice.example\nSubject: Hello\n\nHi.\n";
    let receive = |c: &mut Client, sender: &str| {
        c.system(|s| {
            let root = s.files.0.home("alice", "/home/alice").root;
            let mut m = panelkeel_verify::Mailbox::new(&root, "me@alice.example", false, false).unwrap();
            m.exim = "/bin/true".into();
            m.receive(sender, "", hello.as_bytes()).unwrap();
        });
    };

    for f in ["Email/add_pop", "Email/delete_pop"] {
        c.accept(f, ": null is not");
    }
    for f in WITHOUT_DATA {
        c.accept(&format!("BoxTrapper/{f}"), ": null is not object");
    }
    let list = |on: u8| json!([{ "account": "alice", "enabled": 0 }, { "account": me.1, "enabled": on }]);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/list_accounts", &[]), list(0));
    c.uapi_good("alice", "BoxTrapper/set_status", &[me, ("enabled", "1")]);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/list_accounts", &[]), list(1));
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_status", &[me]), 1);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_status", &[("email", "alice")]), 0);
    let some = [("regex", "ALICE\\.example$")];
    assert_eq!(c.uapi_good("alice", "BoxTrapper/list_accounts", &some).as_array().unwrap().len(), 1);
    c.uapi_bad("alice", "BoxTrapper/list_accounts", &[("regex", "(")]);
    let old = c.api2_good("alice", "BoxTrapper/accountmanagelist", &[]);
    assert_eq!((&old[1]["accounturi"], &old[1]["status"]), (&json!("me%40alice.example"), &json!("enabled")));

    let get = "BoxTrapper/get_configuration";
    let start = json!({
        "enable_auto_whitelist": 1, "from_addresses": me.1, "from_name": "", "queue_days": 14, "spam_score": -2.5,
        "whitelist_by_association": 0,
    });
    assert_eq!(c.uapi_good("alice", get, &[me]), start);
    let mut change = vec![me, ("enable_auto_whitelist", "0"), ("queue_days", "3"), ("whitelist_by_association", "1")];
    c.uapi_bad("alice", "BoxTrapper/save_configuration", &change);
    change.push(("from_addresses", "me@alice.example, shop@alice.example"));
    c.uapi_good("alice", "BoxTrapper/save_configuration", &change);
    let saved = c.uapi_good("alice", get, &[me]);
    assert_eq!((&saved["queue_days"], &saved["spam_score"]), (&json!(3), &json!(-2.5)));
    assert_eq!(saved["from_addresses"], "me@alice.example,shop@alice.example");
    change.push(("from_addresses", "me@bob.example"));
    c.uapi_bad("alice", "BoxTrapper/save_configuration", &change);

    let names = json!(["blacklist", "returnverify", "verify", "verifyreleased"]);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/list_email_templates", &[]), names);
    let verify = [me, ("template", "verify")];
    let text = c.uapi_good("alice", "BoxTrapper/get_email_template", &verify);
    let own = "To: %email%\nSubject: verify#%msgid%\n\nAnswer, please.";
    let save = "BoxTrapper/save_email_template";
    c.uapi_good("alice", save, &[verify[0], verify[1], ("contents", own)]);
    c.uapi_bad("alice", save, &[verify[0], verify[1], ("contents", "Hello")]);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_email_template", &verify), own);
    c.uapi_good("alice", "BoxTrapper/reset_email_template", &verify);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_email_template", &verify), text);
    c.uapi_bad("alice", "BoxTrapper/get_email_template", &[me, ("template", "../../x")]);

    for name in ["allowlist", "blocklist", "ignorelist"] {
        let (get, set) = (format!("BoxTrapper/get_{name}"), format!("BoxTrapper/set_{name}"));
        c.uapi_good("alice", &set, &[me, ("rules-1", "from \\@x\\.example$"), ("rules-2", "subject lottery")]);
        assert_eq!(c.uapi_good("alice", &get, &[me]), json!(["from \\@x\\.example$", "subject lottery"]));
        c.uapi_bad("alice", &set, &[me, ("rules", "x@x.example")]);
        c.uapi_bad("alice", &set, &[me]);
        c.uapi_good("alice", &set, &[me, ("rules", "")]);
        assert_eq!(c.uapi_good("alice", &get, &[me]), json!([]));
    }
    c.uapi_good(
        "alice",
        "BoxTrapper/set_forwarders",
        &[me, ("forwarder", "a@x.example"), ("forwarder", "b@x.example")],
    );
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_forwarders", &[me]), json!(["a@x.example", "b@x.example"]));
    c.uapi_bad("alice", "BoxTrapper/set_forwarders", &[me, ("forwarder", "|/bin/sh")]);

    let queue = "BoxTrapper/list_queued_messages";
    for (function, more) in [
        ("whitelist_messages", None),
        ("blacklist_messages", None),
        ("ignore_messages", None),
        ("deliver_messages", Some(("all_like", "1"))),
        ("delete_messages", Some(("all_like", "0"))),
        ("process_messages", Some(("action", "deleteall"))),
    ] {
        let sender = format!("{function}@s.example");
        receive(&mut c, &sender);
        for name in ["allowlist", "blocklist", "ignorelist"] {
            c.uapi_good("alice", &format!("BoxTrapper/set_{name}"), &[me, ("rules", "")]);
        }
        let waiting = c.uapi_good("alice", queue, &[me]);
        assert_eq!((&waiting[0]["from"], &waiting[0]["subject"]), (&json!(sender), &json!("Hello")));
        let file = waiting[0]["queuefile"].as_str().unwrap().to_owned();
        let text = c.uapi_good("alice", "BoxTrapper/get_message", &[me, ("queuefile", &file)]);
        assert!(text["content"].as_str().unwrap().starts_with(&format!("From {sender} ")));
        let function = format!("BoxTrapper/{function}");
        // Documented as only there if something went wrong.
        for only in ["failed", "reason", "warning"] {
            c.accept(&function, &format!("[].{only}: missing"));
        }
        // For one of these functions, the published types have the number as text.
        c.accept(&function, "[].failed: 1 is not string");
        let mut params = vec![me, ("queuefile", file.as_str())];
        params.extend(more);
        let done = c.uapi_good("alice", &function, &params);
        assert_eq!((&done[0]["email"], &done[0]["matches"]), (&json!(sender), &json!([file])));
        assert_eq!(c.uapi_good("alice", queue, &[me]), json!([]));
        let again = c.uapi_good("alice", &function, &params);
        assert_eq!((&again[0]["failed"], &again[0]["matches"]), (&json!(1), &json!([])));
        c.uapi_bad("alice", "BoxTrapper/get_message", &[me, ("queuefile", &file)]);
    }
    let log = c.uapi_good("alice", "BoxTrapper/get_log", &[me]);
    assert_eq!(log["lines"].as_array().unwrap().len(), 6);

    // Nobody reaches the mailbox of another account, by any function.
    let functions: Vec<String> = waiting::WAITING.iter().map(|(n, _)| format!("BoxTrapper/{n}")).collect();
    for f in functions.iter().filter(|f| !f.contains("/list_accounts") && !f.contains("/list_email_templates")) {
        c.uapi_bad(
            "bob",
            f,
            &[me, ("enabled", "0"), ("queuefile", "x.msg"), ("rules", ""), ("forwarder", ""), ("action", "delete")],
        );
    }
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_status", &[me]), 1);
    // A new mailbox with the same name starts again.
    c.uapi_good("alice", "Email/delete_pop", &[me]);
    c.uapi_good("alice", "Email/add_pop", &new);
    assert_eq!(c.uapi_good("alice", "BoxTrapper/get_status", &[me]), 0);
    c.assert_all_checked(functions.iter().map(String::as_str));
}

const WITHOUT_DATA: [&str; 8] = [
    "reset_email_template",
    "save_configuration",
    "save_email_template",
    "set_allowlist",
    "set_blocklist",
    "set_forwarders",
    "set_ignorelist",
    "set_status",
];
