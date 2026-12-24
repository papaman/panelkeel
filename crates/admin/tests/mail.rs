//! The functions for the accounts' mail, against the published shapes.

use panelkeel_admin::mail::FUNCTIONS;
use panelkeel_testing::Client;
use serde_json::json;

const DOMAIN: (&str, &str) = ("domain", "alice.example");
const USER: (&str, &str) = ("user", "alice");
const ACCOUNT: (&str, &str) = ("account", "info@alice.example");

#[test]
fn everything_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), DOMAIN]);
    c.uapi("alice", "Email/add_pop", &[("email", "info"), ("password", "12345luggage")]);
    assert_eq!(c.good("list_pops_for", &[USER])["data"]["pops"], json!(["info@alice.example"]));
    c.bad("list_pops_for", &[("user", "nobody")]);

    let state = |c: &mut Client| {
        let row = c.good("accountsummary", &[USER])["data"]["acct"][0].clone();
        (row["outgoing_mail_hold"].clone(), row["outgoing_mail_suspended"].clone())
    };
    for (function, expected) in [
        ("hold_outgoing_email", (1, 0)),
        ("release_outgoing_email", (0, 0)),
        ("suspend_outgoing_email", (0, 1)),
        ("unsuspend_outgoing_email", (0, 0)),
    ] {
        c.good(function, &[USER]);
        assert_eq!(state(&mut c), (json!(expected.0), json!(expected.1)), "{function}");
        c.bad(function, &[("user", "root")]);
    }
    c.good("set_user_email_forward_destination", &[USER, ("forward_to", "a@else.example, b@else.example")]);
    let to = c.good("get_user_email_forward_destination", &[USER])["data"]["forward_to"].clone();
    assert_eq!(to, json!(["a@else.example", "b@else.example"]));
    c.bad("set_user_email_forward_destination", &[USER, ("forward_to", "|/bin/sh")]);
    c.good("set_user_email_forward_destination", &[USER, ("forward_to", "alice")]);
    assert_eq!(c.good("get_user_email_forward_destination", &[USER])["data"]["forward_to"], json!([]));

    c.good("updateuserdomains", &[]);
    let two = [DOMAIN, ("mx_host", "10.0.0.5"), ("domain-1", "far.example"), ("mx_host-1", "mx.far.example")];
    c.good("set_manual_mx_redirects", &two);
    let former = c.good("unset_manual_mx_redirects", &[DOMAIN, ("domain-1", "none.example")]);
    assert_eq!(former["data"]["payload"], json!({ "alice.example": "10.0.0.5", "none.example": null }));
    c.bad("set_manual_mx_redirects", &[DOMAIN]);

    c.good("fetch_mail_queue", &[]);
    c.good("normalize_user_email_configuration", &[("username", "alice")]);
    let done = c.good("panelkeel_repair_mail_permissions", &[("user", "alice")]);
    assert_eq!(done["data"], json!({ "changed": 2, "foreign": 1 }));
    let way = [("user", "alice"), ("domain", "alice.example"), ("mxcheck", "remote")];
    c.good("panelkeel_set_mail_routing", &way);
    let all = c.good("panelkeel_mail_routing", &[]);
    let row = all["data"]["domains"].as_array().unwrap().iter().find(|d| d["domain"] == "alice.example").cloned();
    let wanted = json!({ "detected": "remote", "domain": "alice.example", "mxcheck": "remote", "user": "alice" });
    assert_eq!(row, Some(wanted));
    c.bad("panelkeel_set_mail_routing", &[way[0], way[1], ("mxcheck", "elsewhere")]);
    c.bad("panelkeel_set_mail_routing", &[way[0], ("domain", "nobody.example"), way[2]]);
    c.good("panelkeel_set_mail_routing", &[way[0], way[1], ("mxcheck", "auto")]);
    c.good("terminate_cpuser_mailbox_sessions", &[("username", "alice")]);
    c.good("get_mailbox_status", &[ACCOUNT]);
    let folders = c.good("get_mailbox_status_list", &[("account", "_mainaccount@alice.example")]);
    assert_eq!(folders["data"]["mailboxes"][0]["guid"], "alice-INBOX");
    let guid = ("mailbox_guid", "info@alice.example-INBOX");
    c.good("expunge_mailbox_messages", &[ACCOUNT, ("mailbox", "INBOX"), ("query", "all")]);
    c.good("expunge_messages_for_mailbox_guid", &[ACCOUNT, guid, ("query", "all")]);
    c.bad("expunge_messages_for_mailbox_guid", &[("account", "alice"), guid, ("query", "all")]);

    // Documented to appear only where something is wrong.
    for name in ["validate_current_dkims", "validate_current_spfs", "validate_current_dmarcs"] {
        c.accept(name, "error: missing");
        c.accept(name, "reason: missing");
        assert_eq!(c.good(name, &[DOMAIN])["data"]["payload"][0]["state"], "VALID", "{name}");
    }
    c.good("disable_dkim", &[DOMAIN]);
    c.good("ensure_dkim_keys_exist", &[DOMAIN]);
    c.good("enable_dkim", &[DOMAIN]);
    let keys = c.good("fetch_dkim_private_keys", &[DOMAIN]);
    let key = keys["data"]["payload"][0]["pem"].as_str().unwrap().to_owned();
    c.good("install_dkim_private_keys", &[DOMAIN, ("key", &key)]);
    c.good("install_spf_records", &[DOMAIN, ("record", "v=spf1 -all")]);
    c.good("apply_dmarc", &[DOMAIN, ("policy", "v=DMARC1; p=reject;")]);
    c.good("remove_dmarc", &[DOMAIN]);
    c.bad("remove_dmarc", &[]);

    c.bad("set_default_dmarc_record", &[("record", "p=none")]);
    c.good("set_default_dmarc_record", &[("record", "v=DMARC1; p=quarantine;")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let row = c.good("validate_current_dmarcs", &[("domain", "bob.example")])["data"]["payload"][0].clone();
    assert_eq!(row["record"], "v=DMARC1; p=quarantine;");
    c.good("set_default_dmarc_record", &[("record", "")]);
    let now = c.good("get_default_dmarc_record", &[]);
    assert_eq!(now["data"]["payload"]["record"], "v=DMARC1; p=none;");
    c.assert_all_checked(FUNCTIONS.iter().map(|(n, _)| *n));
}

#[test]
fn a_new_account_gets_the_mail_settings_it_was_created_with() {
    let mut c = Client::new();
    let off = ["dkim", "spf", "dmarc", "spamassassin", "spambox"].map(|n| (n, "0"));
    let p = [&[("username", "alice"), DOMAIN, ("mxcheck", "remote")], &off[..]].concat();
    let made = c.good("createacct", &p);
    let raw = made["metadata"]["output"]["raw"].as_str().unwrap();
    assert!(!raw.contains("Not applied"), "{raw}");
    let spam = c.uapi("alice", "Email/get_spam_settings", &[])["data"].clone();
    assert_eq!((&spam["spam_enabled"], &spam["spam_box_enabled"]), (&json!(0), &json!(0)));
    assert_eq!(c.uapi("alice", "Email/list_mxs", &[])["data"][0]["mxcheck"], "remote");
    let states = ["dkims", "spfs", "dmarcs"]
        .map(|n| c.uapi("alice", &format!("EmailAuth/validate_current_{n}"), &[DOMAIN])["data"][0]["state"].clone());
    assert_eq!(states, ["MISSING", "MISSING", "MISSING"]);

    let on = ["dkim", "spf", "dmarc", "spamassassin", "spambox"].map(|n| (n, "1"));
    let p = |user, domain| [&[("username", user), ("domain", domain)], &on[..]].concat();
    let made = c.good("createacct", &p("bob", "bob.example"));
    assert!(!made["metadata"]["output"]["raw"].as_str().unwrap().contains("Not applied"));
}
