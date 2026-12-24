//! `Email`, `EmailAuth`, `Mailboxes` and `SpamAssassin`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::mail::{EMAIL, EMAIL_AUTH, MAILBOXES, SPAM_ASSASSIN};
use serde_json::{Value, json};

/// Functions whose `data` the documentation describes as null, though its type says object.
const NULL: &[&str] = &[
    "Email/add_auto_responder",
    "Email/add_list",
    "Email/add_spam_filter",
    "Email/delete_auto_responder",
    "Email/delete_domain_forwarder",
    "Email/delete_filter",
    "Email/delete_forwarder",
    "Email/delete_list",
    "Email/delete_pop",
    "Email/disable_spam_assassin",
    "Email/disable_spam_box",
    "Email/edit_pop_quota",
    "Email/enable_spam_assassin",
    "Email/enable_spam_box",
    "Email/hold_outgoing",
    "Email/passwd_list",
    "Email/passwd_pop",
    "Email/release_outgoing",
    "Email/reorder_filters",
    "Email/set_list_privacy_options",
    "Email/suspend_incoming",
    "Email/suspend_login",
    "Email/unsuspend_login",
    "Email/unsuspend_outgoing",
];

fn client() -> Client {
    let mut c = Client::new();
    for name in NULL {
        c.accept(name, ": null is not object");
    }
    // Their documentation shows the wrapper of the whole answer in place of the data.
    for name in ["Email/dispatch_client_settings", "Email/terminate_mailbox_sessions", "SpamAssassin/clear_spam_box"] {
        c.accept(name, ": should be an object");
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("password", "correct-horse")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

const INFO: (&str, &str) = ("email", "info@alice.example");
const DOMAIN: (&str, &str) = ("domain", "alice.example");

fn add_info(c: &mut Client) {
    let made = c.uapi_good("alice", "Email/add_pop", &[INFO, ("password", "12345luggage"), ("quota", "500")]);
    assert_eq!(made, "info+alice.example");
}

fn mailboxes(c: &mut Client) {
    // The type says a number, but the text says that it has its unit.
    c.accept("Email/list_pops_with_disk", ".humandiskquota");
    add_info(c);
    let hash = "$6$abcdefgh$R0TSgfPRHfDjT5PP5RJGv39FhiGTNNPvM7IFpCBjXijMmlMZk9yI8T3LqGuntc9fdKb5eX.lGL7wBS9e4DAWn/";
    c.uapi_good(
        "alice",
        "Email/add_pop",
        &[("email", "two"), DOMAIN, ("password_hash", hash), ("send_welcome_email", "1")],
    );
    c.uapi_bad("alice", "Email/add_pop", &[("email", "three"), ("password", "12345luggage"), ("quota", "9999")]);
    c.uapi_bad("alice", "Email/add_pop", &[("email", "three"), ("password", "x-luggage"), ("password_hash", hash)]);
    c.uapi_bad("alice", "Email/add_pop", &[("email", "x@bob.example"), ("password", "12345luggage")]);
    c.uapi_bad("alice", "Email/add_pop", &[INFO, ("domain", "bob.example"), ("password", "12345luggage")]);

    let check = |c: &mut Client, p| c.uapi_good("alice", "Email/verify_password", &[INFO, ("password", p)]);
    assert_eq!((check(c, "12345luggage"), check(c, "wrong")), (json!(1), json!(0)));
    c.uapi_good("alice", "Email/passwd_pop", &[("email", "info"), DOMAIN, ("password", "new-luggage")]);
    assert_eq!(check(c, "new-luggage"), 1);

    let all = c.uapi_good("alice", "Email/list_pops", &[]);
    assert_eq!(all[0]["login"], "Main Account");
    let some = c.uapi_good("alice", "Email/list_pops", &[("skip_main", "1"), ("regex", "/^info/")]);
    assert_eq!(some, json!([{"email": INFO.1, "login": INFO.1, "suspended_incoming": 0, "suspended_login": 0}]));
    assert_eq!(c.uapi_good("alice", "Email/count_pops", &[]), 2);
    assert_eq!(c.uapi_good("bob", "Email/count_pops", &[]), 0);
    c.uapi_bad("alice", "Email/list_pops", &[("regex", "(")]);

    for (function, back) in [
        ("suspend_login", "unsuspend_login"),
        ("suspend_incoming", "unsuspend_incoming"),
        ("suspend_outgoing", "unsuspend_outgoing"),
        ("hold_outgoing", "release_outgoing"),
    ] {
        let restricted = |c: &mut Client| {
            let p = [("email", "info"), DOMAIN, ("get_restrictions", "1")];
            c.uapi_good("alice", "Email/list_pops_with_disk", &p)[0]["has_suspended"].clone()
        };
        c.uapi_good("alice", &format!("Email/{function}"), &[INFO]);
        assert_eq!(restricted(c), 1, "{function}");
        c.uapi_good("alice", &format!("Email/{back}"), &[INFO]);
        assert_eq!(restricted(c), 0, "{back}");
        c.uapi_bad("bob", &format!("Email/{function}"), &[INFO]);
    }
    let p = [("get_restrictions", "1"), ("infinitylang", "1"), ("maxaccounts", "2")];
    let rows = c.uapi_good("alice", "Email/list_pops_with_disk", &p);
    assert_eq!(
        (rows.as_array().unwrap().len(), &rows[0]["diskquota"], &rows[1]["diskquota"]),
        (2, &json!("∞"), &json!(500))
    );
    assert_eq!(rows[1]["humandiskused"], "1\u{a0}MB");
    let image =
        c.uapi_good("alice", "Email/list_pops_with_disk", &[("infinityimg", "\"><b>"), ("get_restrictions", "1")]);
    assert!(!image.to_string().contains("<b>"));

    c.uapi_good("alice", "Email/edit_pop_quota", &[("email", "info"), DOMAIN, ("quota", "99999")]);
    assert_eq!(c.uapi_good("alice", "Email/get_pop_quota", &[("email", "info")]), 1024);
    assert_eq!(c.uapi_good("alice", "Email/get_pop_quota", &[("email", "info"), ("as_bytes", "1")]), 1u64 << 30);
    for (name, value) in [
        ("get_default_email_quota", 1u64 << 30),
        ("get_default_email_quota_mib", 1024),
        ("get_max_email_quota", 1 << 30),
        ("get_max_email_quota_mib", 1024),
        ("get_main_account_disk_usage_bytes", 1 << 20),
    ] {
        assert_eq!(c.uapi_good("alice", &format!("Email/{name}"), &[]), value, "{name}");
    }
    assert_eq!(c.uapi_good("alice", "Email/get_main_account_disk_usage", &[]), "1 MB");
    assert_eq!(c.uapi_good("alice", "Email/get_disk_usage", &[("user", "info"), DOMAIN])["diskused"], 1.0);
    assert_eq!(c.uapi_good("alice", "Email/account_name", &[("display", "1")]), "Main Account");

    c.uapi_good("alice", "Email/enable_mailbox_autocreate", &[INFO]);
    assert_eq!(c.uapi_good("alice", "Email/get_mailbox_autocreate", &[INFO]), 1);
    c.uapi_good("alice", "Email/disable_mailbox_autocreate", &[INFO]);
    assert_eq!(c.uapi_good("alice", "Email/get_mailbox_autocreate", &[INFO]), 0);
    assert_eq!(c.uapi_good("alice", "Email/get_held_message_count", &[INFO]), 0);
    assert_eq!(c.uapi_good("alice", "Email/delete_held_messages", &[INFO]), 0);
    c.uapi_good("alice", "Email/terminate_mailbox_sessions", &[]);

    // Documented to be missing if there is no calendar service.
    c.accept("Email/get_client_settings", ".activesync_");
    let s = c.uapi_good("alice", "Email/get_client_settings", &[("account", INFO.1)]);
    assert_eq!((&s["inbox_host"], &s["inbox_username"]), (&json!("server.example.com"), &json!(INFO.1)));
    c.uapi_good("alice", "Email/dispatch_client_settings", &[("account", INFO.1), ("to", "me@else.example")]);
    c.uapi_good("alice", "Email/get_webmail_settings", &[]);
    assert_eq!(c.uapi_good("alice", "Email/has_plaintext_authentication", &[]), 0);
    c.uapi_good("alice", "Email/fetch_charmaps", &[]);
    c.uapi_good("alice", "Email/get_charsets", &[]);

    let folders = c.uapi_good("alice", "Mailboxes/get_mailbox_status_list", &[("account", INFO.1)]);
    let guid = folders[0]["guid"].as_str().unwrap().to_owned();
    let query = ("query", "savedbefore 52w");
    let (account, mailbox) = (("account", INFO.1), ("mailbox", "INBOX"));
    c.uapi_good("alice", "Mailboxes/expunge_mailbox_messages", &[account, mailbox, query]);
    c.uapi_good("alice", "Mailboxes/expunge_messages_for_mailbox_guid", &[account, ("mailbox_guid", &guid), query]);
    c.uapi_bad("alice", "Mailboxes/expunge_mailbox_messages", &[account, ("mailbox", "*"), query]);
    c.uapi_bad("alice", "Mailboxes/expunge_mailbox_messages", &[account, mailbox, ("query", "-A all")]);
    c.uapi_bad("bob", "Mailboxes/get_mailbox_status_list", &[account]);
    c.uapi_good("alice", "Mailboxes/has_utf8_mailbox_names", &[]);

    c.uapi_good("alice", "Email/delete_pop", &[INFO]);
    c.uapi_bad("alice", "Email/delete_pop", &[INFO]);
}

fn forwarders(c: &mut Client) {
    add_info(c);
    let email = ("email", "sales@alice.example");
    let to = ("fwdemail", "a@else.example, b@else.example");
    let made = c.uapi_good("alice", "Email/add_forwarder", &[DOMAIN, email, ("fwdopt", "fwd"), to]);
    assert_eq!(made.as_array().unwrap().len(), 2);
    let add = |name: &'static str, more: &[(&'static str, &'static str)]| [&[DOMAIN, ("email", name)], more].concat();
    c.uapi_good("alice", "Email/add_forwarder", &add("gone", &[("fwdopt", "blackhole")]));
    c.uapi_good("alice", "Email/add_forwarder", &add("no", &[("fwdopt", "fail"), ("failmsgs", "No <b>one</b>")]));
    c.uapi_good("alice", "Email/add_forwarder", &add("run", &[("fwdopt", "pipe"), ("pipefwd", "mail.pl")]));
    c.uapi_good("alice", "Email/add_forwarder", &add("me", &[("fwdopt", "system"), ("fwdsystem", "alice")]));
    for bad in [
        add("x", &[("fwdopt", "system"), ("fwdsystem", "root")]),
        add("x", &[("fwdopt", "pipe"), ("pipefwd", "../../bin/sh")]),
        add("x", &[("fwdopt", "pipe"), ("pipefwd", "x.pl $(id)")]),
        add("x", &[("fwdopt", "fwd"), ("fwdemail", "/etc/passwd")]),
        add("x", &[("fwdopt", "fwd"), ("fwdemail", ":include:/etc/passwd@else.example")]),
        add("x", &[("fwdopt", "other")]),
    ] {
        c.uapi_bad("alice", "Email/add_forwarder", &bad);
    }
    let all = c.uapi_good("alice", "Email/list_forwarders", &[DOMAIN]);
    // What these two answer is checked with the backups.
    c.uapi_good("alice", "Email/list_forwarders_backups", &[]);
    c.uapi_good("alice", "Email/list_filters_backups", &[]);
    let find = |name: &str| all.as_array().unwrap().iter().find(|r| r["dest"] == name).unwrap().clone();
    assert_eq!(find("run@alice.example")["forward"], "|/home/alice/mail.pl");
    assert_eq!(find("no@alice.example")["html_forward"], ":fail: No &lt;b&gt;one&lt;/b&gt;");
    assert_eq!(find("me@alice.example")["uri_dest"], "me%40alice.example");
    assert_eq!(c.uapi_good("alice", "Email/count_forwarders", &[]), 6);
    let some = c.uapi_good("alice", "Email/list_forwarders", &[DOMAIN, ("regex", "^b@")]);
    assert_eq!(some.as_array().unwrap().len(), 1);
    c.uapi_bad("bob", "Email/list_forwarders", &[DOMAIN]);
    for to in ["|/home/alice/mail.pl", "/home/alice/mail.pl"] {
        let last = to.starts_with('/');
        if last {
            c.uapi_good("alice", "Email/add_forwarder", &add("run", &[("fwdopt", "pipe"), ("pipefwd", "mail.pl")]));
        }
        c.uapi_good("alice", "Email/delete_forwarder", &[("address", "run@alice.example"), ("forwarder", to)]);
    }

    let to = ("destdomain", "else.example");
    c.uapi_good("alice", "Email/add_domain_forwarder", &[DOMAIN, to]);
    let all = c.uapi_good("alice", "Email/list_domain_forwarders", &[]);
    assert_eq!(all, json!([{"dest": "alice.example", "forward": "else.example"}]));
    c.uapi_bad("bob", "Email/add_domain_forwarder", &[DOMAIN, to]);
    c.uapi_good("alice", "Email/delete_domain_forwarder", &[DOMAIN]);

    let user = ("user", "alice");
    let default =
        |c: &mut Client| c.uapi_good("alice", "Email/list_default_address", &[user])[0]["defaultaddress"].clone();
    assert_eq!(default(c), "alice");
    let p = [("fwdopt", "fail"), ("failmsgs", "Nobody here"), DOMAIN];
    assert_eq!(c.uapi_good("alice", "Email/set_default_address", &p)[0]["dest"], ":fail: Nobody here");
    c.uapi_good("alice", "Email/set_default_address", &[("fwdopt", "system")]);
    assert_eq!(default(c), "alice");
    c.uapi_bad("alice", "Email/list_default_address", &[("user", "bob")]);

    let answer = [
        email,
        DOMAIN,
        ("from", "Alice Ä"),
        ("subject", "Away"),
        ("body", "Dear %from%,\nback soon"),
        ("is_html", "0"),
        ("interval", "24"),
        ("start", "0"),
        ("stop", "1999999999"),
    ];
    c.uapi_good("alice", "Email/add_auto_responder", &answer);
    let r = c.uapi_good("alice", "Email/get_auto_responder", &[email]);
    assert_eq!((&r["from"], &r["interval"], &r["stop"]), (&json!("Alice Ä"), &json!(24), &json!(1999999999)));
    assert_eq!(c.uapi_good("alice", "Email/list_auto_responders", &[DOMAIN])[0]["subject"], "Away");
    assert_eq!(c.uapi_good("alice", "Email/count_auto_responders", &[]), 1);
    let mut bad = answer;
    bad[3].1 = "Away\nBcc: everyone@else.example";
    c.uapi_bad("alice", "Email/add_auto_responder", &bad);
    bad = answer;
    bad[2].1 = "bob@bob.example";
    c.uapi_bad("alice", "Email/add_auto_responder", &bad);
    c.uapi_good("alice", "Email/delete_auto_responder", &[email]);
    c.uapi_bad("alice", "Email/get_auto_responder", &[email]);
}

fn filter<'a>(name: &'a str, more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let rest = [("part1", "$header_subject:"), ("match1", "contains"), ("val1", "a \"$b\" \\N"), ("action1", "finish")];
    [&[("filtername", name)], &rest[..], more].concat()
}

fn filters(c: &mut Client) {
    add_info(c);
    let account = ("account", INFO.1);
    // Documented: only the filter of a mailbox has this.
    c.accept("Email/store_filter", ".account: missing");
    c.uapi_good("alice", "Email/store_filter", &filter("whole", &[]));
    let two = [
        account,
        ("opt1", "and"),
        ("part2", "$h_x-Spam-Score:"),
        ("match2", "is above"),
        ("val2", "4"),
        ("action2", "save"),
        ("dest2", "/home/alice/mail/junk"),
    ];
    assert_eq!(c.uapi_good("alice", "Email/store_filter", &filter("one", &two))["account"], INFO.1);
    c.uapi_good("alice", "Email/store_filter", &filter("two", &[account]));
    // The list of parts here lacks the one for the score, which `store_filter` documents.
    c.accept("Email/get_filter", ".rules[].part");
    let f = c.uapi_good("alice", "Email/get_filter", &[account, ("filtername", "one")]);
    assert_eq!((&f["rules"][0]["opt"], &f["rules"][0]["val"]), (&json!("and"), &json!("a \"$b\" \\N")));
    assert_eq!(f["actions"][1]["dest"], "/home/alice/mail/junk/");

    c.uapi_good("alice", "Email/reorder_filters", &[("filter1", "two"), ("filter2", "one"), ("mailbox", INFO.1)]);
    c.uapi_good("alice", "Email/disable_filter", &[account, ("filtername", "one")]);
    let names = |v: &Value| v.as_array().unwrap().iter().map(|f| f["filtername"].clone()).collect::<Vec<_>>();
    let all = c.uapi_good("alice", "Email/list_filters", &[account]);
    assert_eq!((names(&all), &all[1]["enabled"]), (vec![json!("two"), json!("one")], &json!(0)));
    c.uapi_good("alice", "Email/store_filter", &filter("new", &[account, ("oldfiltername", "one")]));
    let all = c.uapi_good("alice", "Email/list_filters", &[account]);
    assert_eq!((names(&all), &all[1]["enabled"]), (vec![json!("two"), json!("new")], &json!(0)));
    c.uapi_good("alice", "Email/enable_filter", &[account, ("filtername", "new")]);
    c.uapi_bad("alice", "Email/enable_filter", &[account, ("filtername", "one")]);
    assert_eq!(c.uapi_good("alice", "Email/count_filters", &[]), 1);

    for bad in [
        filter("x", &[("action2", "save"), ("dest2", "/etc/cron.d/x")]),
        filter("x", &[("action2", "save"), ("dest2", "mail/../.ssh/authorized_keys")]),
        filter("x", &[("action2", "pipe"), ("dest2", "/bin/sh")]),
        filter("x", &[("action2", "deliver")]),
        filter("x", &[("action2", "logwrite"), ("dest2", "x")]),
        filter("x", &[("part2", "${run{id}}"), ("match2", "is"), ("val2", "x")]),
        filter("x", &[("part2", "$header_to:"), ("match2", "is x or $sender_host"), ("val2", "x")]),
        filter("x", &[("part2", "$header_to:"), ("match2", "is above"), ("val2", "x")]),
        filter("x", &[("part2", "$header_to:"), ("match2", "matches"), ("val2", "[")]),
        filter("x\nendif", &[]),
    ] {
        c.uapi_bad("alice", "Email/store_filter", &bad);
    }
    c.uapi_bad("bob", "Email/store_filter", &filter("x", &[account]));

    let trace = c.uapi_good("alice", "Email/trace_filter_data", &[("msg", "Subject: x\n\nTest")]);
    assert_eq!(trace["matched_conditions"], json!([{"sub_condition": 0, "text": "$header_to: contains x"}]));
    assert_eq!(
        trace["results"][2],
        json!({"significant": 1, "text": "Filtering did not set up a significant delivery."})
    );
    c.uapi_good("alice", "Email/trace_filter", &[("msg", "Test"), account]);
    c.uapi_bad("bob", "Email/trace_filter", &[("msg", "Test")]);
    c.uapi_good("alice", "Email/delete_filter", &[account, ("filtername", "two")]);
}

fn spam(c: &mut Client) {
    add_info(c);
    let account = ("account", INFO.1);
    c.accept("Email/get_spam_settings", "cpuser_spam_auto_delete");
    c.accept("Email/get_spam_settings", "spam_auto_delete_score: null");
    c.accept("Email/get_spam_settings", "spam_auto_delete: missing");
    c.accept("Email/get_spam_settings", "spam_auto_delete_score: missing");
    let settings = |c: &mut Client, p: &[_]| c.uapi_good("alice", "Email/get_spam_settings", p);
    let first = settings(c, &[]);
    assert_eq!(
        (&first["spam_enabled"], &first["spam_box_enabled"], &first["spam_auto_delete"]),
        (&json!(1), &json!(1), &json!(0))
    );
    c.uapi_good("alice", "Email/add_spam_filter", &[("required_score", "8")]);
    assert_eq!(settings(c, &[])["spam_auto_delete_score"], 8);
    let own = settings(c, &[account]);
    assert_eq!((&own["cpuser_spam_auto_delete_score"], own.get("spam_auto_delete")), (&json!(8), None));
    c.uapi_bad("alice", "Email/add_spam_filter", &[("required_score", "9"), account]);
    c.uapi_bad("alice", "Email/add_spam_filter", &[("required_score", "0")]);
    c.uapi_good("alice", "Email/add_spam_filter", &[("required_score", "6"), account]);
    assert_eq!(settings(c, &[account])["spam_auto_delete_score"], 6);
    c.uapi_good("alice", "Email/disable_spam_autodelete", &[]);
    assert_eq!(settings(c, &[account])["cpuser_spam_auto_delete"], 0);
    for name in ["disable_spam_box", "disable_spam_assassin", "enable_spam_box", "enable_spam_assassin"] {
        c.uapi_good("alice", &format!("Email/{name}"), &[]);
    }
    let set = |name| ("preference", name);
    // It stands for further lists, which appear under their own names.
    c.accept("SpamAssassin/update_user_preference", ".additionalProperties: missing");
    c.uapi_good("alice", "SpamAssassin/update_user_preference", &[set("required_score"), ("value", "5.1")]);
    c.uapi_good("alice", "SpamAssassin/update_user_preference", &[set("score"), ("value", "ACT_NOW_CAPS 1")]);
    c.uapi_good("alice", "SpamAssassin/update_user_preference", &[set("whitelist_from"), ("value", "*@else.example")]);
    let all = c.uapi_good("alice", "SpamAssassin/get_user_preferences", &[]);
    let expected = json!({"blacklist_from": [], "required_score": [5.1], "score": ["ACT_NOW_CAPS 1"], "whitelist_from": ["*@else.example"]});
    assert_eq!(all, expected);
    c.uapi_good("alice", "SpamAssassin/update_user_preference", &[set("whitelist_from")]);
    for (name, value) in [("loadplugin", "x /tmp/x.pm"), ("score", "X 1\nloadplugin x"), ("header", "X To =~ /(a+)+/")]
    {
        c.uapi_bad("alice", "SpamAssassin/update_user_preference", &[set(name), ("value", value)]);
    }
    c.uapi_good("alice", "SpamAssassin/clear_spam_box", &[]);
}

fn exchangers(c: &mut Client) {
    // One text here, but a list everywhere else.
    c.accept("Email/delete_mx", ".checkmx.warnings");
    let mx = |name, priority| [DOMAIN, ("exchanger", name), ("priority", priority)];
    let list = c.uapi_good("alice", "Email/list_mxs", &[]);
    assert_eq!((&list[0]["detected"], &list[0]["mx"]), (&json!("local"), &json!("alice.example")));
    c.uapi_good("alice", "Email/add_mx", &mx("backup.else.example", "10"));
    c.uapi_bad("alice", "Email/add_mx", &mx("backup.else.example", "10"));
    c.uapi_bad("bob", "Email/add_mx", &mx("backup.else.example", "20"));
    let gone = c.uapi_good("alice", "Email/delete_mx", &mx("alice.example", "0"));
    assert_eq!((&gone["checkmx"]["changed"], &gone["checkmx"]["detected"]), (&json!(1), &json!("remote")));
    let p = [
        DOMAIN,
        ("oldexchanger", "backup.else.example"),
        ("exchanger", "alice.example"),
        ("priority", "5"),
        ("alwaysaccept", "0"),
    ];
    assert_eq!(c.uapi_good("alice", "Email/change_mx", &p)["checkmx"]["detected"], "local");
    let list = c.uapi_good("alice", "Email/list_mxs", &[DOMAIN]);
    assert_eq!(
        list[0]["entries"],
        json!([{"domain": "alice.example", "entrycount": 1, "mx": "alice.example", "priority": 5, "row": "odd"}])
    );
    let set = c.uapi_good("alice", "Email/set_always_accept", &[DOMAIN, ("mxcheck", "remote")]);
    assert_eq!((&set["remote"], &set["mxcheck"]), (&json!(1), &json!("remote")));
    c.uapi_bad("alice", "Email/set_always_accept", &[DOMAIN, ("mxcheck", "sometimes")]);

    // Documented: only with a domain in `select`.
    c.accept("Email/list_mail_domains", ".select: missing");
    let p = [("add_www", "1"), ("select", "www.alice.example")];
    let all = c.uapi_good("alice", "Email/list_mail_domains", &p);
    assert_eq!(all, json!([{"domain": "alice.example"}, {"domain": "www.alice.example", "select": 1}]));
}

fn records(c: &mut Client) {
    // Documented to appear only where something is wrong.
    for name in ["validate_current_dkims", "validate_current_spfs", "validate_current_dmarcs"] {
        c.accept(&format!("EmailAuth/{name}"), "error: missing");
        c.accept(&format!("EmailAuth/{name}"), "reason: missing");
    }
    let state = |c: &mut Client, name: &str| {
        c.uapi_good("alice", &format!("EmailAuth/validate_current_{name}"), &[DOMAIN])[0]["state"].clone()
    };
    for name in ["dkims", "spfs", "dmarcs"] {
        assert_eq!(state(c, name), "VALID", "{name}");
    }
    let run = |c: &mut Client, name: &str, p: &[(&str, &str)]| c.uapi_good("alice", &format!("EmailAuth/{name}"), p);
    assert_eq!(run(c, "disable_dkim", &[DOMAIN])[0]["status"], 1);
    assert_eq!((state(c, "dkims"), state(c, "dmarcs")), (json!("MISSING"), json!("DKIM_ERROR")));
    run(c, "ensure_dkim_keys_exist", &[DOMAIN]);
    run(c, "enable_dkim", &[DOMAIN]);
    let keys = run(c, "fetch_dkim_private_keys", &[DOMAIN]);
    let old = keys[0]["pem"].as_str().unwrap().to_owned();
    let other = c.uapi_good("bob", "EmailAuth/fetch_dkim_private_keys", &[("domain", "bob.example")]);
    let other = other[0]["pem"].as_str().unwrap().to_owned();
    run(c, "install_dkim_private_keys", &[DOMAIN, ("key", &other)]);
    assert_eq!(state(c, "dkims"), "MISMATCH");
    run(c, "install_dkim_private_keys", &[DOMAIN, ("key", &old)]);
    assert_eq!(state(c, "dkims"), "VALID");
    assert_eq!(run(c, "install_dkim_private_keys", &[DOMAIN, ("key", "nonsense")])[0]["status"], 0);
    run(c, "install_spf_records", &[DOMAIN, ("record", "\"v=spf1 ip4:198.51.100.1 -all\"")]);
    assert_eq!(state(c, "spfs"), "MISMATCHED");
    assert_eq!(run(c, "install_spf_records", &[DOMAIN, ("record", "hello")])[0]["status"], 0);
    let theirs = c.uapi_good("alice", "EmailAuth/disable_dkim", &[("domain", "bob.example")]);
    assert_eq!(theirs[0]["status"], 0);
    let theirs = c.uapi_good("alice", "EmailAuth/fetch_dkim_private_keys", &[("domain", "bob.example")]);
    assert_eq!(theirs[0]["pem"], "");
    assert_eq!(run(c, "apply_dmarc", &[("policy", "v=DMARC1;p=reject;pct=100")])[0]["domain"], "alice.example");
    run(c, "remove_dmarc", &[]);
    assert_eq!(state(c, "dmarcs"), "MISSING");
}

fn lists(c: &mut Client) {
    let (name, list) = (("list", "news"), ("list", "news@alice.example"));
    c.uapi_bad("alice", "Email/add_list", &[name, DOMAIN]);
    c.uapi_bad("alice", "Email/add_list", &[name, DOMAIN, ("password", "12345luggage"), ("rebuildonly", "1")]);
    c.uapi_bad("alice", "Email/add_list", &[list, DOMAIN, ("password", "12345luggage")]);
    c.uapi_good("alice", "Email/add_list", &[name, DOMAIN, ("password", "12345luggage")]);
    c.uapi_good("alice", "Email/add_list", &[("list", "team"), DOMAIN, ("password", "12345luggage"), ("private", "1")]);
    assert_eq!(c.uapi_good("alice", "Email/count_lists", &[]), 2);
    assert_eq!(c.uapi_good("alice", "Email/get_lists_total_disk_usage", &[]), 0);
    let all = c.uapi_good("alice", "Email/list_lists", &[DOMAIN]);
    let shown = |r: &Value| (r["accesstype"].clone(), r["advertised"].clone(), r["subscribe_policy"].clone());
    assert_eq!(shown(&all[0]), (json!("public"), json!(1), json!(1)));
    assert_eq!(shown(&all[1]), (json!("private"), json!(0), json!(3)));
    assert_eq!(c.uapi_good("alice", "Email/list_lists", &[("regex", "^team")])[0]["list"], "team@alice.example");
    assert_eq!(c.uapi_good("bob", "Email/list_lists", &[]), json!([]));

    let options = [list, ("advertised", "0"), ("subscribe_policy", "2")];
    let set = |c: &mut Client, private| {
        c.uapi("alice", "Email/set_list_privacy_options", &[&options[..], &[("archive_private", private)]].concat())
    };
    assert!(set(c, "1")["warnings"].is_null());
    assert!(set(c, "0")["warnings"][0].as_str().unwrap().contains("archive_private"));
    assert_eq!(c.uapi_good("alice", "Email/list_lists", &[("regex", "news")])[0]["subscribe_policy"], 2);
    c.uapi_good("alice", "Email/set_list_privacy_options", &[&options[..], &[("archive_private", "1")]].concat());
    c.uapi_good("alice", "Email/passwd_list", &[list, ("password", "other-luggage")]);
    c.uapi_bad("alice", "Email/passwd_list", &[list, ("password", "x")]);
    for f in ["passwd_list", "delete_list"] {
        c.uapi_bad("bob", &format!("Email/{f}"), &[list, ("password", "other-luggage")]);
    }

    // A mailbox that looks after a list, not the people of the list.
    let two = ("delegates", "Info@alice.example, two@alice.example");
    c.uapi_bad("alice", "Email/add_mailman_delegates", &[list, two]);
    add_info(c);
    c.uapi_good("alice", "Email/add_pop", &[("email", "two"), DOMAIN, ("password", "12345luggage")]);
    let now = c.uapi_good("alice", "Email/add_mailman_delegates", &[list, two]);
    assert_eq!(now["delegates"], json!(["info@alice.example", "two@alice.example"]));
    let now = c.uapi_good("alice", "Email/remove_mailman_delegates", &[list, ("delegates", "two@alice.example")]);
    assert_eq!(now["delegates"], json!([INFO.1]));
    assert_eq!(c.uapi_good("alice", "Email/get_mailman_delegates", &[list]), now);
    c.uapi_bad("alice", "Email/remove_mailman_delegates", &[list, ("delegates", "two@alice.example")]);
    c.uapi_bad("alice", "Email/add_mailman_delegates", &[list, ("delegates", " ,")]);
    c.uapi_bad("bob", "Email/get_mailman_delegates", &[list]);
    let has =
        |c: &mut Client, who| c.uapi_good("alice", "Email/has_delegated_mailman_lists", &[("delegate", who)]).clone();
    assert_eq!((has(c, INFO.1), has(c, "two@alice.example")), (json!(1), json!(0)));
    let refused = c.uapi_bad("alice", "Email/generate_mailman_otp", &[list]);
    assert!(refused.contains("one-time"), "{refused}");
    c.uapi_bad("bob", "Email/generate_mailman_otp", &[list]);

    c.uapi_good("alice", "Email/delete_list", &[list]);
    assert_eq!(c.uapi_good("alice", "Email/count_lists", &[]), 1);
}

#[test]
fn everything_matches_the_documentation() {
    let mut called = client();
    mailboxes(&mut called);
    for part in [forwarders, filters, spam, redirects, exchangers, records, lists, deliveries, archives, small] {
        // Each part starts from the same accounts.
        if called.uapi("alice", "Email/count_pops", &[])["data"] != 0 {
            for name in ["info", "two"] {
                called.uapi("alice", "Email/delete_pop", &[("email", name)]);
            }
        }
        part(&mut called);
    }
    let all = [("Email", EMAIL), ("EmailAuth", EMAIL_AUTH), ("Mailboxes", MAILBOXES), ("SpamAssassin", SPAM_ASSASSIN)];
    let mut names: Vec<String> = all.iter().flat_map(|(m, f)| f.iter().map(move |(n, _)| format!("{m}/{n}"))).collect();
    // Checked in lookup.rs.
    names.retain(|n| n != "EmailAuth/validate_current_ptrs");
    // These two are always refused, so they have no answer to compare. The file of the last is written in lists.rs.
    names.retain(|n| {
        !["Email/fts_rescan_mailbox", "Email/generate_mailman_otp", "Email/export_lists"].contains(&n.as_str())
    });
    called.assert_all_checked(names.iter().map(String::as_str));
}

fn archives(c: &mut Client) {
    let types = c.uapi_good("alice", "Email/get_archiving_types", &[]);
    assert_eq!(types[0].as_object().unwrap().len(), 3);
    // Documented: nothing to do is a success.
    assert_eq!(c.uapi_good("alice", "Email/set_archiving_configuration", &[("incoming", "3")]), json!([]));
    c.accept("Email/set_archiving_configuration", "statusmsg: missing");
    let p = [("domains", "alice.example"), ("incoming", "30"), ("outgoing", "0"), ("mailman", "")];
    let rows = c.uapi_good("alice", "Email/set_archiving_configuration", &p);
    let row =
        |i: usize| (rows[i]["direction"].clone(), rows[i]["enabled"].clone(), rows[i]["retention_period"].clone());
    assert_eq!(row(0), (json!("incoming"), json!(1), json!(30)));
    assert_eq!(row(1), (json!("outgoing"), json!(1), json!(0)));
    assert_eq!(row(2), (json!("mailman"), json!(0), json!(-1)));
    // Documented as null for what is not kept, which the comparison does not know.
    c.accept("Email/get_archiving_configuration", "_retain_days: null");
    let p = [("domain", "alice.example"), ("regex", "^ALICE")];
    c.uapi_good("alice", "Email/get_archiving_configuration", &[("domain", "alice.example")]);
    let all = c.uapi("alice", "Email/get_archiving_configuration", &p)["data"].clone();
    assert_eq!(all, json!([]), "the letters' case counts in a pattern with letters");
    let all = c.uapi_good("alice", "Email/get_archiving_configuration", &[]);
    assert_eq!((&all[0]["archive_incoming_retain_days"], &all[0]["diskused"]), (&json!("30"), &json!("1048576")));
    assert_eq!(all[0]["archive_mailman_retain_days"], json!(null));
    for bad in ["bob.example", "alice.example,bob.example", "alice.example/x"] {
        c.uapi_bad("alice", "Email/set_archiving_configuration", &[("domains", bad), ("incoming", "1")]);
    }
    let set = c.uapi_good("alice", "Email/set_archiving_default_configuration", &[("incoming", "7 days")]);
    assert_eq!((&set[0]["retention_period"], &set[1]["enabled"]), (&json!(7), &json!(0)));
    let get = c.uapi_good("alice", "Email/get_archiving_default_configuration", &[]);
    assert_eq!(get[0], json!({ "direction": "incoming", "enabled": 1, "retention_period": 7 }));
}

fn small(c: &mut Client) {
    let p = [("email", "info"), ("password", "12345luggage"), ("skip_update_db", "1")];
    assert_eq!(c.uapi("alice", "Email/add_pop", &p)["warnings"], json!(null));
    for f in ["list_pops", "list_pops_with_disk"] {
        assert_eq!(c.uapi("alice", &format!("Email/{f}"), &[("no_validate", "1")])["warnings"], json!(null));
    }
    c.system(|s| {
        let home = s.files.0.home("alice", "/home/alice").root;
        for dir in ["mail/alice.example/info/cur", "mail/alice.example/info/.Sent", "mail/.Drafts", "mail/cur"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join("mail/notes"), "x").unwrap();
    });
    let rows = |c: &mut Client, p: &[(&str, &str)]| -> Vec<(String, u64, u64)> {
        let all = c.uapi_good("alice", "Email/browse_mailbox", p);
        let row = |r: &serde_json::Value| {
            (r["relpath"].as_str().unwrap().into(), r["ismailbox"].as_u64().unwrap(), r["depth"].as_u64().unwrap())
        };
        all.as_array().unwrap().iter().map(row).collect()
    };
    let top = rows(c, &[]);
    assert!(top.contains(&("/alice.example".into(), 0, 2)) && top.contains(&("/notes".into(), 0, 2)), "{top:?}");
    assert!(rows(c, &[("showdotfiles", "1")]).contains(&("/.Drafts".into(), 1, 2)));
    assert_eq!(rows(c, &[("dir", "alice.example")]), [("/alice.example/info".into(), 1, 3)]);
    let own = rows(c, &[("account", "info@alice.example"), ("showdotfiles", "1"), ("dir", "default")]);
    assert!(own.contains(&("/alice.example/info/.Sent".into(), 1, 4)), "{own:?}");
    for bad in [("dir", "../.ssh"), ("dir", "a/../../x"), ("account", "no@alice.example"), ("dir", "nothing")] {
        c.uapi_bad("alice", "Email/browse_mailbox", &[bad]);
    }
    c.uapi_good("alice", "Email/delete_pop", &[("email", "info"), ("skip_quota", "1")]);

    c.accept("Email/check_fastmail", "null is not");
    c.uapi_good("alice", "Email/check_fastmail", &[]);
    let info = c.uapi_good("alice", "Email/list_system_filter_info", &[]);
    assert_eq!(info["filter_info"], "filter_info.alice.yaml.gz");
    c.uapi_bad("alice", "Email/fts_rescan_mailbox", &[("account", "alice")]);
    c.uapi_good("alice", "Mailboxes/set_utf8_mailbox_names", &[("enabled", "0")]);
    c.uapi_bad("alice", "Mailboxes/set_utf8_mailbox_names", &[("enabled", "1")]);
    let tests = c.uapi_good("alice", "SpamAssassin/get_symbolic_test_names", &[]);
    assert_eq!(tests, json!([{ "key": "ALL_CAPS", "rule_type": "body_tests", "score": 1.5 }]));
}

fn deliveries(c: &mut Client) {
    c.uapi("alice", "Email/add_pop", &[("email", "info"), ("password", "12345luggage")]);
    // Later than the account, and at most now.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S +0000");
    c.system(|s| {
        s.delivery.log = format!("{now} 1xgVS5-000000001hY-2ATk <= x@out.example H=out.example [192.0.2.7] P=esmtp S=300 for info@alice.example\n");
        s.delivery.routes.insert("no@alice.example".into(), "no@alice.example is undeliverable: Unknown address\n".into());
    });
    assert_eq!(c.uapi_good("alice", "Email/stats_db_status", &[]), "active");
    let all = c.uapi_good("alice", "PanelKeelMail/deliveries", &[]);
    assert_eq!((&all[0]["type"], &all[0]["deliveryuser"]), (&json!("inprogress"), &json!("alice")));
    assert_eq!(c.uapi_good("alice", "PanelKeelMail/deliveries", &[("success", "1")]), json!([]));
    // Documented as one of several forms, which the comparison does not know.
    c.accept("Email/trace_delivery", "anyOf: missing");
    c.accept("Email/trace_delivery", "destinations: not documented");
    let way = c.uapi_good("alice", "Email/trace_delivery", &[("recipient", "no@alice.example")]);
    assert_eq!(way["destinations"], json!([{ "type": "bounce", "message": "Unknown address" }]));
    c.uapi_bad("alice", "Email/trace_delivery", &[("recipient", "x y@alice.example")]);
}

fn redirects(c: &mut Client) {
    let name = "Email/set_manual_mx_redirects";
    c.accept(name, ".additionalProperties");
    c.accept(name, ".alice.example");
    c.accept("Email/unset_manual_mx_redirects", ".additionalProperties");
    c.accept("Email/unset_manual_mx_redirects", ".alice.example");
    let set = [("domain", "alice.example"), ("mx_host", "mx.else.example")];
    assert_eq!(c.uapi_good("alice", name, &set), json!({ "alice.example": null }));
    c.uapi_bad("alice", name, &[("domain", "alice.example"), ("mx_host-1", "mx.else.example")]);
    c.uapi_bad(
        "alice",
        name,
        &[("domain", "alice.example"), ("mx_host", "mx.a.example"), ("mx_host-1", "mx.b.example")],
    );
    c.uapi_bad("alice", name, &[("domain", "bob.example"), ("mx_host", "mx.else.example")]);
    let former = c.uapi_good("alice", "Email/unset_manual_mx_redirects", &[("domain", "alice.example")]);
    assert_eq!(former, json!({ "alice.example": "mx.else.example" }));
}
