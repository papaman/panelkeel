//! `PanelKeelWebmail`, against our own shapes, as the owner of a mailbox.

use panelkeel_broker::security::twofactor::code_at;
use panelkeel_testing::Client;
use panelkeel_uapi::mailbox::OWN;
use serde_json::{Value, json};

const ANN: &str = "ann@alice.example";
const BOX: &str = "box@alice.example";

fn client() -> Client {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    for email in [ANN, BOX] {
        c.uapi("alice", "Email/add_pop", &[("email", email), ("password", "one-Secret-1")]);
    }
    c
}

fn profile(c: &mut Client) -> Value {
    c.uapi_good("alice", "PanelKeelWebmail/get_profile", &[])
}

#[test]
fn an_owner_manages_the_mailbox() {
    let mut c = client();
    let c = &mut c;
    c.open_mailbox(ANN, "one-Secret-1");
    let me = profile(c);
    assert_eq!((&me["address"], &me["folder"]), (&json!(ANN), &json!("mail/alice.example/ann")));
    c.uapi_good("alice", "PanelKeelWebmail/set_open_inbox", &[("enabled", "1")]);
    c.uapi_bad("alice", "PanelKeelWebmail/set_open_inbox", &[]);
    assert_eq!(profile(c)["open_inbox"], 1);

    let contact = |c: &mut Client, password, good: bool| {
        let sent = [
            ("password", password),
            ("address", "ann@far.example"),
            ("address-1", "ann@other.example"),
            ("sign_in", "1"),
            ("known_network", "0"),
        ];
        if good {
            c.uapi_good("alice", "PanelKeelWebmail/set_contacts", &sent);
        } else {
            c.uapi_bad("alice", "PanelKeelWebmail/set_contacts", &sent);
        }
    };
    contact(c, "wrong", false);
    contact(c, "one-Secret-1", true);
    let me = profile(c);
    assert_eq!(me["contacts"], json!(["ann@far.example", "ann@other.example"]));
    assert_eq!((&me["sign_in"], &me["known_network"]), (&json!(1), &json!(0)));

    let new = c.uapi_good("alice", "PanelKeelWebmail/generate_two_factor", &[]);
    let secret = new["secret"].as_str().unwrap().to_owned();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let code = code_at(&secret, now);
    // As apps show it.
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    let with = |password, code| [("password", password), ("secret", secret.as_str()), ("code", code)];
    c.uapi_bad("alice", "PanelKeelWebmail/enable_two_factor", &with("wrong", &code));
    c.uapi_bad("alice", "PanelKeelWebmail/enable_two_factor", &with("one-Secret-1", "1"));
    c.uapi_good("alice", "PanelKeelWebmail/enable_two_factor", &with("one-Secret-1", &spaced));
    assert_eq!(profile(c)["two_factor"], 1);
    c.uapi_bad("alice", "PanelKeelWebmail/disable_two_factor", &[("code", &code)]);
    c.uapi_good("alice", "PanelKeelWebmail/disable_two_factor", &[("code", &code_at(&secret, now + 30))]);
    assert_eq!(profile(c)["two_factor"], 0);
    let later = code_at(&secret, now + 30);
    c.uapi_bad("alice", "PanelKeelWebmail/disable_two_factor", &[("code", &later)]);

    let both = [("password", "one-Secret-1"), ("new_password", "two-Secret-2")];
    c.uapi_bad("alice", "PanelKeelWebmail/change_password", &[("password", "wrong"), both[1]]);
    c.uapi_good("alice", "PanelKeelWebmail/change_password", &both);

    // For the account, who has a second factor. Not for other mailboxes.
    c.open_mailbox(BOX, "one-Secret-1");
    c.uapi_bad("alice", "PanelKeelWebmail/list_two_factor", &[]);
    c.uapi_bad("alice", "PanelKeelWebmail/forget_two_factor", &[("email", ANN)]);
    let new = c.uapi_good("alice", "PanelKeelWebmail/generate_two_factor", &[]);
    let secret = new["secret"].as_str().unwrap();
    let code = code_at(secret, now);
    let on = [("password", "one-Secret-1"), ("secret", secret), ("code", &code)];
    c.uapi_good("alice", "PanelKeelWebmail/enable_two_factor", &on);
    c.as_root();
    assert_eq!(c.uapi_good("alice", "PanelKeelWebmail/list_two_factor", &[]), json!([BOX]));
    c.uapi_good("alice", "PanelKeelWebmail/forget_two_factor", &[("email", BOX)]);
    c.uapi_bad("alice", "PanelKeelWebmail/forget_two_factor", &[("email", BOX)]);
    assert_eq!(c.uapi_good("alice", "PanelKeelWebmail/list_two_factor", &[]), json!([]));

    let names: Vec<String> = OWN.iter().map(|(n, _)| format!("PanelKeelWebmail/{n}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

/// The functions that the screens of webmail call, as a mailbox: they work, and show nothing of the others.
#[test]
fn the_published_functions_work_for_a_mailbox() {
    let mut c = client();
    let c = &mut c;
    let mail = [("email", "ann"), ("domain", "alice.example")];
    c.uapi_good(
        "alice",
        "Email/add_forwarder",
        &[("domain", "alice.example"), ("email", BOX), ("fwdopt", "fwd"), ("fwdemail", "x@far.example")],
    );
    c.open_mailbox(ANN, "one-Secret-1");
    let pops = c.uapi_good("alice", "Email/list_pops", &[("skip_main", "1")]);
    assert_eq!(pops.as_array().unwrap().len(), 1, "{pops}");
    assert_eq!(c.uapi_good("alice", "Email/list_forwarders", &[("domain", "alice.example")]), json!([]));
    c.uapi_good(
        "alice",
        "Email/add_forwarder",
        &[("domain", "alice.example"), ("email", ANN), ("fwdopt", "fwd"), ("fwdemail", "ann@far.example")],
    );
    let mine = c.uapi_good("alice", "Email/list_forwarders", &[("domain", "alice.example")]);
    assert_eq!((mine.as_array().unwrap().len(), &mine[0]["dest"]), (1, &json!(ANN)));
    for (function, sent) in [
        ("Email/get_client_settings", &[("account", ANN)][..]),
        ("Email/list_filters", &[("account", ANN)]),
        ("Email/list_auto_responders", &[("domain", "alice.example")]),
        ("Email/get_pop_quota", &mail),
        ("BoxTrapper/list_accounts", &[]),
        ("CPDAVD/list_users", &[]),
        ("CCS/list_users", &[]),
        ("Email/add_spam_filter", &[("account", ANN), ("required_score", "8")]),
        ("Email/disable_spam_autodelete", &[]),
        ("Mailboxes/get_mailbox_status_list", &[("account", ANN)]),
        ("PanelKeelMail/deliveries", &[]),
        ("PanelKeelLists/list_lists", &[]),
    ] {
        let answer = c.uapi("alice", function, sent);
        assert_eq!(answer["status"], 1, "{function}: {answer}");
        assert!(!answer.to_string().contains("x@far.example"), "{function}: {answer}");
    }
    let calendars = c.uapi_good("alice", "CPDAVD/list_users", &[]);
    assert_eq!(calendars.as_array().unwrap().len(), 1, "{calendars}");
    for (function, sent) in [
        ("Email/add_pop", &[("email", "new"), ("password", "one-Secret-1")][..]),
        ("Email/passwd_pop", &[("email", ANN), ("password", "one-Secret-1")]),
        ("Email/delete_pop", &[("email", BOX)]),
        ("Email/list_filters", &[("account", BOX)]),
        ("Email/export_lists", &[]),
        ("Email/add_mailman_delegates", &[("list", "news@alice.example"), ("delegates", ANN)]),
        ("Fileman/list_files", &[("dir", "/")]),
        ("Session/create_webmail_session_for_mail_user", &[("login", "box"), ("domain", "alice.example")]),
        ("Tokens/list", &[]),
    ] {
        let answer = c.uapi("alice", function, sent);
        assert_eq!(answer["status"], 0, "{function}: {answer}");
    }
}
