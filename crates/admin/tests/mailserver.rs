//! The mail server's own settings, against the published shapes.

use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_admin::mailserver::FUNCTIONS;
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn everything_matches_the_documentation() {
    let mut c = Client::new();
    let gr = ("country_code", "GR");
    assert_eq!(c.good("block_incoming_email_from_country", &[gr, ("country_code-1", "CY")])["data"]["updated"], 1);
    assert_eq!(c.good("block_incoming_email_from_country", &[gr])["data"]["updated"], 0);
    let all = c.good("list_blocked_incoming_email_countries", &[])["data"]["countries"].clone();
    assert_eq!(all, json!([{ "country_code": "CY" }, { "country_code": "GR" }]));
    c.good("unblock_incoming_email_from_country", &[gr]);
    c.bad("block_incoming_email_from_country", &[("country_code", "Greece")]);
    c.bad("block_incoming_email_from_country", &[]);
    c.good("panelkeel_mail_countries", &[]);
    c.good("block_incoming_email_from_domain", &[("domain", "*.spam.example")]);
    let all = c.good("list_blocked_incoming_email_domains", &[])["data"]["domains"].clone();
    assert_eq!(all, json!([{ "domain": "*.spam.example" }]));
    c.good("unblock_incoming_email_from_domain", &[("domain", "*.spam.example")]);
    c.bad("block_incoming_email_from_domain", &[("domain", "com")]);

    // Documented to appear only where something is wrong.
    c.accept("exim_configuration_check", "message: missing");
    c.good("exim_configuration_check", &[]);
    c.good("validate_current_installed_exim_config", &[]);
    c.good("remove_in_progress_exim_config_edit", &[]);
    // One of two forms, which the comparison does not know.
    for at in ["anyOf: missing", "exim_caps: not documented", "broken_cfg_html: not documented"] {
        c.accept("validate_exim_configuration_syntax", at);
    }
    for at in ["broken_cfg_text: not documented", "error_line: not documented", "error_msg: not documented"] {
        c.accept("validate_exim_configuration_syntax", at);
    }
    let caps = c.good("validate_exim_configuration_syntax", &[])["data"]["exim_caps"].clone();
    assert_eq!(
        (&caps["dkim"], &caps["srs"], &caps["directives"]["message_size_limit"]),
        (&json!(1), &json!(0), &json!(1))
    );
    let broken = c.good("validate_exim_configuration_syntax", &[("cfg_text", "a = 1\nnonsense<\n")])["data"].clone();
    assert_eq!((&broken["error_line"], &broken["broken_cfg_text"]), (&json!(2), &json!("a = 1\n==>nonsense<<==")));
    assert_eq!(broken["broken_cfg_html"], "<pre>a = 1\n==&gt;nonsense&lt;&lt;==</pre>");
    c.bad("validate_exim_configuration_syntax", &[("cfg_text", "x"), ("section", "acl")]);

    c.good("save_spamd_config", &[("maxchildren", "3"), ("allowedips", "127.0.0.1")]);
    assert_eq!(c.good("panelkeel_spam_service", &[])["data"]["maxchildren"], 3);
    c.bad("save_spamd_config", &[("allowedips", "0.0.0.0")]);
    c.bad("save_spamd_config", &[("pidfile", "/etc/passwd")]);
    c.bad("save_spamd_config", &[("maxchildren", "many")]);

    let relay = [("relay_host", "relay.example"), ("relay_user", "me"), ("relay_password", "very-secret")];
    let set = c.good("panelkeel_set_mail_server_options", &relay);
    assert_eq!(set["data"]["relay_password_set"], 1);
    assert!(!set.to_string().contains("very-secret"));
    let options = c.good("panelkeel_mail_server_options", &[]);
    assert!(!options.to_string().contains("very-secret"));
    c.bad("panelkeel_set_mail_server_options", &[("nothing", "1")]);
    assert!(!c.good("panelkeel_mail_server_text", &[]).to_string().contains("very-secret"));
    assert_eq!(c.good("panelkeel_reset_mail_server_options", &[])["data"]["relay_password_set"], 0);

    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.uapi("alice", "Email/add_pop", &[("email", "info"), ("password", "12345luggage")]);
    let profile = |c: &mut Client, account: &str| {
        let answer = c.good("generate_mobileconfig", &[("account", account), ("use_ssl", "1")]);
        String::from_utf8(STANDARD.decode(answer["data"]["payload"].as_str().unwrap()).unwrap()).unwrap()
    };
    let text = profile(&mut c, "info@alice.example");
    assert!(text.contains("<key>IncomingMailServerUsername</key><string>info@alice.example</string>"));
    assert_eq!(text, profile(&mut c, "info@alice.example"));
    assert!(profile(&mut c, "alice").contains("<string>alice</string>"));
    c.bad("generate_mobileconfig", &[("account", "nobody@alice.example"), ("use_ssl", "1")]);
    c.bad("generate_mobileconfig", &[("account", "alice"), ("use_ssl", "1"), ("selected_account_services", "caldav")]);
    c.assert_all_checked(FUNCTIONS.iter().map(|(name, _)| *name));
}
