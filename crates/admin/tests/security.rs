//! The functions for sign-in protection, two-factor sign-in, the strength of
//! passwords and the web application firewall, against the published shapes.

use panelkeel_admin::security::FUNCTIONS;
use panelkeel_broker::security::twofactor::code_at;
use panelkeel_proto::security::{GuardOp, Op as SecurityOp, Service};
use panelkeel_proto::{Auth, Op, Request, Secret};
use panelkeel_testing::Client;
use serde_json::json;

const WHITE: (&str, &str) = ("list_name", "white");
const BLACK: (&str, &str) = ("list_name", "black");
const OWN: (&str, &str) = ("config", "modsec2.user.conf");
const SCANNERS: (&str, &str) = ("config", "modsec_vendor_configs/OWASP/REQUEST-913-SCANNER-DETECTION.conf");
const VENDOR: (&str, &str) = ("vendor_id", "OWASP");

fn now() -> i64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64
}

fn sign_ins(c: &mut Client) {
    let config = |c: &mut Client| c.good("load_cphulk_config", &[])["data"]["cphulk_config"].clone();
    let first = config(&mut *c);
    assert_eq!(
        (&first["is_enabled"], &first["max_failures_byip"], &first["mark_as_brute"]),
        (&json!(1), &json!(5), &json!(30))
    );

    let try_from = |c: &Client, ip: &str, n: u8| {
        for n in 0..n {
            let (user, password) = ("alice".to_owned(), Secret(format!("wrong {n}")));
            let op = GuardOp::Begin { service: Service::Ssh, user, ip: ip.parse().unwrap(), password };
            let request = Request { auth: Auth::LoginGuard, op: Op::Security(SecurityOp::Guard(op)) };
            c.broker.0.handle_guard(request).unwrap();
        }
    };
    try_from(c, "198.51.100.7", 5);
    try_from(c, "127.0.0.1", 15);
    let failed = c.good("get_cphulk_failed_logins", &[])["data"]["failed_logins"].clone();
    assert_eq!((failed.as_array().unwrap().len(), &failed[0]["authservice"]), (20, &json!("sshd")));
    let blocked = c.good("get_cphulk_brutes", &[])["data"]["brutes"].clone();
    assert_eq!((&blocked[0]["ip"], &blocked[0]["timeleft"]), (&json!("198.51.100.7"), &json!(15)));
    assert_eq!(c.good("get_cphulk_user_brutes", &[])["data"]["user_brutes"][0]["user"], "alice");
    let gone = c.good("flush_cphulk_login_history_for_ips", &[("ip-1", "198.51.100.7")]);
    assert_eq!(gone["data"]["records_removed"], 5);
    assert_eq!(c.good("get_cphulk_brutes", &[])["data"]["brutes"], json!([]));
    c.good("set_cphulk_config_key", &[("key", "mark_as_brute"), ("value", "3")]);
    try_from(c, "198.51.100.8", 3);
    assert_eq!(c.good("get_cphulk_excessive_brutes", &[])["data"]["excessive_brutes"][0]["ip"], "198.51.100.8");
    c.good("flush_cphulk_login_history", &[]);
    c.bad("flush_cphulk_login_history_for_ips", &[("ip", "nonsense")]);
    c.bad("flush_cphulk_login_history_for_ips", &[]);

    let records = [WHITE, ("ip-1", "192.168.1.0/30"), ("ip-2", "bad"), ("comment", "office")];
    let added = c.good("create_cphulk_record", &records)["data"].clone();
    assert_eq!(added["ips_added"], json!(["192.168.1.0-192.168.1.3"]));
    assert!(added["ips_failed"]["bad"].is_string(), "{added}");
    let many = r#"[{"ip": "203.0.113.7", "comment": "a"}, {"ip": "2001:db8::/32"}, {"ip": "x"}]"#;
    let added = c.good("batch_create_cphulk_records", &[BLACK, ("records", many)])["data"].clone();
    assert_eq!(added["original_ips_added"], json!(["203.0.113.7", "2001:db8::/32"]));
    assert_eq!(c.good("read_cphulk_records", &[BLACK])["data"]["ips_in_list"]["203.0.113.7"], "a");
    assert_eq!(
        c.good("read_cphulk_records", &[WHITE])["data"]["ips_in_list"],
        json!({"192.168.1.0-192.168.1.3": "office"})
    );
    c.good("delete_cphulk_record", &[BLACK, ("ip", "203.0.113.7")]);
    c.bad("delete_cphulk_record", &[BLACK, ("ip", "203.0.113.7")]);
    c.bad("create_cphulk_record", &[("list_name", "green"), ("ip", "203.0.113.7")]);
    // Whoever blocks this address blocks the server itself.
    c.bad("create_cphulk_record", &[BLACK, ("ip", "192.0.2.2")]);
    for bad in ["1", r#"{"ip": "203.0.113.7"}"#, r#"["203.0.113.7"]"#, "[]"] {
        c.bad("batch_create_cphulk_records", &[BLACK, ("records", bad)]);
    }

    let saved = c.good(
        "save_cphulk_config",
        &[("max_failures", "20"), ("notify_on_brute", "0"), ("command_to_run_on_brute_force", "")],
    );
    assert_eq!(saved["data"]["cphulk_config"]["max_failures"], 20);
    for (key, value) in [
        ("notify_on_brute", "1"),
        ("command_to_run_on_brute_force", "touch /tmp/x"),
        ("max_failures", "many"),
        ("nonsense", "1"),
        ("is_enabled", "0"),
    ] {
        c.bad("save_cphulk_config", &[(key, value), ("ip_based_protection", "0")]);
    }
    assert_eq!(config(&mut *c)["ip_based_protection"], 1, "a refused request changes nothing");
    c.good("set_cphulk_config_key", &[("key", "lookback_time"), ("value", "7200")]);
    assert_eq!(config(&mut *c)["lookback_period_min"], 120);
    c.bad("set_cphulk_config_key", &[("key", "lookback_time"), ("value", "61")]);
    c.bad("set_cphulk_config_key", &[("key", "country_blacklist"), ("value", "xx")]);
    c.bad("set_cphulk_config_key", &[("key", "can_temp_ban_firewall"), ("value", "1")]);

    c.good("disable_cphulk", &[]);
    assert_eq!(c.good("cphulk_status", &[])["data"]["is_enabled"], 0);
    assert!(c.bad("read_cphulk_records", &[WHITE]).contains("disabled"));
    c.good("read_cphulk_records", &[WHITE, ("skip_enabled_check", "1")]);
    c.good("enable_cphulk", &[]);
}

fn two_factor(c: &mut Client) {
    c.good("twofactorauth_enable_policy", &[]);
    c.good("twofactorauth_set_issuer", &[("issuer", "My server")]);
    c.bad("twofactorauth_set_issuer", &[("issuer", "a:b")]);
    assert_eq!(c.good("twofactorauth_get_issuer", &[])["data"]["issuer"], "My server");
    let new = c.good("twofactorauth_generate_tfa_config", &[])["data"].clone();
    let secret = new["secret"].as_str().unwrap().to_owned();
    assert!(new["otpauth_str"].as_str().unwrap().starts_with("otpauth://totp/My%20server:root?secret="), "{new}");
    c.bad("twofactorauth_set_tfa_config", &[("secret", &secret), ("tfa_token", "12345")]);
    c.good("twofactorauth_set_tfa_config", &[("secret", &secret), ("tfa_token", &code_at(&secret, now()))]);
    let all = c.good("twofactorauth_get_user_configs", &[])["data"].clone();
    assert_eq!(all["root"]["is_enabled"], 1);
    assert_eq!(all["alice"], json!({ "is_enabled": 0, "primary_domain": "alice.example" }));
    c.bad("twofactorauth_get_user_configs", &[("user", "nobody")]);
    let removed =
        c.good("twofactorauth_remove_user_config", &[("user-1", "root"), ("user-2", "nobody")])["data"].clone();
    assert_eq!(removed["users_modified"], json!(["root"]));
    assert!(removed["failed"]["nobody"].is_string());
    c.good("twofactorauth_disable_policy", &[]);
    assert_eq!(c.good("twofactorauth_policy_status", &[])["data"]["is_enabled"], 0);
}

fn strengths(c: &mut Client) {
    let of = |c: &mut Client, p: &str| {
        c.good("get_password_strength", &[("password", p)])["data"]["strength"].as_u64().unwrap()
    };
    assert!(of(c, "password") < 20 && of(c, "9f&Kq2!vLzPw7#") > 80);
    c.good("setminimumpasswordstrengths", &[("default", "40"), ("mysql", "62")]);
    let all = c.good("getminimumpasswordstrengths", &[])["data"].clone();
    // Rounded up to the next multiple of 5, as documented.
    assert_eq!((&all["mysql"], &all["createacct"], &all["default"]), (&json!(65), &json!(40), &json!(40)));
    for (name, value) in [("mysql", "101"), ("mysql", "x"), ("nonsense", "5")] {
        c.bad("setminimumpasswordstrengths", &[(name, value), ("ftp", "5")]);
    }
    c.bad("setminimumpasswordstrengths", &[]);
    c.accept("getminimumpasswordstrengths", ": missing"); // Documented: only the one that was asked for.
    assert_eq!(c.good("getminimumpasswordstrengths", &[("name", "mysql")])["data"], json!({ "mysql": 65 }));
    c.bad("createacct", &[("username", "carol"), ("domain", "carol.example"), ("password", "password12")]);
}

fn firewall(c: &mut Client) {
    // Documented as returned only in some cases, or as always null.
    for (function, at) in [
        ("modsec_get_settings", ": missing"),
        ("modsec_set_setting", ": missing"),
        ("modsec_set_setting", ".state"),
        ("modsec_batch_settings", ".radio_options: missing"),
        // Documented as a number, though most settings are words.
        ("modsec_batch_settings", ".default"),
        ("modsec_get_rules", ".id: missing"),
        ("modsec_check_rule", ".problem: missing"),
        ("modsec_deploy_all_rule_changes", ": missing"),
        ("modsec_discard_all_rule_changes", ": missing"),
        ("modsec_enable_vendor_configs", ".exception: missing"),
        ("modsec_disable_vendor_configs", ".exception: missing"),
        ("modsec_get_log", ".handler"),
    ] {
        c.accept(function, at);
    }
    assert_eq!(c.good("modsec_is_installed", &[])["data"]["data"]["installed"], 1);
    assert_eq!(c.good("modsec_get_settings", &[])["data"]["settings"][2]["missing"], 1);
    c.good("modsec_set_setting", &[("setting_id", "2"), ("state", "DetectionOnly")]);
    assert_eq!(c.good("modsec_get_settings", &[])["data"]["settings"][2]["state"], "DetectionOnly");
    c.bad("modsec_set_setting", &[("setting_id", "2"), ("state", "On\nInclude /etc/passwd")]);
    c.bad("modsec_set_setting", &[("setting_id", "6"), ("state", "|/bin/sh")]);
    c.good("modsec_deploy_settings_changes", &[]);
    let two = [("setting_id1", "8"), ("state1", "5000"), ("setting_id2", "2"), ("remove2", "1")];
    let changed = c.good("modsec_batch_settings", &two)["data"]["updated_settings"].clone();
    assert_eq!((&changed[0]["state"], &changed[1]["state"]), (&json!(""), &json!("5000")));
    c.good("modsec_remove_setting", &[("setting_id", "8")]);

    let rule = r#"SecRule ARGS:x "@streq bad" "id:77,deny,msg:'No'""#;
    let added = c.good("modsec_add_rule", &[OWN, ("rule", rule)])["data"]["rule"].clone();
    assert_eq!((&added["id"], &added["meta_msg"], &added["staged"]), (&json!(77), &json!("No"), &json!(1)));
    c.bad("modsec_add_rule", &[OWN, ("rule", rule)]);
    c.bad("modsec_add_rule", &[OWN, ("rule", "Include /etc/passwd")]);
    assert_eq!(c.good("modsec_get_configs_with_changes_pending", &[])["data"]["configs"], json!([OWN.1]));
    c.good("modsec_deploy_rule_changes", &[OWN]);
    c.bad("modsec_deploy_rule_changes", &[OWN]);
    let copy = c.good("modsec_clone_rule", &[OWN, ("id", "77")])["data"]["rule"]["id"].as_u64().unwrap().to_string();
    c.good("modsec_edit_rule", &[OWN, ("id", &copy), ("rule", "SecAction \"id:78,pass,nolog\"")]);
    c.good("modsec_remove_rule", &[OWN, ("id", "78")]);
    c.good("modsec_disable_rule", &[SCANNERS, ("id", "913100")]);
    let rows = c.good("modsec_get_rules", &[SCANNERS])["data"].clone();
    assert_eq!((rows["chunks"].as_array().unwrap().len(), &rows["staged_changes"]), (3, &json!(1)));
    assert_eq!((&rows["chunks"][1]["disabled"], &rows["chunks"][1]["staged"]), (&json!(1), &json!(1)));
    let only = [VENDOR, ("exclude_bare_comments", "1"), ("exclude_other_directives", "1")];
    assert_eq!(c.good("modsec_get_rules", &only)["data"]["chunks"].as_array().unwrap().len(), 2);
    c.bad("modsec_get_rules", &[]);
    c.bad("modsec_get_rules", &[("config", "../../etc/passwd")]);
    let outcomes = c.good("modsec_deploy_all_rule_changes", &[])["data"]["outcomes"].clone();
    assert_eq!(outcomes[0]["ok"], 1);
    c.good("modsec_undisable_rule", &[SCANNERS, ("id", "913100")]);
    c.good("modsec_discard_rule_changes", &[SCANNERS]);
    c.good("modsec_set_config_text", &[OWN, ("text", "SecAction \"id:5,pass\"")]);
    c.good("modsec_discard_all_rule_changes", &[]);
    assert!(c.good("modsec_get_config_text", &[OWN])["data"]["text"].as_str().unwrap().contains("id:77"));
    c.good("modsec_assemble_config_text", &[OWN, ("init", "1"), ("text", "SecAction \"id:6,")]);
    c.good("modsec_assemble_config_text", &[OWN, ("final", "1"), ("deploy", "1"), ("text", "pass\"\n")]);
    assert_eq!(c.good("modsec_get_config_text", &[OWN])["data"]["text"], "SecAction \"id:6,pass\"\n");
    assert_eq!(c.good("modsec_check_rule", &[("rule", rule)])["data"], json!({ "valid": 1 }));
    let wrong = c.good("modsec_check_rule", &[("rule", "SecRule ARGS \"@nonsense\" \"id:9\"")])["data"].clone();
    assert_eq!((&wrong["valid"], &wrong["problem"]), (&json!(0), &json!("Unknown operator")));

    c.good("modsec_get_configs", &[]);
    c.good("modsec_make_config_inactive", &[SCANNERS]);
    assert_eq!(c.good("modsec_get_vendors", &[])["data"]["vendors"][0]["in_use"], 1);
    c.good("modsec_make_config_active", &[SCANNERS]);
    for name in ["disable_vendor_configs", "enable_vendor_configs", "disable_vendor", "enable_vendor"] {
        c.good(&format!("modsec_{name}"), &[VENDOR]);
        c.bad(&format!("modsec_{name}"), &[("vendor_id", "../x")]);
    }
    assert_eq!(c.good("modsec_get_log", &[])["data"][0]["http_status"], 403);
}

#[test]
fn everything_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    sign_ins(&mut c);
    two_factor(&mut c);
    strengths(&mut c);
    firewall(&mut c);
    c.assert_all_checked(FUNCTIONS.iter().map(|(n, _)| *n));
}
