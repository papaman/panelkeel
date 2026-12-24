//! Greylisting for the administrator, against the published shapes.

use panelkeel_admin::protection::FUNCTIONS;
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn greylisting_matches_the_documentation() {
    let mut c = Client::new();
    assert_eq!(c.good("cpgreylist_status", &[])["data"]["is_enabled"], 0);
    c.good("enable_cpgreylist", &[]);
    let config = c.good("load_cpgreylist_config", &[])["data"]["cpgreylist_config"].clone();
    assert_eq!((&config["is_enabled"], &config["initial_block_time_mins"]), (&json!(1), &json!(5)));
    let saved = c.good("save_cpgreylist_config", &[("initial_block_time_mins", "7"), ("max_child_procs", "9")]);
    assert_eq!(saved["data"]["cpgreylist_config"]["initial_block_time_mins"], 7);
    assert!(saved["metadata"]["reason"].as_str().unwrap().contains("max_child_procs"));
    c.bad("save_cpgreylist_config", &[]);
    c.bad("save_cpgreylist_config", &[("must_try_time_mins", "x")]);

    // Documented with one reason for all. Here each address has its own, as in the similar functions.
    c.accept("create_cpgreylist_trusted_host", ".ips_failed");
    let added = c.good(
        "create_cpgreylist_trusted_host",
        &[("ip-1", "198.51.100.1"), ("ip-2", "192.0.2.0/24"), ("ip-3", "x"), ("comment", "ours")],
    );
    assert_eq!(added["data"]["ips_added"][1]["host_ip"], "192.0.2.0-192.0.2.255");
    assert_eq!(added["data"]["ips_failed"].as_object().unwrap().len(), 1);
    c.bad("create_cpgreylist_trusted_host", &[("ip", "198.51.100.1")]);
    c.bad("create_cpgreylist_trusted_host", &[]);
    let hosts = c.good("read_cpgreylist_trusted_hosts", &[])["data"]["greylist_trusted_hosts"].clone();
    assert_eq!((hosts.as_array().unwrap().len(), &hosts[0]["comment"]), (2, &json!("ours")));
    let around = c.good("cpgreylist_is_server_netblock_trusted", &[])["data"]["ip_blocks"].clone();
    assert_eq!(around, json!({ "192.0.2.0-192.0.2.255": 1 }));
    let gone = c.good("delete_cpgreylist_trusted_host", &[("ip", "192.0.2.0/24")]);
    assert_eq!(gone["data"]["ips_removed"], json!(["192.0.2.0-192.0.2.255"]));
    c.bad("delete_cpgreylist_trusted_host", &[("ip", "192.0.2.0/24")]);
    assert_eq!(c.good("read_cpgreylist_deferred_entries", &[])["data"]["total_rows"], 1);

    let google = |v: &serde_json::Value| v["data"]["common_mail_providers"]["google"].clone();
    assert_eq!(google(&c.good("cpgreylist_load_common_mail_providers_config", &[]))["is_trusted"], 1);
    let saved = c.good(
        "cpgreylist_save_common_mail_providers_config",
        &[("autotrust_new_common_mail_providers", "0"), ("google", "0")],
    );
    assert_eq!(google(&saved)["autoupdate"], 0);
    c.bad("cpgreylist_save_common_mail_providers_config", &[("nobody", "0")]);
    let both = [("provider-0", "google"), ("provider-1", "nobody")];
    // One of the two documented results is a text, in another function an object.
    let off = c.good("cpgreylist_untrust_entries_for_common_mail_provider", &both);
    assert!(off["data"]["providers_failed"]["nobody"].is_string());
    let on = c.good("cpgreylist_trust_entries_for_common_mail_provider", &both);
    assert_eq!(on["data"]["providers_trusted"]["google"]["ips_trusted"], 0);
    c.bad("cpgreylist_trust_entries_for_common_mail_provider", &[("provider", "nobody")]);
    c.good("cpgreylist_list_entries_for_common_mail_provider", &both);
    c.good("disable_cpgreylist", &[]);
    rule_sets(&mut c);
    viruses(&mut c);
    hardening(&mut c);
    c.assert_all_checked(FUNCTIONS.iter().map(|(name, _)| *name));
}

fn hardening(c: &mut Client) {
    // Documented as only there for other kinds of rows, or as null.
    c.accept("fetch_security_advice", ".message");
    c.accept("fetch_security_advice", ".suggestion");
    let advice = c.good("fetch_security_advice", &[])["data"]["payload"].clone();
    let of = |key: &str| advice.as_array().unwrap().iter().find(|a| a["advice"]["key"] == key).unwrap().clone();
    assert_eq!(of("Root_two_factor")["advice"]["type"], "ADVISE_WARN");
    assert_eq!(of("Restart_needed")["advice"]["suggestion"], json!(null));
    assert_eq!(c.good("get_countries_with_known_ip_ranges", &[])["data"]["countries"], json!([]));

    // Shown the way it was given, as in the documentation: one address has no length.
    let nets = [("cidr-0", "10.2.0.0/17"), ("cidr-1", "10.2.128.0/17"), ("cidr-2", "10.1.6.7")];
    assert_eq!(c.good("restrict_whm_root_access", &nets)["data"]["cidr"], json!(["10.1.6.7", "10.2.0.0/16"]));
    c.bad("restrict_whm_root_access", &[]);
    c.bad("restrict_whm_root_access", &[("cidr", "example.com")]);
    c.good("allow_all_whm_root_access", &[]);

    assert_eq!(c.own("panelkeel_hardening", &[])["compilers"], 1);
    assert_eq!(c.own("panelkeel_set_hardening", &[("compilers", "0")])["compilers"], 0);
    c.bad("panelkeel_set_hardening", &[]);
    c.bad("panelkeel_set_hardening", &[("compiler_users", "nobody")]);
    c.bad("panelkeel_set_administrator", &[("user", "carol"), ("enabled", "1")]);
    c.system(|s| s.protection.found.group = Some("sudo".into()));
    c.own("panelkeel_set_administrator", &[("user", "daemon"), ("enabled", "1")]);
    let rule = r#"[{"port":3306,"protocol":"tcp","from":null,"action":"drop"}]"#;
    assert_eq!(c.own("panelkeel_set_port_rules", &[("rules", rule)])["rules"][0]["action"], "drop");
    c.bad("panelkeel_set_port_rules", &[("rules", &rule.replace("3306", "22"))]);
    c.bad("panelkeel_set_port_rules", &[("rules", "x")]);
    assert_eq!(c.own("panelkeel_port_rules", &[])["rules"][0]["port"], 3306);
}

fn rule_sets(c: &mut Client) {
    const URL: (&str, &str) = ("url", "https://rules.example/meta_Acme.yaml");
    const ID: (&str, &str) = ("vendor_id", "Acme");
    assert_eq!(c.good("modsec_preview_vendor", &[URL])["data"]["installed"], 0);
    c.bad("modsec_preview_vendor", &[("url", "https://rules.example/meta_None.yaml")]);
    c.bad("modsec_update_vendor", &[URL]);
    assert_eq!(c.good("modsec_add_vendor", &[URL])["data"]["enabled"], 1);
    c.bad("modsec_add_vendor", &[URL]);
    // Documented as always null, though the published type is a text.
    c.accept("modsec_get_log", ".handler");
    c.accept("modsec_report_rule", ".handler");
    // This rule has no severity.
    c.accept("modsec_report_rule", ".meta_severity");
    // Our own reading of the log's file name decides who takes a report.
    let log = c.good("modsec_get_log", &[])["data"].clone();
    assert_eq!((&log[0]["reportable"], &log[1]["reportable"]), (&json!(1), &json!(0)));
    let row = log[0]["id"].as_u64().unwrap().to_string();
    let report = |row: &str, kind: &str, send: &str| {
        let texts = [("email", "root@example.com"), ("message", "It stops a shop"), ("type", kind), ("send", send)];
        let mut all = texts.map(|(a, b)| (a.to_owned(), b.to_owned())).to_vec();
        all.push(("row_ids".into(), row.into()));
        all
    };
    let good = report(&row, "false positive", "1");
    let pairs: Vec<(&str, &str)> = good.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let sent = c.good("modsec_report_rule", &pairs)["data"]["report"][0].clone();
    assert!(sent["rule_text"].as_str().unwrap().contains("4000001"));
    for (row, kind) in [(row.as_str(), "refuse"), ("1", "other"), ("0", "other"), ("99", "other"), ("x", "other")] {
        let bad = report(row, kind, "1");
        c.bad("modsec_report_rule", &bad.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>());
    }

    c.good("modsec_make_config_inactive", &[("config", "modsec_vendor_configs/Acme/one.conf")]);
    let updated = c.good("modsec_update_vendor", &[URL])["data"].clone();
    let one = &updated["diagnostics"]["new_configs"][0];
    assert_eq!((&one["config"], &one["active"]), (&json!("modsec_vendor_configs/Acme/one.conf"), &json!(0)));
    assert_eq!(updated["diagnostics"]["added_configs"].as_array().unwrap().len(), 1);
    assert_eq!(updated["diagnostics"]["deleted_configs"].as_array().unwrap().len(), 1);
    c.good("modsec_disable_vendor_updates", &[ID]);
    c.good("modsec_enable_vendor_updates", &[ID]);
    c.good("modsec_disable_vendor", &[ID]);
    let mine = c.good("modsec_get_vendors", &[])["data"]["vendors"][1].clone();
    assert_eq!((&mine["enabled"], &mine["update"], &mine["in_use"]), (&json!(0), &json!(1), &json!(1)));
    c.bad("modsec_remove_vendor", &[("vendor_id", "OWASP")]);
    c.good("modsec_remove_vendor", &[ID]);
    c.bad("modsec_remove_vendor", &[ID]);
}

fn viruses(c: &mut Client) {
    assert_eq!(c.own("panelkeel_virus_settings", &[])["scan_paths"].as_array().unwrap().len(), 4);
    let changed = c.own("panelkeel_set_virus_settings", &[("scan_mail", "0"), ("scan_paths", "mail, home")]);
    assert_eq!((&changed["scan_mail"], &changed["scan_paths"]), (&json!(0), &json!(["home", "mail"])));
    c.bad("panelkeel_set_virus_settings", &[("scan_paths", "etc")]);
    c.bad("panelkeel_set_virus_settings", &[]);
    c.bad("panelkeel_set_scan_paths", &[("user", "nobody"), ("scan_paths", "")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let none = c.own("panelkeel_set_scan_paths", &[("user", "alice"), ("scan_paths", "")]);
    assert_eq!(none["accounts"], json!({ "alice": [] }));
    assert_eq!(c.own("panelkeel_set_scan_paths", &[("user", "alice")])["accounts"], json!({}));
    c.system(|s| s.protection.no_scanner = true);
    c.bad("panelkeel_set_virus_settings", &[("scan_mail", "1")]);
}
