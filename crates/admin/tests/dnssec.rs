//! Server functions for signing zones, against the published shapes.

use panelkeel_testing::Client;
use serde_json::json;

const KEY: &str = "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: xCM281KtWE9oCsUX8fP1hDZ02/X7JCjp4QZA/DZjfX0=\n\n";

#[test]
fn signing_matches_the_documentation() {
    let mut c = Client::new();
    // The documentation leaves these out if a domain fails, and has no place for the reason except in one function.
    for field in ["nsec_error: missing", "new_key_id: missing", "nsec_version: missing", "error: not documented"] {
        c.accept("enable_dnssec_for_domains", &format!(".data.domains[].{field}"));
    }
    for function in ["set_nsec3_for_domains", "unset_nsec3_for_domains"] {
        c.accept(function, ".data.domains[].error: missing");
    }
    // Only these belong to NSEC.
    c.accept("fetch_ds_records_for_domains", ".nsec_details.nsec3_");
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let domain = ("domain", "alice.example");
    let both = [domain, ("domain-1", "nobody.example"), ("algo_num", "8")];
    let on = c.good("enable_dnssec_for_domains", &both);
    let rows = on["data"]["domains"].as_array().unwrap();
    assert_eq!(rows[0], json!({ "domain": "alice.example", "enabled": 1, "new_key_id": "1", "nsec_version": "NSEC3" }));
    assert_eq!((&rows[1]["enabled"], rows[1]["error"].is_string()), (&json!(0), true));
    let ds = c.good("fetch_ds_records_for_domains", &[domain]);
    let keys = ds["data"]["domains"][0]["ds_records"]["keys"].as_object().unwrap();
    assert_eq!(keys.values().map(|k| k["key_type"].as_str().unwrap()).collect::<Vec<_>>(), ["KSK", "ZSK"]);
    let settings =
        [domain, ("nsec3_iterations", "0"), ("nsec3_narrow", "1"), ("nsec3_opt_out", "0"), ("nsec3_salt", "-")];
    c.good("set_nsec3_for_domains", &settings);
    c.good("unset_nsec3_for_domains", &[domain]);
    let new = c.good("add_zone_key", &[domain, ("algo_num", "14"), ("key_type", "ksk")]);
    assert_eq!(new["data"]["new_key_id"], "3");
    let id = ("key_id", "3");
    c.good("deactivate_zone_key", &[domain, id]);
    c.good("activate_zone_key", &[domain, id]);
    assert_eq!(c.good("export_zone_key", &[domain, id])["data"], json!({ "key_tag": 1003, "key_type": "KSK" }));
    c.good("export_zone_dnskey", &[domain, id]);
    c.good("remove_zone_key", &[domain, id]);
    c.good("import_zone_key", &[domain, ("key_type", "ksk"), ("key_data", KEY)]);
    c.good("disable_dnssec_for_domains", &[domain]);
    c.bad("disable_dnssec_for_domains", &[domain]);

    // A new zone does not get the keys of an old one with the same name.
    c.good("enable_dnssec_for_domains", &[domain]);
    c.good("killdns", &[domain]);
    c.good("adddns", &[domain, ("ip", "192.0.2.1"), ("trueowner", "alice")]);
    let ds = c.good("fetch_ds_records_for_domains", &[domain]);
    assert_eq!(ds["data"]["domains"][0]["ds_records"]["keys"], json!({}));
    c.assert_all_checked(panelkeel_admin::dnssec::FUNCTIONS.iter().map(|(n, _)| *n));
}
