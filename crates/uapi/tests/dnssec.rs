//! UAPI `DNSSEC`, against the published shapes.

use panelkeel_testing::Client;
use serde_json::json;

const KEY: &str = "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: xCM281KtWE9oCsUX8fP1hDZ02/X7JCjp4QZA/DZjfX0=\n\n";

#[test]
fn customers_sign_their_own_zones() {
    let mut c = Client::new();
    // We do not give out private keys with the public ones. The rest is described, but in prose:
    // digests belong to keys that sign keys, and only NSEC3 has settings.
    for part in ["privatekey: missing", "digests: missing", ".nsec_details.nsec3_"] {
        c.accept("DNSSEC/fetch_ds_records", part);
    }
    for function in ["activate_zone_key", "add_zone_key", "deactivate_zone_key", "import_zone_key", "remove_zone_key"] {
        c.accept(&format!("DNSSEC/{function}"), ".error: missing");
    }
    for user in ["alice", "eve"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    let domain = ("domain", "alice.example");
    let on = c.uapi_good("alice", "DNSSEC/enable_dnssec", &[domain]);
    assert_eq!(on["enabled"]["alice.example"], json!({ "enabled": 1, "new_key_id": 1, "nsec_version": "NSEC3" }));
    c.uapi_bad("alice", "DNSSEC/enable_dnssec", &[domain]);
    let ds = c.uapi_good("alice", "DNSSEC/fetch_ds_records", &[domain]);
    let zone = &ds["alice.example"];
    assert_eq!(zone["keys"]["1001"]["digests"][0]["algo_num"], 2);
    assert_eq!(zone["nsec_details"]["nsec3_salt"], "-");
    assert!(zone["keys"]["1001"]["created"].as_i64().unwrap() > 1_700_000_000);
    assert!(!ds.to_string().contains("privatekey"));

    let salted = [("nsec3_iterations", "7"), ("nsec3_narrow", "0"), ("nsec3_opt_out", "1"), ("nsec3_salt", "1A2B")];
    let with = |more: &[(&'static str, &'static str)]| [&[domain][..], more].concat();
    c.uapi_good("alice", "DNSSEC/set_nsec3", &with(&salted));
    let ds = c.uapi_good("alice", "DNSSEC/fetch_ds_records", &[domain]);
    assert_eq!(ds["alice.example"]["nsec_details"]["nsec3_iterations"], 7);
    c.uapi_bad("alice", "DNSSEC/set_nsec3", &[domain]);
    for (name, bad) in
        [("nsec3_iterations", "501"), ("nsec3_salt", "xyz"), ("nsec3_salt", "abc"), ("nsec3_narrow", "2")]
    {
        let mut all = with(&salted);
        all.push((name, bad));
        c.uapi_bad("alice", "DNSSEC/set_nsec3", &all);
    }
    c.uapi_good("alice", "DNSSEC/unset_nsec3", &[domain]);

    let second =
        c.uapi_good("alice", "DNSSEC/add_zone_key", &with(&[("algo_num", "8"), ("key_type", "zsk"), ("active", "0")]));
    assert_eq!(second["new_key_id"], "2");
    for bad in [
        [("algo_num", "6"), ("key_type", "ksk")],
        [("algo_num", "13"), ("key_type", "both")],
        [("algo_num", "x"), ("key_type", "ksk")],
    ] {
        c.uapi_bad("alice", "DNSSEC/add_zone_key", &with(&bad));
    }
    c.uapi_bad("alice", "DNSSEC/add_zone_key", &with(&[("algo_num", "8"), ("key_type", "zsk"), ("key_size", "512")]));
    let id = ("key_id", "2");
    c.uapi_good("alice", "DNSSEC/activate_zone_key", &[domain, id]);
    c.uapi_good("alice", "DNSSEC/deactivate_zone_key", &[domain, id]);
    c.uapi_good("alice", "DNSSEC/export_zone_dnskey", &[domain, id]);
    c.uapi_good("alice", "DNSSEC/remove_zone_key", &[domain, id]);
    c.uapi_bad("alice", "DNSSEC/remove_zone_key", &[domain, id]);
    c.uapi_bad("alice", "DNSSEC/export_zone_dnskey", &[domain, id]);
    c.uapi_good("alice", "DNSSEC/import_zone_key", &with(&[("key_type", "ksk"), ("key_data", KEY)]));
    for bad in ["x", "Private-key-format: v1.2\nAlgorithm: 13\nPrivateKey: $(id)\n", "Private-key-format: v1.2\n"] {
        c.uapi_bad("alice", "DNSSEC/import_zone_key", &[domain, ("key_type", "ksk"), ("key_data", bad)]);
    }

    // Others see nothing and change nothing.
    let before = c.uapi_good("alice", "DNSSEC/fetch_ds_records", &[domain]);
    let one = ("key_id", "1");
    for user in ["eve", "root", "nobody"] {
        for function in ["enable_dnssec", "disable_dnssec", "fetch_ds_records", "unset_nsec3"] {
            c.uapi_bad(user, &format!("DNSSEC/{function}"), &[domain]);
        }
        for f in
            ["activate_zone_key", "deactivate_zone_key", "remove_zone_key", "export_zone_dnskey", "export_zone_key"]
        {
            c.uapi_bad(user, &format!("DNSSEC/{f}"), &[domain, one]);
        }
        c.uapi_bad(user, "DNSSEC/set_nsec3", &with(&salted));
        c.uapi_bad(user, "DNSSEC/import_zone_key", &with(&[("key_type", "ksk"), ("key_data", KEY)]));
    }
    assert_eq!(c.uapi_good("alice", "DNSSEC/fetch_ds_records", &[domain]), before);

    // The command works for root, who may have the private key.
    let key = c.uapi_good("alice", "DNSSEC/export_zone_key", &[domain, one]);
    assert!(key["key_content"].as_str().unwrap().starts_with("Private-key-format"));

    let several =
        c.uapi_good("alice", "DNSSEC/disable_dnssec", &[("domain-0", "alice.example"), ("domain-1", "eve.example")]);
    assert_eq!(several, json!({ "disabled": { "alice.example": 1 } }));
    c.uapi_bad("alice", "DNSSEC/disable_dnssec", &[domain]);
    let classic = [("algo_num", "8"), ("use_nsec3", "0")];
    let on = c.uapi_good("alice", "DNSSEC/enable_dnssec", &with(&classic));
    assert_eq!(on["enabled"]["alice.example"]["nsec_version"], "NSEC");
    let ds = c.uapi_good("alice", "DNSSEC/fetch_ds_records", &[domain]);
    assert_eq!(ds["alice.example"]["keys"].as_object().unwrap().len(), 2);
    assert_eq!(ds["alice.example"]["nsec_details"], json!({ "nsec_version": "NSEC" }));
    c.assert_all_checked(
        panelkeel_uapi::dnssec::FUNCTIONS
            .iter()
            .map(|(n, _)| format!("DNSSEC/{n}"))
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str),
    );
}
