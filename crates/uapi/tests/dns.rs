//! UAPI `DNS`, against the published shapes.

use panelkeel_testing::Client;
use serde_json::{Value, json};

#[test]
fn customers_edit_their_own_zone() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "eve"), ("domain", "eve.example")]);
    let find = |lines: &Value, kind: &str| {
        lines.as_array().unwrap().iter().find(|l| l["record_type"] == kind).unwrap().clone()
    };
    let lines = c.uapi_good("alice", "DNS/parse_zone", &[("zone", "alice.example")]);
    let serial = c.good("dumpzone", &[("domain", "alice.example")])["data"]["zone"][0]["serial"].to_string();
    let edit = json!({
        "line_index": find(&lines, "MX")["line_index"], "dname": "@", "ttl": 60, "record_type": "MX",
        "data": ["5", "mx.example.com"],
    })
    .to_string();
    let add = r#"{"dname":"_dmarc","ttl":60,"record_type":"TXT","data":["v=DMARC1; p=none"]}"#;
    let edits = [("zone", "alice.example"), ("serial", &*serial), ("add", add), ("edit", &edit)];

    for user in ["eve", "root", "nobody"] {
        c.uapi_bad(user, "DNS/parse_zone", &[("zone", "alice.example")]);
        c.uapi_bad(user, "DNS/mass_edit_zone", &edits);
    }
    let new = c.uapi_good("alice", "DNS/mass_edit_zone", &edits)["new_serial"].as_u64().unwrap();
    assert!(new > serial.parse().unwrap());
    c.uapi_bad("alice", "DNS/mass_edit_zone", &edits);
    let mx = find(&c.uapi_good("alice", "DNS/parse_zone", &[("zone", "alice.example")]), "MX");
    // "5" and "mx.example.com."
    assert_eq!((&mx["ttl"], &mx["data_b64"]), (&json!(60), &json!(["NQ==", "bXguZXhhbXBsZS5jb20u"])));
    c.assert_all_checked(["DNS/parse_zone", "DNS/mass_edit_zone"]);
}

#[test]
fn addresses_and_facts_of_a_zone() {
    let mut c = Client::new();
    // The documentation shows null there, but its schema does not say so.
    c.accept("DNS/has_local_authority", "zone");
    c.accept("DNS/has_local_authority", "error: missing");
    c.accept("ZoneEdit/resetzone", "checkmx");
    for user in ["alice", "eve"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    let domain = ("domain", "alice.example");
    let names = c.uapi_good("alice", "DNS/fetch_cpanel_generated_domains", &[domain]);
    assert!(names.as_array().unwrap().contains(&json!({ "domain": "webmail.alice.example." })), "{names}");
    c.uapi_bad("alice", "DNS/fetch_cpanel_generated_domains", &[("domain", "eve.example")]);

    // The zone names itself until there are name servers.
    let both = [domain, ("domain-1", "eve.example"), ("domain-2", "x.alice.example")];
    let rows = c.uapi_good("alice", "DNS/has_local_authority", &both);
    let local = json!({ "domain": "alice.example", "local_authority": 1, "nameservers": ["alice.example"], "zone": "alice.example" });
    assert_eq!(rows[0], local);
    assert_eq!((&rows[1]["local_authority"], &rows[1]["zone"]), (&json!(0), &Value::Null), "of another account");
    assert_eq!(rows[2]["zone"], "alice.example");
    c.good("update_nameservers_config", &[("nameserver", "ns1.host.example")]);
    assert_eq!(c.uapi_good("alice", "DNS/has_local_authority", &[domain])[0]["local_authority"], 0);
    assert_eq!(c.uapi_good("alice", "DNS/is_alias_available", &[])["alias"], 0);
    c.uapi_good("alice", "DNS/is_https_available", &[]);
    c.uapi_good("alice", "DNS/is_svcb_available", &[]);

    let swap = [domain, ("dest_ip", "192.0.2.77"), ("ftp_ip", "192.0.2.78")];
    c.uapi_bad("eve", "DNS/swap_ip_in_zones", &swap);
    let rows = c.uapi_good("alice", "DNS/swap_ip_in_zones", &swap);
    let first = &rows[0];
    assert_eq!((&first["record_name"], &first["new_value"]), (&json!("alice.example."), &json!("192.0.2.77")));
    assert!(rows.as_array().unwrap().len() >= 4, "{rows}");
    // Nothing has the old address any more.
    let source = ("source_ip", first["old_value"].as_str().unwrap());
    assert_eq!(c.uapi_good("alice", "DNS/swap_ip_in_zones", &[domain, ("dest_ip", "192.0.2.5"), source]), json!([]));
    for bad in ["x", "::1", "192.0.2.1\nx"] {
        c.uapi_bad("alice", "DNS/swap_ip_in_zones", &[domain, ("dest_ip", bad)]);
    }

    for user in ["eve", "root", "nobody"] {
        c.uapi_bad(user, "ZoneEdit/resetzone", &[domain]);
    }
    let reset = c.uapi_good("alice", "ZoneEdit/resetzone", &[domain]);
    assert_eq!(reset[0]["result"]["status"], 1);
    let mut names: Vec<_> = panelkeel_uapi::dns::FUNCTIONS.iter().map(|(n, _)| format!("DNS/{n}")).collect();
    // The first two are checked above, the others in lookup.rs.
    let elsewhere = [
        "parse_zone",
        "mass_edit_zone",
        "lookup",
        "ensure_domains_reside_only_locally",
        "ensure_domains_use_recognized_nameservers",
    ];
    names.retain(|n| !elsewhere.iter().any(|e| n == &format!("DNS/{e}")));
    names.push("ZoneEdit/resetzone".into());
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn dynamic_names_are_the_customers_own() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "eve"), ("domain", "eve.example")]);
    let made = c.uapi_good("alice", "DynamicDNS/create", &[("domain", "home.alice.example"), ("description", "Home")]);
    let id = made["id"].as_str().unwrap().to_owned();
    c.uapi_bad("eve", "DynamicDNS/create", &[("domain", "office.alice.example")]);
    c.uapi_bad("eve", "DynamicDNS/recreate", &[("id", &id)]);
    c.uapi_bad("eve", "DynamicDNS/set_description", &[("id", &id), ("description", "Mine")]);
    assert_eq!(c.uapi_good("eve", "DynamicDNS/delete", &[("id", &id)])["deleted"], 0);
    assert_eq!(c.uapi_good("eve", "DynamicDNS/list", &[]), json!([]));

    c.uapi_good("alice", "DynamicDNS/set_description", &[("id", &id), ("description", "")]);
    let id = c.uapi_good("alice", "DynamicDNS/recreate", &[("id", &id)])["id"].as_str().unwrap().to_owned();
    let list = c.uapi_good("alice", "DynamicDNS/list", &[]);
    assert_eq!((&list[0]["id"], &list[0]["domain"]), (&json!(id), &json!("home.alice.example")));
    assert_eq!(c.uapi_good("alice", "DynamicDNS/delete", &[("id", &id)])["deleted"], 1);
    let all: Vec<_> = panelkeel_uapi::dynamic::FUNCTIONS.iter().map(|(n, _)| format!("DynamicDNS/{n}")).collect();
    c.assert_all_checked(all.iter().map(|n| &**n));
}
