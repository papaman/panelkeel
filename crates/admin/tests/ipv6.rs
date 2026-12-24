//! Ranges of IPv6 addresses and the addresses of accounts, against the published shapes.

use panelkeel_admin::ipv6::FUNCTIONS;
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn ipv6_functions_match_the_documentation() {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c.good("ipv6_range_add", &[("name", "web"), ("range", "2001:db8:1::/64"), ("note", "rack 4")]);
    c.good("ipv6_range_add", &[("name", "routers"), ("range", "2001:db8:1::/126"), ("enabled", "0")]);
    c.bad("ipv6_range_add", &[("name", "web")]);
    c.bad("ipv6_range_add", &[("name", "other"), ("range", "2001:db8:1::/64"), ("enabled", "yes")]);
    let range = c.good("ipv6_range_list", &[])["data"]["range"][1].clone();
    assert_eq!(
        range,
        json!({
            "name": "web", "CIDR": "2001:db8:1::/64", "first": "2001:0db8:0001:0000:0000:0000:0000:0000",
            "last": "2001:0db8:0001:0000:ffff:ffff:ffff:ffff", "enabled": 1, "mostrecent": "", "note": "rack 4",
            "owner": "root", "range_users": [], "reclaimed": [],
        })
    );

    let answer = c.good("ipv6_enable_account", &[("user", "alice"), ("range", "web")]);
    let address = "2001:0db8:0001:0000:0000:0000:0000:0004";
    assert_eq!(answer["data"], json!({ "fail_cnt": 0, "failures": {}, "ipv6": { "alice": address } }));
    let again = c.good("ipv6_enable_account", &[("user", "alice"), ("range", "web")]);
    assert!(again["metadata"]["reason"].as_str().unwrap().contains("keep the address"), "{again}");
    // Some failed: not a success, and the answer still says what was done.
    let some = c.call("ipv6_enable_account", &[("user", "bob, carol"), ("range", "web")]);
    assert_eq!((&some["metadata"]["result"], &some["data"]["fail_cnt"]), (&json!(0), &json!(1)));
    assert!(some["data"]["ipv6"]["bob"].is_string() && some["data"]["failures"]["carol"].is_string(), "{some}");
    assert!(some["metadata"]["reason"].as_str().unwrap().contains("carol: "), "{some}");
    c.bad("ipv6_enable_account", &[("user", "bob"), ("range", "nothing")]);
    c.bad("ipv6_enable_account", &[("user", " , "), ("range", "web")]);

    let usage = c.good("ipv6_range_usage", &[("name", "web")])["data"]["usage"].clone();
    // As many as the documented integer can say.
    assert_eq!(usage, json!({ "used": 2, "forbidden": 4, "free": i64::MAX }));
    c.bad("ipv6_range_usage", &[("name", "nothing")]);

    // Where accounts are shown.
    assert_eq!(c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0]["ipv6"], json!([address]));
    let all = c.good("get_domain_info", &[])["data"]["domains"].clone();
    let alice = all.as_array().unwrap().iter().find(|d| d["domain"] == "alice.example").unwrap().clone();
    assert_eq!((&alice["ipv6"], &alice["ipv6_is_dedicated"]), (&json!(address), &json!(1)));
    // Like in the tests of that function: a choice of two forms cannot leave out values.
    c.accept("DomainInfo/domains_data", "fits none of the documented types");
    let sites = c.uapi_good("alice", "DomainInfo/domains_data", &[]);
    assert_eq!(sites["main_domain"][0]["ipv6"], "2001:db8:1::4");

    c.bad("ipv6_range_remove", &[("name", "web")]);
    c.bad("ipv6_range_edit", &[("name", "web")]);
    c.good("ipv6_range_edit", &[("name", "web"), ("new_name", "sites"), ("note", "")]);
    assert_eq!(c.good("ipv6_range_list", &[])["data"]["range"][1]["note"], "");
    // Documented: both are only there if something failed.
    c.accept("ipv6_disable_account", ".data.fail_cnt: missing");
    c.accept("ipv6_disable_account", ".data.failures: missing");
    c.good("ipv6_disable_account", &[("user", "alice")]);
    let some = c.call("ipv6_disable_account", &[("user", "alice,bob")]);
    assert_eq!((&some["metadata"]["result"], &some["data"]["failures"][0]["name"]), (&json!(0), &json!("alice")));
    c.good("ipv6_range_remove", &[("name", "sites")]);
    assert_eq!(c.good("ipv6_range_list", &[])["data"]["range"].as_array().unwrap().len(), 1);
}

#[test]
fn every_function_is_tested() {
    let code = include_str!("ipv6.rs");
    for (name, _) in FUNCTIONS {
        assert!(code.contains(&format!("good(\"{name}\"")), "no check for {name}");
    }
}
