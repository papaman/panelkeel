//! What a customer can ask public DNS, against the published shapes.

use panelkeel_proto::watch::Looked;
use panelkeel_testing::Client;
use serde_json::json;

fn client() -> Client {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c
}

fn knows(c: &Client, name: &str, found: Looked) {
    c.system(|s| drop(s.server.now.lock().unwrap().looked.insert(name.into(), found)));
}

fn at(addresses: &[&str]) -> Looked {
    Looked { addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(), ..Default::default() }
}

#[test]
fn a_name_is_shown_line_by_line() {
    let mut c = client();
    let found = Looked { mail: vec![(0, String::new())], ..at(&["192.0.2.7", "2001:db8::7"]) };
    knows(&c, "example.com", found.clone());
    let ask = |c: &mut Client, name: &str| c.uapi_good("alice", "DNS/lookup", &[("domain", name)]);
    let wanted = [
        "example.com has address 192.0.2.7",
        "example.com has IPv6 address 2001:db8::7",
        "example.com mail is handled by 0 .",
    ];
    assert_eq!(ask(&mut c, "Example.com."), json!(wanted));
    knows(&c, "www.example.com", Looked { aliases: vec!["example.com".into()], ..found });
    let lines = ask(&mut c, "www.example.com");
    assert_eq!((&lines[0], &lines[1]), (&json!("www.example.com is an alias for example.com."), &json!(wanted[0])));
    knows(&c, "none.example.com", at(&[]));
    assert_eq!(ask(&mut c, "none.example.com"), json!([]));
    c.uapi_bad("alice", "DNS/lookup", &[("domain", "silent.example.com")]);
    c.uapi_bad("alice", "DNS/lookup", &[("domain", "-x;id")]);
    c.uapi_bad("alice", "DNS/lookup", &[]);
}

#[test]
fn domains_are_compared_with_this_server() {
    let mut c = client();
    // Documented for a domain with nothing wrong.
    c.accept("DNS/ensure_domains_reside_only_locally", "[]: null is not string");
    knows(&c, "here.example", at(&["192.0.2.1"]));
    knows(&c, "both.example", at(&["192.0.2.1", "192.0.2.99"]));
    knows(&c, "none.example", at(&[]));
    let ask = [
        ("domain", "here.example"),
        ("domain-1", "both.example"),
        ("domain-2", "none.example"),
        ("domain-3", "x.example"),
    ];
    let all = c.uapi_good("alice", "DNS/ensure_domains_reside_only_locally", &ask);
    assert_eq!((&all[0], all.as_array().unwrap().len()), (&json!(null), 4));
    let both = all[1].as_str().unwrap();
    assert!(both.contains("192.0.2.99") && !both.contains("192.0.2.1,"), "{both}");
    assert!(all[2].is_string() && all[3].is_string());
    c.uapi_bad("alice", "DNS/ensure_domains_reside_only_locally", &[]);
}

#[test]
fn name_servers_are_compared_with_ours() {
    let mut c = client();
    // Documented for a domain with nothing wrong.
    c.accept("DNS/ensure_domains_use_recognized_nameservers", "[]: should be an object");
    c.good("update_nameservers_config", &[("nameserver", "ns1.host.example")]);
    let zone = |zone: &str, names: &[&str], addresses: &[&str]| Looked {
        zone: zone.into(),
        nameservers: names.iter().map(|n| n.to_string()).collect(),
        nameserver_addresses: at(addresses).addresses,
        ..Default::default()
    };
    knows(&c, "named.example", zone("named.example", &["NS1.host.example"], &[]));
    knows(&c, "at.example", zone("At.example", &["ns.at.example"], &["192.0.2.1"]));
    knows(&c, "sub.other.example", zone("other.example", &["ns.other.example"], &["192.0.2.99"]));
    // The zone above answered.
    knows(&c, "free.example", zone("example", &["a.registry.example"], &["192.0.2.50"]));
    let f = "DNS/ensure_domains_use_recognized_nameservers";
    let ask = [
        ("domain", "named.example"),
        ("domain-1", "at.example"),
        ("domain-2", "sub.other.example"),
        ("domain-3", "free.example"),
    ];
    let all = c.uapi_good("alice", f, &ask);
    assert_eq!((&all[0], &all[1]), (&json!(null), &json!(null)));
    assert_eq!(all[2]["type"], "unrecognized_nameservers");
    assert_eq!(all[3]["type"], "domain_not_registered");
    knows(&c, "maybe.example", Looked { silent: true, ..zone("example", &["a.registry.example"], &["192.0.2.50"]) });
    c.uapi_bad("alice", f, &[("domain", "maybe.example")]);
    // One domain without a sure answer, and the whole call fails.
    c.uapi_bad("alice", f, &[("domain", "named.example"), ("domain-1", "silent.example")]);
}

#[test]
fn a_customer_sees_only_the_senders_of_its_own_domains() {
    let mut c = client();
    c.accept("EmailAuth/validate_current_ptrs", "[].error: missing");
    knows(&c, "1.2.0.192.in-addr.arpa", Looked { pointers: vec!["server.example.com".into()], ..Default::default() });
    knows(&c, "server.example.com", at(&["192.0.2.1"]));
    let own = c.uapi_good("alice", "EmailAuth/validate_current_ptrs", &[("domain", "alice.example")]);
    assert_eq!(own[0]["state"], "VALID");
    let bobs = c.uapi_bad("alice", "EmailAuth/validate_current_ptrs", &[("domain", "bob.example")]);
    let nobodys = c.uapi_bad("alice", "EmailAuth/validate_current_ptrs", &[("domain", "nil.example")]);
    assert_eq!(format!("{bobs:?}").replace("bob.", "nil."), format!("{nobodys:?}"));
}

#[test]
fn the_way_leads_only_to_the_person_who_asks() {
    let mut c = client();
    c.good(
        "createacct",
        &[("username", "rita"), ("domain", "rita.example"), ("password", "a-long-pass"), ("reseller", "1")],
    );
    let reason = c.uapi_bad("alice", "PanelKeel/trace_route", &[]);
    assert!(reason.contains("signed in with a browser"), "{reason}");
    c.sign_in("rita", "a-long-pass");
    let way = c.uapi_good("rita", "PanelKeel/trace_route", &[]);
    assert_eq!((&way["to"], &way["reached"]), (&json!("192.0.2.10"), &json!(1)));
    assert_eq!(way["hops"][1], json!({ "address": "192.0.2.10", "milliseconds": 12.5 }));
    assert_eq!(way["hops"][0]["address"], "");
    c.uapi_bad("bob", "PanelKeel/trace_route", &[]);
}
