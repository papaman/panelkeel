//! Questions to public DNS, against the published shapes.

use panelkeel_proto::watch::Looked;
use panelkeel_testing::Client;
use serde_json::json;

fn knows(c: &Client, name: &str, addresses: &[&str], pointers: &[&str]) {
    let found = Looked {
        nameservers: vec!["ns.provider.example".into()],
        addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        pointers: pointers.iter().map(|p| p.to_string()).collect(),
        ..Default::default()
    };
    c.system(|s| drop(s.server.now.lock().unwrap().looked.insert(name.into(), found)));
}

#[test]
fn names_lead_to_addresses() {
    let mut c = Client::new();
    // Only what exists is in the answer, as documented.
    c.accept("lookupnsips", ".ipv6: missing");
    knows(&c, "ns1.example.com", &["192.0.2.7", "2001:db8::7"], &[]);
    knows(&c, "four.example.com", &["192.0.2.8"], &[]);
    knows(&c, "none.example.com", &[], &[]);
    let host = [("host", "ns1.example.com")];
    assert_eq!(c.good("lookupnsip", &host)["data"], json!({ "ip": "192.0.2.7" }));
    assert_eq!(c.good("lookupnsips", &host)["data"], json!({ "ipv4": "192.0.2.7", "ipv6": "2001:db8::7" }));
    let four = c.good("lookupnsips", &[("host", "four.example.com")])["data"].clone();
    assert_eq!(four, json!({ "ipv4": "192.0.2.8" }));
    assert_eq!(c.good("resolvedomainname", &[("domain", "Four.Example.com.")])["data"], json!({ "ip": "192.0.2.8" }));
    for name in ["none.example.com", "silent.example.com", "no name", "../etc"] {
        c.bad("lookupnsip", &[("host", name)]);
        c.bad("lookupnsips", &[("host", name)]);
        c.bad("resolvedomainname", &[("domain", name)]);
    }
}

#[test]
fn obstacles_are_named_and_never_hidden() {
    let mut c = Client::new();
    for flag in ["do-ip6", "do-udp", "edns-buffer-size"] {
        c.accept("set_up_dns_resolver_workarounds", &format!(".flags.{flag}: missing"));
    }
    let f = "set_up_dns_resolver_workarounds";
    let answer = c.good(f, &[]);
    assert_eq!(answer["data"], json!({ "flags": {} }));
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("No configuration was written"));
    c.system(|s| s.server.now.lock().unwrap().obstacles = (true, false));
    assert_eq!(c.good(f, &[])["data"], json!({ "flags": { "do-ip6": "no" } }));
    c.system(|s| s.server.now.lock().unwrap().obstacles = (false, true));
    assert!(c.bad(f, &[]).contains("UDP"));
}

#[test]
fn the_names_of_addresses_are_checked_and_remembered() {
    let mut c = Client::new();
    c.accept("validate_current_ptrs", ".payload[].error: missing");
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("password", "correct-horse-9")]);
    let six = "5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    knows(&c, "1.2.0.192.in-addr.arpa", &[], &["server.example.com"]);
    knows(&c, six, &[], &[]);
    knows(&c, "server.example.com", &["192.0.2.1"], &[]);
    let domain = [("domain", "alice.example")];
    let check = |c: &mut Client| c.good("validate_current_ptrs", &domain)["data"]["payload"].clone();
    let rows = check(&mut c);
    assert_eq!(
        rows[0],
        json!({
            "domain": "alice.example", "helo": "server.example.com", "ip_address": "192.0.2.1", "ip_version": 4,
            "arpa_domain": "1.2.0.192.in-addr.arpa", "nameservers": ["ns.provider.example"], "state": "VALID",
            "ptr_records": [
                { "domain": "server.example.com", "forward_records": ["192.0.2.1"], "state": "VALID" },
            ],
        })
    );
    assert_eq!((&rows[1]["ip_version"], &rows[1]["state"]), (&json!(6), &json!("MISSING_PTR")));
    c.bad("validate_current_ptrs", &[]);
    c.bad("validate_current_ptrs", &[("domain", "stranger.example")]);

    // Each name must lead back. A stranger's nonsense in a name does no harm.
    knows(&c, "1.2.0.192.in-addr.arpa", &[], &["server.example.com", "away.example.com", "<b>", "none.example.com"]);
    knows(&c, "away.example.com", &["192.0.2.99"], &[]);
    knows(&c, "none.example.com", &[], &[]);
    let row = check(&mut c)[0].clone();
    let states: Vec<_> = row["ptr_records"].as_array().unwrap().iter().map(|r| r["state"].clone()).collect();
    assert_eq!(states, ["VALID", "FWD_MISMATCH", "MISSING_FWD", "MISSING_FWD"]);
    assert_eq!(row["state"], "PTR_MISMATCH");

    let names = |c: &mut Client| {
        let all = c.call("panelkeel_addresses", &[])["data"]["ip"].clone();
        all.as_array().unwrap().iter().map(|a| a["name"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(names(&mut c), [json!(null), json!(null)]);
    c.good("update_reverse_dns_cache", &[]);
    assert_eq!(names(&mut c), [json!("server.example.com"), json!(null)]);
    // Without an answer the old name stays, and the caller learns it.
    c.system(|s| s.server.now.lock().unwrap().looked.clear());
    assert!(c.bad("update_reverse_dns_cache", &[]).contains("192.0.2.1"));
    assert_eq!(names(&mut c), [json!("server.example.com"), json!(null)]);
    let row = check(&mut c)[0].clone();
    assert_eq!((&row["state"], row["error"].is_string()), (&json!("ERROR"), true));
}
