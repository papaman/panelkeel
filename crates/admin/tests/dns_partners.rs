//! Servers that copy zones from each other, against the shapes and against a partner that lies.

use panelkeel_testing::Client;
use serde_json::{Value, json};

fn list(names: &[&str]) -> String {
    let rows = names.iter().enumerate().map(|(i, n)| format!("a{i}.zones\t60\tPTR\t{n}.\n"));
    rows.fold("; x\n@\t60\tSOA\tinvalid. invalid. 1 60 60 60 0\nversion\t60\tTXT\t\"2\"\n".into(), |a, b| a + &b)
}

fn copies(c: &mut Client, id: &str) -> Value {
    c.good("panelkeel_check_dns_partners", &[]);
    c.good("panelkeel_dns_partner_zones", &[("id", id)])["data"].clone()
}

#[test]
fn partners() {
    let mut c = Client::new();
    for field in ["nsec_error: missing", "error: missing"] {
        c.accept("enable_dnssec_for_domains", field);
        c.accept("set_nsec3_for_domains", field);
    }
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("adddns", &[("domain", "provider.example"), ("ip", "192.0.2.1")]);
    let first = c.good("panelkeel_add_dns_partner", &[("name", "One"), ("address", "192.0.2.51")])["data"].clone();
    let (id, key) = (first["id"].as_str().unwrap().to_owned(), first["key"].as_str().unwrap().to_owned());
    assert!(key.starts_with(&format!("pk-{id}-")) && key.len() == 56, "{key}");
    let ours = |c: &Client, at: usize| {
        let mut found = None;
        c.system(|s| found = Some(s.dns.links[at].clone()));
        found.unwrap()
    };
    let link = ours(&c, 0);
    let (name, text) = link.catalog.unwrap();
    assert_eq!((name, link.server.as_str()), (format!("a.{id}.panelkeel.invalid"), "192.0.2.51:53"));
    assert!(text.contains("PTR alice.example.") && text.contains("PTR provider.example."), "{text}");
    assert_eq!(link.copies, [format!("b.{id}.panelkeel.invalid")]);
    assert_eq!(c.good("panelkeel_dns_partners", &[])["data"]["partners"][0]["news"], 0);

    // Its list brings what nobody here has, and nothing else.
    let theirs = format!("b.{id}.panelkeel.invalid");
    let bad = [
        "alice.example",
        "www.alice.example",
        "ALICE.example",
        "provider.example",
        "x.provider.example",
        "example",
        "co.uk",
        "a_b.example",
        "bad\\032name.example",
        "../x.example",
        "x\"; };.example",
        "b.panelkeel.invalid.",
    ];
    let mut names = vec!["good.example", "two.good.example", "other.example"];
    names.extend(bad);
    c.system(|s| drop(s.dns.catalogs.insert(theirs.clone(), list(&names))));
    let now = copies(&mut c, &id);
    assert_eq!(now["zones"], json!(["good.example", "other.example", "two.good.example"]), "{now}");
    assert!(now["refused"].as_array().unwrap().len() >= bad.len() - 2, "{now}");
    assert_eq!(ours(&c, 0).copies.len(), 4);
    // Copies are not ours: nobody sees, changes, signs or passes them on.
    assert!(!c.good("listzones", &[])["data"].to_string().contains("good.example"));
    for f in ["parse_dns_zone", "dumpzone", "killdns", "resetzone"] {
        c.bad(f, &[(if f == "parse_dns_zone" { "zone" } else { "domain" }, "good.example")]);
    }
    c.bad("enable_dnssec_for_domains", &[("domain", "good.example")]);
    assert!(!ours(&c, 0).catalog.unwrap().1.contains("good.example"));
    // And nobody here can take their names.
    for name in ["good.example", "x.good.example", "a.two.good.example", "b.0.panelkeel.invalid"] {
        c.bad("createacct", &[("username", "eve"), ("domain", name)]);
        c.bad("adddns", &[("domain", name), ("ip", "192.0.2.1")]);
    }

    // A second partner cannot take the zones of the first.
    let made = format!("pk-0123abcd-{}", "A".repeat(44));
    let second = [("name", "Two"), ("address", "2001:db8::5"), ("port", "5353"), ("key", made.as_str())];
    let two = c.good("panelkeel_add_dns_partner", &second)["data"].clone();
    assert_eq!(two, json!({ "id": "0123abcd", "key": "" }), "a key that the other side made is not repeated");
    let mut link = None;
    c.system(|s| link = s.dns.links.iter().find(|l| l.key == "pk-0123abcd").cloned());
    let link = link.unwrap();
    assert_eq!((link.server.as_str(), link.copies[0].as_str()), ("[2001:db8::5]:5353", "a.0123abcd.panelkeel.invalid"));
    let both = list(&["good.example", "mine.example"]);
    c.system(|s| drop(s.dns.catalogs.insert("a.0123abcd.panelkeel.invalid".into(), both)));
    assert_eq!(copies(&mut c, "0123abcd")["zones"], json!(["mine.example"]));

    // A list of another version, or none, changes nothing. An empty one does.
    let odd = list(&["new.example"]).replace("\"2\"", "\"3\"");
    c.system(|s| drop(s.dns.catalogs.insert(theirs.clone(), odd)));
    assert_eq!(copies(&mut c, &id)["zones"].as_array().unwrap().len(), 3);
    c.system(|s| drop(s.dns.catalogs.remove(&theirs)));
    assert_eq!(copies(&mut c, &id)["zones"].as_array().unwrap().len(), 3);
    c.system(|s| drop(s.dns.catalogs.insert(theirs.clone(), list(&["other.example"]))));
    assert_eq!(copies(&mut c, &id)["zones"], json!(["other.example"]));
    assert_eq!(copies(&mut c, "0123abcd")["zones"], json!(["good.example", "mine.example"]));
    c.good("createacct", &[("username", "carl"), ("domain", "free.example")]);

    let row = |id: &str, all: &Value| {
        all["data"]["partners"].as_array().unwrap().iter().find(|p| p["id"] == id).unwrap().clone()
    };
    let all = c.good("panelkeel_dns_partners", &[]);
    assert_eq!((&row("0123abcd", &all)["zones"], &row(&id, &all)["refused"]), (&json!(2), &json!(0)));
    assert!(!all.to_string().contains(&"A".repeat(44)) && !all.to_string().contains(&key[12..]), "no keys in the list");
    assert_eq!(c.good("cluster_member_has_trust_with", &[("host", "192.0.2.51")])["data"]["has_trust"], 1);
    assert_eq!(c.good("cluster_member_has_trust_with", &[("host", "192.0.2.99")])["data"]["has_trust"], 0);

    // One direction only.
    c.good("panelkeel_change_dns_partner", &[("id", &id), ("receives", "0"), ("sends", "0"), ("name", "Uno")]);
    let all = c.good("panelkeel_dns_partners", &[]);
    assert_eq!((&row(&id, &all)["zones"], &row(&id, &all)["name"]), (&json!(0), &json!("Uno")));
    assert_eq!(c.good("cluster_member_has_trust_with", &[("host", "192.0.2.51")])["data"]["has_trust"], 0);

    for wrong in [
        [("name", "x"), ("address", "host.example")],
        [("name", "x"), ("address", "0.0.0.0")],
        [("name", "x"), ("address", "192.0.2.51")],
        [("name", " "), ("address", "192.0.2.52")],
        [("name", "a\nb"), ("address", "192.0.2.52")],
    ] {
        c.bad("panelkeel_add_dns_partner", &wrong);
    }
    let extra = |k: &'static str, v: String| {
        move |c: &mut Client| c.bad("panelkeel_add_dns_partner", &[("name", "x"), ("address", "192.0.2.53"), (k, &v)])
    };
    extra("port", "0".into())(&mut c);
    extra("port", "70000".into())(&mut c);
    for k in [
        made.clone(),
        "pk-1".into(),
        format!("pk-01234567-{}'", "A".repeat(43)),
        format!("pk-0123456G-{}", "A".repeat(44)),
    ] {
        extra("key", k)(&mut c);
    }

    // Narrow answers cannot be copied, whichever comes first.
    let narrow = [
        ("domain", "alice.example"),
        ("nsec3_iterations", "0"),
        ("nsec3_narrow", "1"),
        ("nsec3_opt_out", "0"),
        ("nsec3_salt", "-"),
    ];
    c.good("enable_dnssec_for_domains", &[("domain", "alice.example")]);
    c.bad("set_nsec3_for_domains", &narrow);
    for id in [id.as_str(), "0123abcd"] {
        c.good("panelkeel_remove_dns_partner", &[("id", id)]);
        c.bad("panelkeel_remove_dns_partner", &[("id", id)]);
        c.bad("panelkeel_dns_partner_zones", &[("id", id)]);
        c.bad("panelkeel_change_dns_partner", &[("id", id)]);
    }
    c.system(|s| assert!(s.dns.links.is_empty()));
    c.good("set_nsec3_for_domains", &narrow);
    assert!(c.bad("panelkeel_add_dns_partner", &[("name", "x"), ("address", "192.0.2.53")]).contains("alice.example"));
    c.good("panelkeel_add_dns_partner", &[("name", "x"), ("address", "192.0.2.53"), ("sends", "0")]);
    c.good("createacct", &[("username", "gail"), ("domain", "good.example")]);

    assert_eq!(c.good("set_nameserver", &[("nameserver", "PowerDNS")])["data"]["nameserver"], "powerdns");
    c.bad("set_nameserver", &[("nameserver", "BIND")]);
    c.bad("set_nameserver", &[("nameserver", "Disabled")]);
    c.assert_all_checked(panelkeel_admin::dns_partners::FUNCTIONS.iter().map(|(n, _)| *n));
}
