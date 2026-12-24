//! DNS zones and records, against the published shapes.

use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    // The published shape leaves out the record's value, without which the
    // function has no use. We return the fields that dumpzone documents.
    for field in ["address", "exchange", "preference", "txtdata", "unencoded"] {
        c.accept("getzonerecord", &format!(".data.record[].{field}: not documented"));
    }
    c.good("update_nameservers_config", &[("nameserver", "ns1.host.example"), ("nameserver2", "ns2.host.example")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c
}

fn dump(c: &mut Client) -> Vec<Value> {
    c.good("dumpzone", &[("domain", "alice.example")])["data"]["zone"].as_array().unwrap().clone()
}

fn line(c: &mut Client, name: &str, kind: &str) -> (String, Value) {
    let found = dump(c).into_iter().find(|r| r["name"] == name && r["type"] == kind).unwrap();
    (found["Line"].to_string(), found)
}

#[test]
fn zones() {
    let mut c = client();
    c.good("adddns", &[("domain", "example.com"), ("ip", "192.168.0.20")]);
    c.good(
        "adddns",
        &[
            ("domain", "second.example"),
            ("ip", "192.168.0.20"),
            ("ipv6", "2001:0db8:0:0:1:0:0:1"),
            ("template", "simple"),
            ("trueowner", "alice"),
        ],
    );
    let zones = c.good("listzones", &[]);
    assert_eq!(zones["data"]["zone"][1], json!({"domain": "example.com", "zonefile": "example.com.db"}));
    c.bad("adddns", &[("domain", "example.com"), ("ip", "192.168.0.20")]);
    c.bad("adddns", &[("domain", "x.example"), ("ip", "192.168.0.20"), ("template", "mine")]);
    c.bad("adddns", &[("domain", "x.example"), ("ip", "192.168.0.20"), ("trueowner", "nobody")]);
    c.good("resetzone", &[("zone", "second.example.db"), ("user", "alice")]);
    c.bad("resetzone", &[("domain", "example.com"), ("user", "alice")]);
    c.bad("resetzone", &[]);
    c.good("killdns", &[("domain", "example.com")]);
    c.bad("killdns", &[("domain", "example.com")]);
    c.good("createacct", &[("username", "kept"), ("domain", "kept.example")]);
    c.good("removeacct", &[("username", "kept"), ("keepdns", "1")]);
    c.good("dumpzone", &[("domain", "kept.example")]);
    // Nobody has it now, so an account can take it over if the administrator says so.
    c.bad("createacct", &[("username", "next"), ("domain", "kept.example")]);
    c.good("createacct", &[("username", "next"), ("domain", "kept.example"), ("forcedns", "1")]);
    c.good("removeacct", &[("username", "next")]);
    c.good("removeacct", &[("username", "alice"), ("keepdns", "0")]);
    assert_eq!(c.good("listzones", &[])["data"]["zone"], json!([]));

    // The rest, so that one client has checked every function.
    c.good("get_nameserver_config", &[]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    records(&mut c);
    mass_edit(&mut c);
    c.assert_all_checked(panelkeel_admin::dns::FUNCTIONS.iter().map(|(n, _)| *n).filter(|n| !NEW.contains(n)));
}

fn records(c: &mut Client) {
    c.good(
        "addzonerecord",
        &[
            ("domain", "alice.example"),
            ("name", "hostname.alice.example."),
            ("class", "IN"),
            ("ttl", "86400"),
            ("type", "A"),
            ("address", "192.168.0.20"),
            ("line", "24"),
        ],
    );
    let (at, _) = line(c, "hostname.alice.example.", "A");
    let got = c.good("getzonerecord", &[("domain", "alice.example"), ("line", &at)]);
    assert_eq!(got["data"]["record"][0]["address"], "192.168.0.20");

    // Only what is given changes.
    c.good("editzonerecord", &[("domain", "alice.example"), ("line", &at), ("ttl", "60")]);
    let (same, record) = line(c, "hostname.alice.example.", "A");
    assert_eq!((&same, &record["ttl"], &record["address"]), (&at, &json!(60), &json!("192.168.0.20")));
    c.bad("editzonerecord", &[("domain", "alice.example"), ("line", &at)]);
    c.bad("editzonerecord", &[("domain", "alice.example"), ("line", "1"), ("ttl", "60")]);
    c.bad("editzonerecord", &[("domain", "alice.example"), ("line", &at), ("ttl", "60"), ("type", "MX")]);

    for (kind, fields) in [
        ("AAAA", vec![("address", "2001:1:42:1::2a")]),
        ("CAA", vec![("flag", "0"), ("tag", "issue"), ("value", "exampleca.com")]),
        ("CNAME", vec![("cname", "hostname.example.com")]),
        ("DS", vec![("keyname", "2642"), ("algorithm", "8"), ("digtype", "1"), ("digest", DIGEST)]),
        ("MX", vec![("exchange", "mail.example.com"), ("preference", "10")]),
        ("NS", vec![("nsdname", "ns1.example.com")]),
        ("PTR", vec![("ptrdname", "hostname.example.com."), ("zone", "alice.example")]),
        ("SRV", vec![("port", "389"), ("priority", "0"), ("target", "service.example.com"), ("weight", "2")]),
        ("TXT", vec![("txtdata", r#""v=spf1 a -all" "say \"hi\"""#)]),
    ] {
        let name = format!("new-{}", kind.to_ascii_lowercase());
        let mut p = vec![("domain", "alice.example"), ("name", &*name), ("type", kind), ("class", "IN")];
        p.extend(&fields);
        c.good("addzonerecord", &p);
        let (_, stored) = line(c, &format!("{name}.alice.example."), kind);
        for (k, v) in fields.iter().filter(|(k, _)| !["zone", "digest", "txtdata"].contains(k)) {
            let shown = stored[k].as_str().map_or_else(|| stored[k].to_string(), str::to_owned);
            assert_eq!(shown, *v, "{kind} {k}");
        }
        assert!(kind != "TXT" || stored["txtdata"] == "v=spf1 a -allsay \"hi\"");
        p.retain(|(k, _)| *k != fields[0].0);
        assert!(c.bad("addzonerecord", &p).contains("required"), "{kind}");
    }
    for bad in [("type", "LUA"), ("class", "CH"), ("flatten", "1"), ("name", "x\ny"), ("cname", "x\ny.example")] {
        let mut p = vec![("domain", "alice.example"), ("name", "z"), ("type", "CNAME"), ("cname", "o.example")];
        p.retain(|(k, _)| *k != bad.0);
        p.push(bad);
        c.bad("addzonerecord", &p);
    }

    let (at, soa) = line(c, "alice.example.", "SOA");
    assert_eq!((&soa["Lines"], &soa["mname"]), (&json!(6), &json!("ns1.host.example")));
    c.good("editzonerecord", &[("domain", "alice.example"), ("line", &at), ("ttl", "60"), ("retry", "77")]);
    let (_, new) = line(c, "alice.example.", "SOA");
    assert_eq!((&new["retry"], &new["expire"], &new["Lines"]), (&json!(77), &soa["expire"], &json!(6)));
    assert!(new["serial"].as_u64() > soa["serial"].as_u64());

    c.good(
        "savemxs",
        &[("domain", "alice.example"), ("name", "alice.example"), ("exchange", "mx.example.com"), ("preference", "20")],
    );
    let mx = c.good("listmxs", &[("domain", "alice.example")])["data"]["record"].clone();
    assert_eq!(mx.as_array().unwrap().iter().filter(|r| r["name"] == "alice.example.").count(), 2);

    let (at, _) = line(c, "new-txt.alice.example.", "TXT");
    let serial = new["serial"].to_string();
    c.bad("removezonerecord", &[("zone", "alice.example"), ("line", &at), ("serialnum", &serial)]);
    c.good("removezonerecord", &[("zone", "alice.example"), ("line", &at)]);
    assert!(!dump(c).iter().any(|r| r["name"] == "new-txt.alice.example."));
}

const DIGEST: &str = "2bb183af5f22588179a53b0a98631fad1a292118";

fn mass_edit(c: &mut Client) {
    let lines = c.good("parse_dns_zone", &[("zone", "alice.example")])["data"]["payload"].clone();
    assert_eq!(lines[1], json!({"line_index": 1, "type": "control", "text_b64": "JFRUTCAxNDQwMA=="}));
    assert_eq!((&lines[0]["type"], &lines[2]["record_type"]), (&json!("comment"), &json!("SOA")));
    let (at, _) = line(c, "whm.alice.example.", "A");
    let index = (at.parse::<u32>().unwrap() - 1).to_string();
    let serial = line(c, "alice.example.", "SOA").1["serial"].to_string();
    // The documentation's examples, with and without the quotes that its URL has.
    let edits = [
        ("zone", "alice.example"),
        ("serial", &*serial),
        ("add", r#"'{"dname":"example", "ttl":14400, "record_type":"A", "data":["11.22.33.44"]}'"#),
        ("add", r#"{"dname":"example", "ttl":"14400", "record_type":"TXT", "data":["string1", "string2"]}"#),
        ("remove", &*index),
    ];
    let new = c.good("mass_edit_dns_zone", &edits)["data"]["new_serial"].as_u64().unwrap();
    assert_eq!(new, serial.parse::<u64>().unwrap() + 1);
    assert!(c.bad("mass_edit_dns_zone", &edits).contains(&new.to_string()));
    let all = dump(c);
    assert!(!all.iter().any(|r| r["name"] == "whm.alice.example."));
    assert_eq!(all.iter().filter(|r| r["name"] == "example.alice.example.").count(), 2);
    for bad in ["{}", "[]", "x", r#"{"dname":"b","ttl":1,"record_type":"A","data":["192.0.2.1"],"line_index":3}"#] {
        c.bad("mass_edit_dns_zone", &[("zone", "alice.example"), ("serial", &new.to_string()), ("add", bad)]);
    }
}

#[test]
fn name_servers() {
    let mut c = client();
    assert_eq!(
        c.good("get_nameserver_config", &[])["data"]["nameservers"],
        json!(["ns1.host.example", "ns2.host.example"])
    );
    c.bad("update_nameservers_config", &[]);
    c.bad("update_nameservers_config", &[("nameserver3", "ns1.host.example")]);
    c.bad("update_nameservers_config", &[("nameserver3", "ns 3")]);
    c.good("createacct", &[("username", "host"), ("domain", "host.example")]);
    let made = c.good("createacct", &[("username", "carl"), ("domain", "carl.example")]);
    let data = &made["data"];
    assert_eq!((&data["nameserver"], &data["nameservera"]), (&json!("ns1.host.example"), &json!("192.0.2.1")));
    assert_eq!((&data["nameserverentry2"], &data["nameserver3"]), (&json!("ns2.host.example"), &json!("")));
}

#[test]
fn tools_of_the_administrator() {
    let mut c = client();
    c.good("adddns", &[("domain", "one.example"), ("ip", "192.0.2.9")]);
    let set = "panelkeel_set_zone_ttl";
    let before = dump(&mut c);
    c.good(set, &[("zone", "alice.example"), ("zone-1", "one.example"), ("ttl", "300")]);
    let after = dump(&mut c);
    let ttls = |all: &[Value]| all.iter().filter(|r| r["type"] != ":RAW" && r["type"] != "$TTL").count();
    assert_eq!(ttls(&before), ttls(&after));
    assert!(
        after
            .iter()
            .filter(|r| r["ttl"].is_number() || r["ttl"].is_string())
            .all(|r| r["ttl"].to_string().trim_matches('"') == "300")
    );
    for bad in ["0", "-1", "2147483648", "1h", ""] {
        c.bad(set, &[("zone", "alice.example"), ("ttl", bad)]);
    }
    c.bad(set, &[("ttl", "300")]);
    // One zone that is not there, and none is changed.
    c.bad(set, &[("zone", "alice.example"), ("zone-1", "nobody.example"), ("ttl", "600")]);
    assert_eq!(dump(&mut c), after);

    let all = c.good("panelkeel_name_server_report", &[])["data"]["name_servers"].clone();
    let shown = json!({ "name": "ns1.host.example", "address": "", "configured": 1, "zones": ["alice.example", "one.example"] });
    assert_eq!(all[0], shown);
    assert_eq!(c.good("panelkeel_clean_dns", &[])["data"], json!({ "repaired": [], "removed": [] }));
    c.assert_all_checked(TOOLS.iter().copied());
}

const TOOLS: &[&str] = &["panelkeel_clean_dns", "panelkeel_name_server_report", "panelkeel_set_zone_ttl"];

const NEW: &[&str] = &[
    "export_zone_files",
    "has_local_authority",
    "is_alias_available",
    "is_https_available",
    "is_svcb_available",
    "panelkeel_clean_dns",
    "panelkeel_dns_templates",
    "panelkeel_name_server_report",
    "panelkeel_remove_dns_template",
    "panelkeel_save_dns_template",
    "panelkeel_set_zone_ttl",
];

const SHOP: &str = "@ IN SOA %nameserver%. %rpemail%. (%serial% 1 2 3 4)\n@ IN NS %nameserver%.\nshop IN A %ip%\n";

#[test]
fn templates_and_facts() {
    let mut c = client();
    // The documentation shows null there, but its schema does not say so.
    c.accept("has_local_authority", "zone");
    c.accept("has_local_authority", "error: missing");
    let texts = c.good("export_zone_files", &[("zone", "alice.example")])["data"]["payload"].clone();
    assert_eq!(texts[0]["zone"], "alice.example");
    assert!(texts[0]["text_b64"].as_str().unwrap().len() > 100);
    c.bad("export_zone_files", &[("zone", "alice.example"), ("zone", "nobody.example")]);
    let rows = c.good("has_local_authority", &[("domain", "www.alice.example"), ("domain-1", "nobody.example")]);
    let rows = &rows["data"]["records"];
    assert_eq!((&rows[0]["local_authority"], &rows[0]["zone"]), (&json!(1), &json!("alice.example")));
    assert_eq!((&rows[1]["local_authority"], &rows[1]["zone"]), (&json!(0), &Value::Null));
    for f in ["is_alias_available", "is_https_available", "is_svcb_available"] {
        c.good(f, &[]);
    }

    let all = |c: &mut Client| c.good("panelkeel_dns_templates", &[])["data"]["templates"].clone();
    let names = |all: &Value| {
        all.as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(names(&all(&mut c)), ["simple", "standard", "standardvirtualftp"]);
    let ip = ("ip", "192.0.2.9");
    c.bad("adddns", &[("domain", "one.example"), ip, ("template", "shop")]);
    c.good("panelkeel_save_dns_template", &[("name", "shop"), ("text", SHOP)]);
    c.good("adddns", &[("domain", "one.example"), ip, ("template", "shop")]);
    let made = c.good("dumpzone", &[("domain", "one.example")])["data"]["zone"].to_string();
    assert!(made.contains("shop.one.example.") && made.contains("192.0.2.9"), "{made}");
    assert_eq!(all(&mut c)[3]["zones"], 1);
    c.bad("panelkeel_remove_dns_template", &[("name", "shop")]);
    c.good("killdns", &[("domain", "one.example")]);
    c.good("panelkeel_remove_dns_template", &[("name", "shop")]);
    c.bad("panelkeel_remove_dns_template", &[("name", "shop")]);
    for (name, text) in [
        ("shop", "x"),
        ("shop", "refused-by-the-server IN A 192.0.2.1\n"),
        ("../shop", SHOP),
        ("Shop", SHOP),
        ("", SHOP),
    ] {
        let text = if text.starts_with("refused") { format!("{SHOP}{text}") } else { text.into() };
        c.bad("panelkeel_save_dns_template", &[("name", name), ("text", &text)]);
    }

    // New accounts, resets and ours again.
    c.good("panelkeel_save_dns_template", &[("name", "standard"), ("text", SHOP)]);
    assert_eq!(all(&mut c)[1]["changed"], 1);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c.good("resetzone", &[("domain", "alice.example")]);
    let zone = |c: &mut Client, d: &str| {
        c.good("export_zone_files", &[("zone", d)])["data"]["payload"][0]["text_b64"].as_str().unwrap().len()
    };
    let small = zone(&mut c, "bob.example");
    c.good("panelkeel_remove_dns_template", &[("name", "standard")]);
    c.good("resetzone", &[("domain", "bob.example")]);
    assert!(zone(&mut c, "bob.example") > small + 100);
    c.assert_all_checked(NEW.iter().copied().filter(|n| !TOOLS.contains(n)));
}
