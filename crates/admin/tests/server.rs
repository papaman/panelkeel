//! Services, health, name and addresses of the server, against the published shapes.

use panelkeel_admin::server::{FUNCTIONS, OWN};
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn row<'a>(all: &'a Value, key: &str, name: &str) -> &'a Value {
    all.as_array().unwrap().iter().find(|r| r[key] == name).unwrap_or_else(|| panic!("no {name} in {all}"))
}

#[test]
fn server_functions_match_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);

    // Documented in the text: `running` is missing for a service that is not monitored.
    c.accept("servicestatus", ".running: missing");
    let all = c.good("servicestatus", &[])["data"]["service"].clone();
    assert_eq!(row(&all, "name", "httpd")["running"], 1);
    assert_eq!(row(&all, "name", "named")["installed"], 0);
    assert_eq!(c.good("servicestatus", &[("service", "exim")])["data"]["service"].as_array().unwrap().len(), 1);
    c.bad("servicestatus", &[("service", "nothing")]);
    c.good("configureservice", &[("service", "exim"), ("monitored", "0")]);
    let one = c.good("servicestatus", &[("service", "exim")])["data"]["service"][0].clone();
    assert!(one["monitored"] == 0 && one.get("running").is_none());
    c.bad("configureservice", &[("service", "exim")]);
    c.bad("configureservice", &[("service", "exim"), ("enabled", "1"), ("exim-altportnum", "26")]);
    let all = c.good("enable_monitor_all_enabled_services", &[])["data"]["services"].clone();
    assert_eq!(row(&all, "service", "exim")["monitored"], 1);
    let done = c.good("restartservice", &[("service", "httpd")])["data"].clone();
    assert!(done["output"].as_str().unwrap().contains("restarted"));
    assert_eq!(c.good("restartservice", &[("service", "httpd"), ("queue_task", "1")])["data"]["output"], "");
    c.bad("restartservice", &[("service", "named")]);

    let disks = c.good("getdiskusage", &[])["data"]["partition"].clone();
    assert_eq!((&disks[0]["disk"], &disks[0]["percentage"]), (&json!("vda1"), &json!(22)));
    // Documented as null when there is no limit.
    for at in [".blocks_limit", ".inodes_limit"] {
        c.accept("get_disk_usage", at);
    }
    assert_eq!(c.good("get_disk_usage", &[])["data"]["accounts"][0]["blocks_used"], 14 * 1024);
    c.bad("get_disk_usage", &[("cache_mode", "off")]);

    // Documented: each reason is only there if it applies.
    c.accept("system_needs_reboot", ".details.");
    assert_eq!(c.good("system_needs_reboot", &[])["needs_reboot"], 0);
    c.system(|s| {
        let mut now = s.server.now.lock().unwrap();
        now.needs_reboot.kernel = Some(("6.8.0-1".into(), "6.8.0-2".into()));
        now.needs_reboot.packages = vec![("libc6".into(), "2.39".into())];
    });
    let answer = c.good("system_needs_reboot", &[]);
    assert_eq!((&answer["needs_reboot"], &answer["details"]["updates"]["libc6"]), (&json!(1), &json!("2.39")));

    // The pretended machine only writes it down, a moment later.
    c.good("reboot", &[("force", "0")]);
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut asked = 0;
        c.system(|s| asked = s.server.now.lock().unwrap().reboots.len());
        if asked == 1 {
            break;
        }
    }
    c.system(|s| assert_eq!(s.server.now.lock().unwrap().reboots, [false]));

    c.good("sethostname", &[("hostname", "panel.example.net")]);
    assert_eq!(c.good("gethostname", &[])["data"]["hostname"], "panel.example.net");
    c.bad("sethostname", &[("hostname", "example.net")]);
    c.good("setresolvers", &[("nameserver1", "192.0.2.60"), ("nameserver2", "192.0.2.61")]);
    c.bad("setresolvers", &[("nameserver1", "192.0.2.60")]);
    c.bad("setresolvers", &[("nameserver1", "192.0.2.60"), ("nameserver2", "ns.example.com")]);
}

#[test]
fn addresses_match_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let all = c.good("listips", &[])["data"]["ip"].clone();
    let main = row(&all, "ip", "192.0.2.1");
    assert_eq!(
        (&main["mainaddr"], &main["netmask"], &main["network"]),
        (&json!(1), &json!("255.255.255.0"), &json!("192.0.2.0"))
    );
    assert_eq!(c.good("listipv6s", &[])["data"]["ip"], json!([{ "ip": "2001:db8::5" }]));

    let range = [("ips", "192.0.2.16/29"), ("netmask", "255.255.255.0"), ("excludes", "192.0.2.17,192.0.2.18")];
    let added = c.good("addips", &range)["metadata"]["output"]["messages"].clone();
    assert_eq!(added.as_array().unwrap().len(), 4, "{added}");
    for bad in [
        [("ips", "192.0.2.0/23"), ("netmask", "255.255.255.0")],
        [("ips", "192.0.2.30"), ("netmask", "255.0.255.0")],
        [("ips", "2001:db8::7"), ("netmask", "255.255.255.0")],
    ] {
        c.bad("addips", &bad);
    }
    c.good("setsiteip", &[("domain", "alice.example"), ("ip", "192.0.2.19")]);
    let all = c.good("listips", &[])["data"]["ip"].clone();
    let new = row(&all, "ip", "192.0.2.19");
    assert_eq!((&new["dedicated"], &new["used"], &new["removable"]), (&json!(1), &json!(1), &json!(0)));
    c.bad("delip", &[("ip", "192.0.2.19")]);
    c.good("setsiteip", &[("user", "alice"), ("ip", "192.0.2.1")]);
    c.bad("setsiteip", &[("domain", "other.example"), ("ip", "192.0.2.1")]);
    c.bad("setsiteip", &[("ip", "192.0.2.1")]);
    c.good("delip", &[("ip", "192.0.2.19")]);

    assert_eq!(c.good("get_shared_ip", &[])["data"]["ip"], "192.0.2.1");
    c.good("nat_set_public_ip", &[("local_ip", "192.0.2.20"), ("public_ip", "198.51.100.20")]);
    assert_eq!(c.good("get_public_ip", &[("ip", "192.0.2.20")])["data"]["public_ip"], "198.51.100.20");
    c.bad("get_public_ip", &[("ip", "203.0.113.1")]);
    // Named by its private address, saved with the public one.
    c.good("setsiteip", &[("user", "alice"), ("ip", "192.0.2.20")]);
    assert_eq!(c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0]["ip"], "198.51.100.20");

    c.good("update_contact_email", &[("contact_email", "admin@example.net")]);
    c.bad("update_contact_email", &[("contact_email", "nobody")]);
    let all = c.good("get_all_contact_importances", &[])["data"]["importances"].clone();
    assert_eq!(row(&all, "app", "wwwacct")["name"], "Disabled");
    c.good("set_application_contact_importance", &[("app", "chkservd"), ("importance", "Low")]);
    let one = [("app", "chkservd"), ("event", "OOM")];
    c.good("set_application_contact_event_importance", &[one[0], one[1], ("importance", "Medium")]);
    assert_eq!(c.good("get_application_contact_event_importance", &one)["data"]["importance"], 2);
    assert_eq!(c.good("get_application_contact_importance", &one[..1])["data"]["name"], "Medium");
    c.bad("set_application_contact_importance", &[("app", "chkservd"), ("importance", "1")]);
    c.bad("get_application_contact_importance", &[("app", "other")]);
}

/// Each test starts with a new server, so this one looks at the lists of both.
#[test]
fn every_function_is_tested() {
    let code = include_str!("server.rs");
    for (name, _) in FUNCTIONS {
        assert!(code.contains(&format!("good(\"{name}\"")), "no check for {name}");
    }
    for (name, _) in OWN {
        assert!(name.starts_with("panelkeel_") && code.contains(&format!("own(\"{name}\"")), "no check for {name}");
    }
}

#[test]
fn our_own_functions_say_what_the_screens_need() {
    let mut c = Client::new();
    let mut own = |name: &str, params: &[(&str, &str)]| {
        let answer = c.call(name, params);
        (answer["metadata"]["result"] == 1, answer["data"].clone())
    };
    let (_, all) = own("panelkeel_services", &[]);
    let imap = row(&all["service"], "name", "imap");
    assert_eq!((&imap["shares_with"], &imap["fixed"]), (&json!(["lmtp", "pop"]), &json!(0)));
    let (_, health) = own("panelkeel_health", &[]);
    assert!(health["health"]["memory"]["total"].as_u64() > Some(0) && health["health"]["processes"].is_array());
    let (_, all) = own("panelkeel_addresses", &[]);
    assert_eq!(all["ip"].as_array().unwrap().len(), 2);
    assert!(own("panelkeel_set_time_zone", &[("zone", "Europe/Athens")]).0);
    assert!(!own("panelkeel_set_time_zone", &[("zone", "../../etc/passwd")]).0);
    assert_eq!(own("panelkeel_server_identity", &[]).1["identity"]["zone"], "Europe/Athens");
    assert!(!own("panelkeel_send_test_message", &[]).0);
    assert!(own("panelkeel_set_debug_log", &[("enabled", "1")]).0);
    let (_, log) = own("panelkeel_log", &[("last", "5")]);
    assert_eq!((&log["debug"], &log["entries"]), (&json!(1), &json!([])));
    let (_, all) = own("panelkeel_settings", &[]);
    let disk = row(&all["settings"], "key", "system_diskusage_warn_percent");
    assert_eq!((&disk["type"], &disk["value"]), (&json!("decimal"), &json!("82.55")));
}
