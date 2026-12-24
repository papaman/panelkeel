//! Versions and settings of PHP, and traffic, against the published shapes.

use panelkeel_admin::{php, stats};
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c.broker.0.keep_php_default();
    // Both parts are documented in one object, although only one applies.
    c.accept("php_get_vhost_versions", ".phpversion_source[].domain: missing");
    c.accept("php_get_vhost_versions", ".phpversion_source[].system_default: missing");
    c
}

fn site(answer: &Value, domain: &str) -> Value {
    let all = answer["data"]["versions"].as_array().unwrap();
    all.iter().find(|r| r["vhost"] == domain).unwrap().clone()
}

/// The pools and the site of the account, as the services would read them.
fn published(c: &Client, user: &str) -> panelkeel_broker::sites::Site {
    let mut found = None;
    c.system(|s| found = s.sites.get(user).cloned());
    found.unwrap()
}

#[test]
fn php_matches_the_documentation() {
    let mut c = client();
    let versions = c.good("php_get_installed_versions", &[]);
    assert_eq!(versions["data"]["versions"], json!(["ea-php81", "ea-php83"]));
    assert_eq!(c.good("php_get_system_default_version", &[])["data"]["version"], "ea-php83");
    let all = c.good("php_get_vhost_versions", &[]);
    assert_eq!(site(&all, "alice.example")["phpversion_source"], json!([{ "system_default": 1 }]));

    let parms = [("version", "ea-php81"), ("vhost-1", "alice.example"), ("php_fpm", "1")];
    c.good("php_set_vhost_versions", &[&parms[..], &[("php_fpm_pool_parms", r#"{"pm_max_children":"7"}"#)]].concat());
    let all = c.good("php_get_vhost_versions", &[]);
    let row = site(&all, "alice.example");
    assert_eq!(
        (&row["version"], &row["phpversion_source"]),
        (&json!("ea-php81"), &json!([{ "domain": "alice.example" }]))
    );
    assert_eq!(row["php_fpm_pool_parms"]["pm_max_children"], 7);
    assert_eq!(
        c.good("php_get_vhosts_by_version", &[("version", "ea-php81")])["data"]["vhosts"],
        json!(["alice.example"])
    );
    assert_eq!(
        c.good("php_get_vhosts_by_version", &[("version", "inherit")])["data"]["vhosts"],
        json!(["bob.example"])
    );
    c.bad("php_set_vhost_versions", &[("version", "ea-php99"), ("vhost", "alice.example")]);
    c.bad("php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "nobody.example")]);
    c.bad("php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "alice.example"), ("php_fpm", "0")]);
    c.bad("php_set_vhost_versions", &[&parms[..], &[("php_fpm_pool_parms", r#"{"user":"root"}"#)]].concat());

    let both = [("domain", "alice.example"), ("system_default", "1")];
    let impacted = c.good("php_get_impacted_domains", &both);
    assert_eq!(impacted["data"]["domains"], json!(["alice.example", "bob.example"]));
    c.bad("php_get_impacted_domains", &[("system_default", "0")]);
    c.good("php_set_system_default_version", &[("version", "ea-php81")]);
    assert_eq!(site(&c.good("php_get_vhost_versions", &[]), "bob.example")["version"], "ea-php81");
    // 8.1 had its last day at the end of 2025.
    assert_eq!(c.good("eol_php_sites", &[])["data"]["eol_php_sites"], 2);
    c.good("php_set_system_default_version", &[("version", "inherit")]);
    assert_eq!(c.good("php_get_system_default_version", &[])["data"]["version"], "ea-php83");

    assert_eq!(c.good("get_fpm_count_and_utilization", &[])["data"]["total_domains"], 2);
    assert_eq!(c.good("php_get_default_accounts_to_fpm", &[])["data"]["default_accounts_to_fpm"], 1);
    c.good("php_set_default_accounts_to_fpm", &[("default_accounts_to_fpm", "1")]);
    c.bad("php_set_default_accounts_to_fpm", &[("default_accounts_to_fpm", "0")]);
    c.good("php_get_old_fpm_flag", &[]);

    let v = ("version", "ea-php83");
    assert!(c.good("php_ini_get_content", &[v])["data"]["content"].as_str().unwrap().contains("memory_limit = 256M"));
    c.good("php_ini_set_directives", &[v, ("directive-1", "memory_limit:64M"), ("directive-2", "display_errors=1")]);
    let text = c.good("php_ini_get_content", &[v])["data"]["content"].clone();
    assert_eq!(text, "[PHP]\nmemory_limit = 64M\ndisplay_errors = On\n");
    let all = c.good("php_ini_get_directives", &[v])["data"]["directives"].clone();
    let value = |n: &str| all.as_array().unwrap().iter().find(|d| d["key"] == n).unwrap()["value"].clone();
    assert_eq!(
        (value("memory_limit"), value("display_errors"), value("enable_dl")),
        (json!("64M"), json!("On"), json!("On"))
    );
    c.bad("php_ini_set_directives", &[v, ("directive", "open_basedir:/")]);
    c.bad("php_ini_set_directives", &[v, ("directive", "memory_limit:64M\nx=1")]);
    c.bad("php_ini_set_directives", &[("version", "inherit"), ("directive", "memory_limit:64M")]);
    c.good("php_ini_set_content", &[v, ("content", "[PHP]\nmemory_limit = 32M\n")]);

    let config = r#"[{"base_flag_name":"error_reporting","trinary_admin_value":1,"value":"E_ALL & ~E_NOTICE"},
        {"base_flag_name":"pm_max_children","trinary_admin_value":0,"value":"3"}]"#;
    let set = [("domain", "bob.example"), ("config", config)];
    c.good("php_fpm_config_set", &[&set[..], &[("validate_only", "true")]].concat());
    assert_eq!(c.good("php_fpm_config_get", &[("domain", "bob.example")])["data"]["config"][0]["value"], "5");
    c.good("php_fpm_config_set", &set);
    let config = c.good("php_fpm_config_get", &[("domain", "bob.example")])["data"]["config"].clone();
    assert_eq!(config[0]["value"], "3");
    let row = json!({ "base_flag_name": "error_reporting", "trinary_admin_value": 1, "value": "E_ALL & ~E_NOTICE" });
    assert_eq!(config[3], row);
    assert_eq!(published(&c, "bob").websites[0].web.pool.max_children, Some(3));
    for name in ["open_basedir", "sendmail_path", "auto_prepend_file", "doc_root", "error_log", "extension"] {
        let config = format!(r#"[{{"base_flag_name":"{name}","trinary_admin_value":2,"value":"/"}}]"#);
        c.bad("php_fpm_config_set", &[("config", &config)]);
    }
    let config = r#"[{"base_flag_name":"pm_max_children","trinary_admin_value":0,"value":"100000"}]"#;
    c.bad("php_fpm_config_set", &[("config", config)]);
    let all = c.good("php_get_handlers", &[])["data"]["version_handlers"].clone();
    assert_eq!(all[1]["current_handler"], "none");
    assert_eq!(
        c.good("php_get_handlers", &[("version", "ea-php81")])["data"]["version_handlers"].as_array().unwrap().len(),
        1
    );
    c.good("php_set_handler", &[("version", "ea-php83"), ("handler", "none")]);
    c.bad("php_set_handler", &[("version", "ea-php83"), ("handler", "dso")]);
    c.bad("php_set_handler", &[("version", "ea-php99"), ("handler", "none")]);
    c.good("php_set_old_fpm_flag", &[]);
    c.bad("php_set_session_save_path", &[("path", "/tmp")]);
    assert_eq!(c.good("convert_all_domains_to_fpm", &[])["data"]["build_id"], 0);
    assert_eq!(c.good("is_conversion_in_progress", &[])["data"]["inProgress"], 0);

    // This one is always refused here.
    let working = php::FUNCTIONS.iter().map(|(n, _)| *n).filter(|n| *n != "php_set_session_save_path");
    c.assert_all_checked(working);
}

#[test]
fn a_refused_change_is_taken_back() {
    let mut c = client();
    c.system(|s| s.fail_sites = true);
    c.bad("php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "alice.example")]);
    c.bad("php_set_system_default_version", &[("version", "ea-php81")]);
    c.system(|s| s.fail_sites = false);
    let all = c.good("php_get_vhost_versions", &[]);
    assert_eq!(site(&all, "alice.example")["version"], "ea-php83");
}

#[test]
fn traffic_matches_the_documentation() {
    let mut c = client();
    let now = chrono::Local::now().format("%d/%b/%Y:%H:%M:%S %z");
    let line = format!("203.0.113.9 - - [{now}] \"GET / HTTP/1.1\" 200 2097152 \"-\" \"Mozilla\"\n");
    c.system(|s| s.stats.logs = [("alice.example".to_owned(), line)].into());
    c.broker.0.count_visits();
    let all = c.good("showbw", &[("search", "^alice$"), ("searchtype", "user")])["data"].clone();
    assert_eq!((&all["totalused"], all["acct"].as_array().unwrap().len()), (&json!(2 << 20), 1));
    assert_eq!(all["acct"][0]["bwusage"], json!([{ "domain": "alice.example", "usage": 2 << 20, "deleted": 0 }]));
    assert_eq!(c.good("showbw", &[("year", "2001"), ("month", "2")])["data"]["totalused"], 0);
    c.bad("showbw", &[("month", "13")]);

    let limit = |mb| [("user", "alice"), ("bwlimit", mb)];
    let row = c.good("limitbw", &limit("1"))["data"]["bwlimits"][0].clone();
    assert_eq!((&row["human_bwlimit"], &row["human_bwused"]), (&json!("1 MB"), &json!("2 MB")));
    assert!(published(&c, "alice").over_limit);
    // A change of version while the websites are stopped does not start them.
    c.good("php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "alice.example")]);
    assert!(published(&c, "alice").over_limit);
    c.good("limitbw", &limit("unlimited"));
    assert!(!published(&c, "alice").over_limit);
    c.bad("limitbw", &[("user", "nobody"), ("bwlimit", "5")]);
    c.bad("limitbw", &limit("many"));
    // Documented in the text: null for the default.
    c.accept("list_accounts_retention", ".retention_days: null");
    let kept = c.good("list_accounts_retention", &[])["data"].clone();
    assert_eq!(
        kept["accounts"][0],
        json!({ "user": "alice", "domain": "alice.example", "retention_days": null, "using_default": true })
    );
    c.uapi_good("alice", "LogManager/set_settings", &[("retention_days", "9")]);
    assert_eq!(c.good("list_accounts_retention", &[])["data"]["accounts"][0]["retention_days"], 9);

    c.assert_all_checked(stats::FUNCTIONS.iter().map(|(n, _)| *n));
}
