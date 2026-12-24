//! Settings of the web server for all websites.

use panelkeel_admin::webserver::OWN;
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn setting(c: &mut Client, name: &str) -> Value {
    let all = c.good("panelkeel_web_server", &[])["data"]["settings"].clone();
    all.as_array().unwrap().iter().find(|s| s["name"] == name).unwrap()["value"].clone()
}

#[test]
fn settings_of_the_web_server() {
    let mut c = Client::new();
    c.good("panelkeel_set_web_server", &[("KeepAlive", "Off"), ("MaxRequestWorkers", "400")]);
    assert_eq!((setting(&mut c, "KeepAlive"), setting(&mut c, "MaxRequestWorkers")), (json!("Off"), json!("400")));
    c.good("panelkeel_set_web_server", &[("KeepAlive", "")]);
    assert_eq!((setting(&mut c, "KeepAlive"), setting(&mut c, "MaxRequestWorkers")), (json!(""), json!("400")));
    c.bad("panelkeel_set_web_server", &[("KeepAlive", "maybe")]);
    c.bad("panelkeel_set_web_server", &[]);

    c.good("panelkeel_set_index_names", &[("name-1", "home.php"), ("name-2", "index.html")]);
    c.good("panelkeel_set_log_rotation", &[("every", "day"), ("keep", "14"), ("megabytes", "0")]);
    let now = c.good("panelkeel_web_server", &[])["data"].clone();
    assert_eq!(now["index"], json!(["home.php", "index.html"]));
    assert_eq!(now["rotation"], json!({ "every": "day", "keep": 14, "megabytes": 0 }));
    c.bad("panelkeel_set_log_rotation", &[("every", "hour"), ("keep", "14")]);
    c.bad("panelkeel_set_index_names", &[]);

    c.good("panelkeel_set_web_server_text", &[("place", "pre_main"), ("text", "Timeout 20")]);
    assert_eq!(c.good("panelkeel_web_server_texts", &[])["data"]["pre_main"], "Timeout 20\n");
    c.good("panelkeel_set_web_server_text", &[("place", "pre_main"), ("text", "")]);
    c.bad("panelkeel_set_web_server_text", &[("place", "elsewhere"), ("text", "x")]);
    c.bad("panelkeel_set_web_server_text", &[("place", "pre_main")]);
}

#[test]
fn only_administrators() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("password", "long-enough-1")]);
    c.good("setupreseller", &[("user", "alice"), ("makeowner", "0")]);
    c.sign_in("alice", "long-enough-1");
    let all = [
        ("KeepAlive", "Off"),
        ("name", "x.html"),
        ("every", "day"),
        ("keep", "3"),
        ("place", "pre_main"),
        ("text", "x"),
    ];
    for (name, _) in OWN {
        let answer = c.call(name, &all).to_string();
        assert!(answer.contains("privilege"), "{name}: {answer}");
    }
}
