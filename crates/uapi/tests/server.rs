//! What an account sees of the server, against the published shapes.

use panelkeel_testing::Client;

#[test]
fn server_information_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let function = "ServerInformation/get_information";
    let status = |all: &serde_json::Value, name: &str| {
        all.as_array().unwrap().iter().find(|r| r["name"] == name).map(|r| r["status"].as_i64().unwrap())
    };
    let all = c.uapi_good("alice", function, &[]);
    assert_eq!((status(&all, "httpd"), status(&all, "named")), (Some(1), None));
    assert_eq!(status(&all, "Disk /dev/vda1 (/)"), Some(1));
    c.system(|s| {
        s.server.now.lock().unwrap().units.iter_mut().for_each(|u| u.state = "failed".into());
    });
    assert_eq!(status(&c.uapi_good("alice", function, &[]), "httpd"), Some(0));
}
