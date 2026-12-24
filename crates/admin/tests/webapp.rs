//! Web applications of all accounts, against the published shapes.

use panelkeel_testing::Client;
use serde_json::{Value, json};

const HEALTH: &str = "WebApp/set_health_settings";
const VERSIONS: &str = "WebApp/set_runtime_versions";

fn client() -> Client {
    let mut c = Client::new();
    // In the prose they are null while nothing measures them. `usage` too.
    for at in ["cpu: ", "memory_mb", "memory_peak_bytes", "oom_kills", "overage", "usage", "health_state: null"] {
        c.accept("WebApp/list", at);
    }
    // Present “only when there were any”.
    for f in ["WebApp/list", "WebApp/flapping_apps"] {
        c.accept(f, ".metadata.output: missing");
    }
    // Names are only unique within an account.
    c.accept("WebApp/flapping_apps", ".user");
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let zip = [("name", "shop"), ("source_type", "zip"), ("source", "shop.zip")];
    c.uapi("alice", "WebApp/stage", &zip);
    c
}

#[test]
fn versions() {
    let mut c = client();
    let v = c.good("WebApp/get_runtime_versions", &[]);
    assert_eq!(
        (&v["metadata"]["command"], &v["metadata"]["namespace"]),
        (&json!("get_runtime_versions"), &json!("WebApp"))
    );
    let node = &v["data"]["nodejs"];
    assert_eq!((&node["default_tag"], &node["configured_default_tag"]), (&json!("22"), &json!("")));
    let on = ("runtime", "nodejs");
    c.bad(VERSIONS, &[("runtime", "ruby"), ("default", "20")]);
    c.bad(VERSIONS, &[on]);
    c.bad(VERSIONS, &[on, ("default", "19")]);
    c.bad(VERSIONS, &[on, ("disallowed", "20"), ("disallowed-1", "22")]);
    c.bad(VERSIONS, &[on, ("default", "20"), ("disallowed", "20")]);
    let v = c.good(VERSIONS, &[on, ("disallowed", "22")]);
    assert_eq!(
        (&v["data"]["nodejs"]["default_tag"], &v["data"]["nodejs"]["tags"]["22"]["allowed"]),
        (&json!("20"), &json!(0))
    );
    // An application keeps its version, and another cannot get it.
    c.uapi_good("alice", "WebApp/get_available", &[]);
    assert_eq!(c.uapi("alice", "WebApp/list", &[])["data"][0]["runtime_tag"], "22");
    c.uapi("alice", "WebApp/deploy", &[("name", "shop")]);
    let all = c.good("WebApp/list", &[]);
    assert_eq!(all["data"]["accounts"][0]["apps"][0]["tag_status"], "disallowed");
    assert_eq!(all["data"]["totals"]["flagged_apps"], 1);
    let v = c.good(VERSIONS, &[on, ("disallowed", ""), ("default", "20")]);
    assert_eq!(
        (&v["data"]["nodejs"]["default_tag"], &v["data"]["nodejs"]["tags"]["22"]["allowed"]),
        (&json!("20"), &json!(1))
    );
}

#[test]
fn health() {
    let mut c = client();
    let s = c.good("WebApp/get_health_settings", &[]);
    assert_eq!((&s["data"]["auto_recovery"], &s["data"]["notify_target"]), (&json!(0), &json!("root")));
    c.bad(HEALTH, &[]);
    for wrong in [
        ("cooldown", "59"),
        ("daily_cap", "0"),
        ("sweep_interval", "299"),
        ("notify_target", "nobody"),
        ("cooldown", "x"),
    ] {
        c.bad(HEALTH, &[wrong]);
    }
    let s = c.good(HEALTH, &[("auto_recovery", "1"), ("notify_target", "a@b.example"), ("sweep_interval", "300")]);
    assert_eq!((&s["data"]["auto_recovery"], &s["data"]["notify_target"]), (&json!(1), &json!("a@b.example")));
    assert_eq!(c.good(HEALTH, &[("notify_target", "")])["data"]["notify_target"], "root");
}

#[test]
fn applications_of_all_accounts() {
    let mut c = client();
    assert_eq!(c.good("WebApp/list", &[])["data"]["accounts"], json!([]), "not deployed yet");
    c.uapi("alice", "WebApp/deploy", &[("name", "shop")]);
    c.uapi("alice", "WebApp/list", &[]);
    let all = c.good("WebApp/list", &[("user", "alice")]);
    let account = &all["data"]["accounts"][0];
    assert_eq!((&account["user"], &account["limits"]), (&json!("alice"), &json!({ "max_apps": 10 })));
    assert_eq!((&account["apps"][0]["state"], &account["apps"][0]["running_tag"]), (&json!("unchecked"), &json!("22")));
    c.bad("WebApp/list", &[("user", "nobody")]);

    let none = c.good("WebApp/flapping_apps", &[]);
    assert_eq!(none["data"], json!({ "apps": [], "days": 7 }));
    // Its program ends again and again. Automatic starts are off, so the checks only write it down.
    c.system(|s| {
        use panelkeel_proto::{apps::AppStatus, webapps::Report};
        let died = Report { status: AppStatus::Failed("x".into()), answered: true, exit: Some(1), ..Report::default() };
        *s.apps.0.program.lock().unwrap() = Some(died);
    });
    c.broker.0.check_web_apps();
    c.broker.0.check_web_apps();
    let all = c.good("WebApp/flapping_apps", &[("days", "1"), ("limit", "5")]);
    let app = &all["data"]["apps"][0];
    assert_eq!((&app["incidents"], &app["restarts_recommended"]), (&json!(2), &json!(2)));
    assert_eq!((&app["causes"], &app["truncated"]), (&json!({ "dead": 2 }), &json!(0)));
    let state: Value = c.good("WebApp/list", &[])["data"]["accounts"][0]["apps_by_state"].clone();
    assert_eq!(state, json!({ "recovering": 1 }));
    c.bad("WebApp/flapping_apps", &[("days", "91")]);
    c.bad("WebApp/flapping_apps", &[("limit", "0")]);
    c.assert_all_checked(["WebApp/list", "WebApp/flapping_apps"]);
}

#[test]
fn automatic_starts_have_a_limit() {
    let mut c = client();
    c.uapi("alice", "WebApp/deploy", &[("name", "shop")]);
    c.uapi("alice", "WebApp/list", &[]);
    c.system(|s| {
        use panelkeel_proto::{apps::AppStatus, webapps::Report};
        let died = Report { status: AppStatus::Failed("x".into()), answered: true, exit: Some(1), ..Report::default() };
        *s.apps.0.program.lock().unwrap() = Some(died);
    });
    let starts = |c: &Client| {
        let mut found = std::collections::BTreeSet::new();
        c.system(|s| {
            for a in s.apps.0.asked.lock().unwrap().iter() {
                if let panelkeel_proto::apps::Ask::Apps(all) = a {
                    found.extend(all.iter().map(|s| s.generation));
                }
            }
        });
        found.len()
    };
    let before = starts(&c);
    c.broker.0.check_web_apps();
    assert_eq!(starts(&c), before, "it is off until the administrator turns it on");
    c.good(HEALTH, &[("auto_recovery", "1")]);
    c.broker.0.check_web_apps();
    c.broker.0.check_web_apps();
    assert_eq!(starts(&c), before + 1, "not again within the pause");
}
