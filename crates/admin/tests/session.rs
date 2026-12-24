//! Single sign-on and UAPI through API 1, against the published shapes.

use panelkeel_api::Params;
use panelkeel_proto::Auth;
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c
}

#[test]
fn create_user_session_matches_the_documentation() {
    let mut c = client();
    let answer = c.good("create_user_session", &[("user", "alice"), ("service", "cpaneld")]);
    let data = &answer["data"];
    let (token, session) = (data["cp_security_token"].as_str().unwrap(), data["session"].as_str().unwrap());
    assert!(panelkeel_proto::session::is_security_token(token.strip_prefix('/').unwrap()));
    assert!(session.starts_with("alice:"));
    assert_eq!(data["service"], "cpaneld");
    assert_eq!(data["url"], format!("https://server.example.com:2083{token}/login/?session={session}"));

    let answer = c.good(
        "create_user_session",
        &[
            ("user", "alice"),
            ("service", "cpaneld"),
            ("preferred_domain", "alice.example"),
            ("cp_security_token", "cpsess1234567890"),
            ("app", "Email_Accounts"),
            ("locale", "fr"),
        ],
    );
    let url = answer["data"]["url"].as_str().unwrap();
    assert!(url.starts_with("https://alice.example:2083/cpsess1234567890/login/?session=alice:"), "{url}");
    assert!(url.ends_with("&app=Email_Accounts&locale=fr"), "{url}");
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("Without effect in this version: app, locale"));
    let v6 = c
        .good("create_user_session", &[("user", "alice"), ("service", "cpaneld"), ("preferred_domain", "2001:db8::1")]);
    assert!(v6["data"]["url"].as_str().unwrap().starts_with("https://[2001:db8::1]:2083/"));
    let mail =
        c.good("create_user_session", &[("user", "alice"), ("service", "webmaild"), ("preferred_domain", "h.example")]);
    assert!(mail["data"]["url"].as_str().unwrap().starts_with("https://h.example:2096/cpsess"), "{mail}");

    for bad in [
        &[("user", "alice"), ("service", "whostmgrd")][..],
        &[("user", "info@alice.example"), ("service", "webmaild")],
        &[("user", "info@alice.example"), ("service", "cpaneld")],
        &[("user", "alice"), ("service", "x")],
        &[("user", "alice")],
        &[("user", "bob"), ("service", "cpaneld")],
        &[("user", "root"), ("service", "cpaneld")],
        &[("user", "alice"), ("service", "cpaneld"), ("cp_security_token", "cpsess1")],
        &[("user", "alice"), ("service", "cpaneld"), ("preferred_domain", "evil.example/x")],
        &[("user", "alice"), ("service", "cpaneld"), ("preferred_domain", "a@evil.example")],
        &[("user", "alice"), ("service", "cpaneld"), ("preferred_domain", "evil.example:443")],
        &[("user", "alice"), ("service", "cpaneld"), ("app", "a&session=b")],
    ] {
        c.bad("create_user_session", bad);
    }
    c.good("suspendacct", &[("user", "alice")]);
    c.bad("create_user_session", &[("user", "alice"), ("service", "cpaneld")]);
}

#[test]
fn uapi_through_whm() {
    let mut c = client();
    // The parameters of the inner function are not listed with the outer one, so `call`.
    let made = c.call(
        "uapi_cpanel",
        &[
            ("cpanel.user", "alice"),
            ("cpanel.module", "Tokens"),
            ("cpanel.function", "create_full_access"),
            ("name", "one"),
        ],
    );
    assert_eq!((&made["metadata"]["result"], &made["data"]["uapi"]["status"]), (&json!(1), &json!(1)));
    // Documented as lists, and as null in the examples of UAPI itself.
    for at in [".uapi.errors", ".uapi.messages", ".uapi.warnings"] {
        c.accept("uapi_cpanel", at);
    }
    let call = [("cpanel.user", "alice"), ("cpanel.module", "Tokens"), ("cpanel.function", "list")];
    assert_eq!(c.good("uapi_cpanel", &call)["data"]["uapi"]["data"][0]["name"], "one");

    let old = [
        ("cpanel_jsonapi_user", "alice"),
        ("cpanel_jsonapi_module", "DomainInfo"),
        ("cpanel_jsonapi_func", "list_domains"),
    ];
    let mut new = old.to_vec();
    new.push(("cpanel_jsonapi_apiversion", "3"));
    let answer = c.good("cpanel", &new);
    assert_eq!(answer["data"]["result"]["data"]["main_domain"], "alice.example");
    assert_eq!((&answer["data"]["apiversion"], &answer["data"]["module"]), (&json!(3), &json!("DomainInfo")));
    // The default is the older API 2, which does not have this function.
    assert_eq!(c.call("cpanel", &old)["data"]["cpanelresult"]["event"]["result"], 0);

    c.bad("uapi_cpanel", &[("cpanel.user", "bob"), ("cpanel.module", "Tokens"), ("cpanel.function", "list")]);
    let unknown = [("cpanel.user", "alice"), ("cpanel.module", "Tokens"), ("cpanel.function", "nothing")];
    assert_eq!(c.call("uapi_cpanel", &unknown)["data"]["uapi"]["status"], 0);

    c.good("create_user_session", &[("user", "alice"), ("service", "cpaneld")]);
    c.assert_all_checked(panelkeel_admin::session::FUNCTIONS.iter().map(|(n, _)| *n));
}

#[test]
fn uapi_through_whm_needs_the_privilege() {
    let mut c = client();
    let mut with = |acl: &str, function: &str| -> Value {
        let made = c.good("api_token_create", &[("token_name", acl), ("acl", acl)]);
        let token = made["data"]["token"].as_str().unwrap().to_owned();
        let auth = || Auth::Token { user: "root".into(), token: token.clone(), ip: "192.0.2.7".parse().unwrap() };
        let pairs = [("cpanel.user", "alice"), ("cpanel.module", "Tokens"), ("cpanel.function", function)];
        let params = Params::new(pairs.map(|(k, v)| (k.to_owned(), v.to_owned())));
        let answer = match panelkeel_admin::dispatch("uapi_cpanel", &params, &auth, &c.broker) {
            panelkeel_admin::Response::Answer(a) => a,
            panelkeel_admin::Response::AccessDenied => panic!("denied"),
        };
        c.good("api_token_revoke", &[("token_name", acl)]);
        answer
    };
    assert_eq!(with("cpanel-api", "list")["metadata"]["result"], 1);
    for function in ["list", "nothing"] {
        let refused = with("list-accts", function);
        assert_eq!(refused["metadata"]["result"], 0);
        assert!(refused["metadata"]["reason"].as_str().unwrap().contains("cpanel-api"));
    }
}
