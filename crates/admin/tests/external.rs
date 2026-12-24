//! Sign-in with other providers, against the published shapes.

use panelkeel_proto::Secret;
use panelkeel_testing::Client;
use serde_json::json;

const ACME: (&str, &str) = ("provider_id", "acme");
const DOOR: (&str, &str) = ("service_name", "cpaneld");

#[test]
fn providers_and_links() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let own = |c: &mut Client| c.own("panelkeel_authentication_providers", &[])["providers"].clone();
    let add = [ACME, ("name", "Acme"), ("issuer", "https://id.example/")];
    c.own("panelkeel_add_authentication_provider", &add);
    c.bad("panelkeel_add_authentication_provider", &add);

    let all = c.good("get_available_authentication_providers", &[])["data"]["providers"].clone();
    let acme = all.as_array().unwrap().iter().find(|p| p["id"] == "acme").unwrap();
    assert_eq!((&acme["configured"], &acme["whostmgr_enabled"]), (&json!(0), &json!(0)));
    assert!(acme["webmaild_link"].as_str().unwrap().ends_with(":2096/openid_connect/acme"));

    assert!(c.bad("enable_authentication_provider", &[ACME, DOOR]).contains("client"));
    for wrong in ["[]", "x", "{}", r#"{"client_id":"a"}"#, r#"{"client_id":"a","client_secret":5}"#] {
        c.bad("set_provider_client_configurations", &[ACME, DOOR, ("configurations", wrong)]);
    }
    let odd = r#"{"client_id":"us","client_secret":"hidden","scope":"all"}"#;
    let why = c.bad("set_provider_client_configurations", &[ACME, DOOR, ("configurations", odd)]);
    assert!(why.contains("scope") && !why.contains("hidden"));
    let secrets = ("configurations", r#"{"client_id":"us","client_secret":"hidden"}"#);
    c.bad("set_provider_client_configurations", &[ACME, ("service_name", "ftpd"), secrets]);
    c.good("set_provider_client_configurations", &[ACME, DOOR, secrets]);
    let set = c.good("get_provider_client_configurations", &[ACME, DOOR])["data"]["client_configurations"].clone();
    assert_eq!((&set["client_id"], &set["client_secret"]), (&json!("us"), &json!("hidden")));
    assert_eq!(set["redirect_uris"].as_array().unwrap().len(), 3);
    let fields = c.good("get_provider_configuration_fields", &[ACME, DOOR])["data"]["configuration_fields"].clone();
    assert_eq!((&fields[0]["field_id"], &fields[1]["value"]), (&json!("client_id"), &json!("hidden")));
    // The screen's list says that it is set, not what it is.
    assert!(!own(&mut c).to_string().contains("hidden"));

    let look = ("configurations", r##"{"color":"#102030","label":"Acme people","textcolor":"ffffff"}"##);
    c.good("set_provider_display_configurations", &[ACME, DOOR, look]);
    for wrong in ["{}", r#"{"link":"https://evil.example"}"#, r#"{"color":"red"}"#] {
        c.bad("set_provider_display_configurations", &[ACME, DOOR, ("configurations", wrong)]);
    }
    let shown = c.good("get_provider_display_configurations", &[ACME])["data"]["configurations"].clone();
    assert_eq!((&shown[0]["label"], &shown[0]["color"]), (&json!("Acme people"), &json!("102030")));
    assert_ne!(shown[1]["label"], "Acme people");
    c.good("enable_authentication_provider", &[ACME, DOOR]);

    let link = |who| [("username", who), ACME, ("subject_unique_identifier", "x-42"), ("preferred_username", "Ann")];
    c.good("link_user_authn_provider", &link("alice"));
    c.bad("link_user_authn_provider", &link("nobody"));
    let links = c.good("get_users_authn_linked_accounts", &[])["data"]["username_linked_accounts"].clone();
    assert_eq!((&links[0]["username"], &links[0]["subject_unique_identifier"]), (&json!("alice"), &json!("x-42")));
    c.good("unlink_user_authn_provider", &link("alice")[..3]);
    c.bad("unlink_user_authn_provider", &link("alice")[..3]);

    c.system(|s| {
        s.server.now.lock().unwrap().web = Some(Box::new(|_| Ok((200, Secret("{}".into())))));
    });
    let failing = c.good("disable_failing_authentication_providers", &[])["data"]["payload"].clone();
    assert_eq!(
        (&failing[0]["provider_namespace"], &failing[0]["disabled_services"][0]),
        (&json!("acme"), &json!("cpaneld"))
    );
    c.good("enable_authentication_provider", &[ACME, DOOR]);
    c.system(|s| {
        s.server.now.lock().unwrap().web = Some(Box::new(|_| Err("it does not answer".into())));
    });
    let silent = c.good("disable_failing_authentication_providers", &[])["data"]["payload"].clone();
    assert_eq!(silent[0]["failures_to_disable"][0]["service_name"], "cpaneld");
    c.good("disable_authentication_provider", &[ACME, DOOR]);
    c.own("panelkeel_remove_authentication_provider", &[ACME]);
    c.bad("panelkeel_remove_authentication_provider", &[ACME]);
    assert_eq!(own(&mut c).as_array().unwrap().len(), 1);
    c.assert_all_checked(panelkeel_admin::external::FUNCTIONS.iter().map(|(n, _)| *n));
}
