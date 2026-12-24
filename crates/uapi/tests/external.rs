//! Sign-in with other providers, for customers, against the published shapes.

use panelkeel_testing::Client;

#[test]
fn customers_see_and_remove_their_links() {
    let mut c = Client::new();
    // Documented as a number. Identifiers of providers can have letters.
    c.accept("ExternalAuthentication/get_authn_links", "subject_unique_identifier: ");
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    let name = |f: &str| format!("ExternalAuthentication/{f}");
    let any = name("has_external_auth_modules_configured");
    assert_eq!(c.uapi_good("alice", &any, &[]), 0);
    let google = [("provider_id", "google"), ("service_name", "cpaneld")];
    let secrets = ("configurations", r#"{"client_id":"us","client_secret":"hidden"}"#);
    c.good("set_provider_client_configurations", &[google[0], google[1], secrets]);
    c.good("enable_authentication_provider", &google);
    assert_eq!(c.uapi_good("alice", &any, &[]), 1);
    let modules = c.uapi_good("alice", &name("configured_modules"), &[]);
    assert_eq!(modules[0]["provider_name"], "google");
    assert!(!modules.to_string().contains("hidden"));
    let link =
        [("provider_id", "google"), ("subject_unique_identifier", "1234"), ("preferred_username", "a@x.example")];
    c.good("link_user_authn_provider", &[&[("username", "alice")], &link[..]].concat());
    let links = c.uapi_good("alice", &name("get_authn_links"), &[]);
    assert_eq!(links[0]["subject_unique_identifier"], "1234");
    assert_eq!(c.uapi_good("bob", &name("get_authn_links"), &[]).as_array().unwrap().len(), 0);
    let remove = [("provider", "google"), ("subject_unique_identifier", "1234")];
    c.uapi_bad("bob", &name("remove_authn_link"), &remove);
    c.uapi_good("alice", &name("remove_authn_link"), &remove);
    c.uapi_bad("alice", &name("remove_authn_link"), &remove);
}
