//! Links to other programs and connected applications, against the published shapes.

use panelkeel_proto::{Op, resellers};
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn links_groups_and_applications() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let alice = ("user", "alice");
    let app = ("app", "billing");
    c.good("create_integration_group", &[alice, ("group_id", "money"), ("label", "Money"), ("order", "2")]);
    c.bad("create_integration_group", &[alice, ("group_id", "money"), ("label", "Money"), ("order", "first")]);
    let link = [
        alice,
        app,
        ("implements", "billing"),
        ("label", "Your bills"),
        ("subscriber_unique_id", "7"),
        ("token", "hidden"),
        ("group_id", "money"),
    ];
    assert!(c.bad("create_integration_link", &link).contains("autologin_token_url"));
    let url = ("url", "https://billing.example/");
    c.good("create_integration_link", &[&link[..], &[url]].concat());
    assert_eq!(c.good("list_integration_links", &[alice])["data"]["links"], json!([{ "app": "billing" }]));
    assert_eq!(c.good("list_integration_groups", &[alice])["data"]["links"], json!([{ "group": "money" }]));
    let shown = c.good("get_integration_link_user_config", &[alice, app]);
    assert_eq!(shown["data"]["userconfig"]["url"], url.1);
    assert!(!shown.to_string().contains("hidden"));
    c.good("update_integration_link_token", &[alice, app, ("token", "new")]);
    c.bad("update_integration_link_token", &[alice, ("app", "other"), ("token", "new")]);
    c.good("remove_integration_group", &[alice, ("group_id", "money")]);
    c.good("remove_integration_link", &[alice, app]);
    c.bad("remove_integration_link", &[alice, app]);

    let shop = ("name", "shop");
    let kept = r#"{"token_name":"shop","private_key":"p","public_key":"q","jwt":{"alg":"ES256"},"more":[1]}"#;
    c.good("api_token_create", &[("token_name", "shop"), ("acl-1", "list-accts")]);
    c.good("save_connected_application", &[shop, ("data", kept)]);
    c.bad("save_connected_application", &[shop, ("data", "[1]")]);
    c.bad("save_connected_application", &[shop]);
    // “any more” is not in the list, but the text lets an application save what it wants.
    c.accept("fetch_connected_application", ".more: ");
    c.accept("list_connected_applications", ".more: ");
    let all = c.good("fetch_connected_application", &[shop])["data"]["data"].clone();
    assert_eq!((&all["jwt"]["alg"], &all["more"][0]), (&json!("ES256"), &json!(1)));
    assert_eq!(all["privileges_granted"], json!(["list-accts"]));
    assert_eq!(c.good("list_connected_applications", &[])["data"]["list"][0]["name"], "shop");
    // Everybody has their own.
    c.good("setupreseller", &[alice, ("makeowner", "0")]);
    c.good("passwd", &[alice, ("password", "a-long-password-1")]);
    let acls = ["connected-applications".to_owned()].into();
    c.op(Op::Resellers(resellers::Op::SetPrivileges { user: "alice".into(), acls }));
    c.sign_in("alice", "a-long-password-1");
    assert_eq!(c.good("list_connected_applications", &[])["data"]["list"], json!([]));
    c.bad("fetch_connected_application", &[shop]);
    c.bad("list_integration_links", &[alice]);
    c.as_root();
    c.good("remove_connected_application", &[shop]);
    c.bad("remove_connected_application", &[shop]);
    c.assert_all_checked(panelkeel_admin::integration::FUNCTIONS.iter().map(|(n, _)| *n));
}
