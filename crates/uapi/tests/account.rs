//! What an account sees of its enhancements and of its package's extensions, against the published shapes.

use panelkeel_proto::accounts::Extension;
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn an_account_knows_its_enhancements_and_extensions() {
    let mut c = Client::new();
    c.system(|s| drop(s.accounts.extensions.insert("shop".into(), Extension::default())));
    c.good("addpkg", &[("name", "gold"), ("_PACKAGE_EXTENSIONS", "shop")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("plan", "gold")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c.good("create_account_enhancement", &[("name", "Fast 5000"), ("id", "fast")]);
    c.good("assign_account_enhancement", &[("account", "alice"), ("name", "Fast 5000")]);
    let has = |c: &mut Client, user| c.uapi_good(user, "AccountEnhancements/has_enhancement", &[("id", "fast")]);
    assert_eq!((has(&mut c, "alice"), has(&mut c, "bob")), (json!(1), json!(0)));
    c.uapi_bad("alice", "AccountEnhancements/has_enhancement", &[]);
    // Documented as lists of letters, which cannot be meant: the examples are texts.
    c.accept("AccountEnhancements/list", "[]");
    let all = c.uapi_good("alice", "AccountEnhancements/list", &[]);
    assert_eq!(all, json!([{ "id": "fast", "name": "Fast 5000" }]));
    let user = c.uapi("alice", "Variables/get_user_information", &[]);
    assert_eq!(user["data"]["package_extensions"], json!(["shop"]));
}
