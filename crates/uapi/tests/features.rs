//! What an account may use, and a reseller's accounts, against the published shapes.

use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn every_function_matches_the_documentation() {
    let mut c = Client::new();
    c.good("create_featurelist", &[("featurelist", "small")]);
    c.good("addpkg", &[("name", "tiny"), ("featurelist", "small")]);
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("reseller", "1")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example"), ("plan", "tiny"), ("owner", "alice")]);

    c.uapi_good("alice", "Features/get_feature_metadata", &[]);
    c.uapi_good("alice", "Features/has_feature", &[("name", "mysql")]);
    // The status is the answer: no, and no such feature.
    let no = c.uapi("bob", "Features/has_feature", &[("name", "mysql")]);
    assert_eq!((&no["status"], &no["errors"]), (&json!(0), &json!(null)));
    assert!(no["messages"][0].as_str().unwrap().contains("mysql"));
    let unknown = c.uapi("bob", "Features/has_feature", &[("name", "nothing")]);
    assert_eq!((&unknown["status"], &unknown["messages"]), (&json!(null), &json!(null)));

    assert_eq!(c.uapi_good("alice", "Features/list_features", &[])["mysql"], 1);
    assert_eq!(c.uapi_good("bob", "Features/list_features", &[])["mysql"], 0);
    let like = |c: &mut Client, user: &str, pattern: &str, regex: &str| {
        c.uapi_good(user, "Features/list_features_like", &[("pattern", pattern), ("is_regex", regex)])
    };
    assert_eq!(like(&mut c, "alice", "^spam", "1"), json!(["spamassassin", "spambox"]));
    assert_eq!(like(&mut c, "alice", "^spam", "0"), json!([]));
    assert_eq!(like(&mut c, "bob", "spam", "0"), json!([]));
    c.uapi_bad("alice", "Features/list_features_like", &[("pattern", "("), ("is_regex", "1")]);
    let any = c.uapi_good("alice", "Features/has_features_like", &[("pattern", "spam")]);
    assert_eq!(any["has_matching_features"], 1);

    assert_eq!(
        c.uapi_good("alice", "Resellers/list_accounts", &[]),
        json!([
            { "user": "alice", "domain": "alice.example", "select": "1" },
            { "user": "bob", "domain": "bob.example", "select": "" },
        ])
    );
    c.uapi_bad("bob", "Resellers/list_accounts", &[]);
    let all = panelkeel_uapi::features::FEATURES.iter().map(|(n, _)| format!("Features/{n}"));
    let all: Vec<_> = all.chain(["Resellers/list_accounts".to_owned()]).collect();
    c.assert_all_checked(all.iter().map(String::as_str));
}
