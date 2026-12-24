//! Domains, disk limits and changes to accounts, against the published shapes.

use panelkeel_admin::{domains, quota};
use panelkeel_proto::{Reply, quota::Op as Quota};
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    c.good("addpkg", &[("name", "gold"), ("maxaddon", "2"), ("maxpark", "2"), ("quota", "500")]);
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example")), ("plan", "gold")]);
    }
    c
}

#[test]
fn domains_match_the_documentation() {
    let mut c = client();
    let sub = [("domain", "shop.alice.example"), ("document_root", "public_html/shop"), ("use_canonical_name", "1")];
    assert_eq!(c.good("create_subdomain", &sub)["data"]["username"], "alice");
    c.bad("create_subdomain", &sub);
    c.bad("create_subdomain", &[("domain", "shop.carl.example"), ("document_root", "x")]);
    c.bad("create_subdomain", &[("domain", "x.alice.example")]);
    let park = |domain, site| [("domain", domain), ("username", "alice"), ("web_vhost_domain", site)];
    c.good("create_parked_domain_for_user", &park("alias.example", "alice.example"));
    c.good("create_parked_domain_for_user", &park("addon.example", "shop.alice.example"));
    c.bad("create_parked_domain_for_user", &park("x.example", "bob.example"));
    c.bad("create_parked_domain_for_user", &park("bob.example", "alice.example"));

    // Null without an IPv6 address, as documented in prose.
    c.accept("get_domain_info", ".ipv6: null");
    let rows = c.good("get_domain_info", &[])["data"]["domains"].clone();
    let short = |r: &Value| format!("{} {} {}", r["user"], r["domain_type"], r["domain"]).replace('"', "");
    let list: Vec<String> = rows.as_array().unwrap().iter().map(short).collect();
    assert_eq!(
        list,
        [
            "alice main alice.example",
            "alice addon addon.example",
            "alice parked alias.example",
            "alice sub shop.alice.example",
            "bob main bob.example",
        ]
    );
    assert_eq!((&rows[0]["php_version"], &rows[0]["ipv4_ssl"]), (&json!("ea-php83"), &json!("192.0.2.1")));
    assert_eq!(c.good("getdomainowner", &[("domain", "Addon.example")])["data"]["user"], "alice");
    let nobody = c.call("getdomainowner", &[("domain", "nobody.example")]);
    assert_eq!((&nobody["metadata"]["result"], &nobody["data"]["user"]), (&json!(1), &Value::Null));
    c.accept("domainuserdata", ".scriptalias: missing");
    let site = c.good("domainuserdata", &[("domain", "addon.example")])["data"]["userdata"].clone();
    assert_eq!((&site["servername"], &site["usecanonicalname"]), (&json!("shop.alice.example"), &json!("On")));
    assert_eq!(site["serveralias"], "addon.example www.addon.example www.shop.alice.example");
    c.bad("domainuserdata", &[("domain", "nobody.example")]);

    let root = |docroot| [("username", "alice"), ("docroot", docroot)];
    let answer = c.good("set_primary_domain_docroot", &root("public_html/shop"));
    assert_eq!(answer["data"]["documentroot"], "/home/alice/public_html/shop");
    c.bad("set_primary_domain_docroot", &root("public_html/missing"));
    c.bad("set_primary_domain_docroot", &root("/home/bob/public_html"));

    c.bad("delete_domain", &[("domain", "alice.example")]);
    c.bad("delete_domain", &[("domain", "shop.alice.example")]);
    for (domain, kind) in [("addon.example", "addon"), ("alias.example", "parked"), ("shop.alice.example", "sub")] {
        assert_eq!(
            c.good("delete_domain", &[("domain", domain)])["data"],
            json!({ "type": kind, "username": "alice" })
        );
    }
    c.assert_all_checked(domains::FUNCTIONS.iter().map(|(n, _)| *n));
}

#[test]
fn older_calls_reach_an_account_through_whm() {
    let mut c = client();
    let mut call = |more: &[(&str, &str)]| {
        let mut all = vec![("cpanel_jsonapi_user", "alice"), ("cpanel_jsonapi_module", "SubDomain")];
        all.extend(more);
        c.call("cpanel", &all)
    };
    let new = [("cpanel_jsonapi_func", "addsubdomain"), ("domain", "shop"), ("rootdomain", "alice.example")];
    let done = call(&new);
    assert_eq!(done["data"]["cpanelresult"]["event"]["result"], 1, "{done}");
    let list = call(&[("cpanel_jsonapi_func", "listsubdomains"), ("cpanel_jsonapi_apiversion", "2")]);
    assert_eq!(list["data"]["cpanelresult"]["data"][0]["domain"], "shop.alice.example");
    let unknown = call(&[("cpanel_jsonapi_func", "listsubdomains"), ("cpanel_jsonapi_apiversion", "1")]);
    assert_eq!(unknown["metadata"]["result"], 0);
}

fn limit(c: &Client, user: &str) -> Option<u64> {
    match c.op(panelkeel_proto::Op::Quota(Quota::Usage { account: user.into() })) {
        Reply::Quota(panelkeel_proto::quota::Reply::Usage { limit_mb, .. }) => limit_mb,
        other => panic!("{other:?}"),
    }
}

#[test]
fn disk_limits_and_settings_match_the_documentation() {
    let mut c = client();
    assert_eq!(c.good("quota_enabled", &[])["data"]["quota_enabled"], 1);
    c.good("editquota", &[("user", "alice"), ("quota", "700")]);
    assert_eq!(limit(&c, "alice"), Some(700));
    c.good("editquota", &[("user", "alice"), ("quota", "0")]);
    assert_eq!(limit(&c, "alice"), None);
    for quota in ["-1", "1.5", "much", ""] {
        c.bad("editquota", &[("user", "alice"), ("quota", quota)]);
    }
    c.bad("editquota", &[("user", "root"), ("quota", "1")]);

    let change = [
        ("user", "alice"),
        ("QUOTA", "300"),
        ("BWLIMIT", "1048577"),
        ("MAXSUB", "1"),
        ("MAXADDON", "0"),
        ("HASSHELL", "1"),
        ("contactemail", "new@alice.example"),
        ("domain", "alice.example"),
    ];
    let answer = c.good("modifyacct", &change);
    let user = &answer["data"]["cpuser"];
    assert_eq!(
        (&user["MAXSUB"], &user["MAXADDON"], &user["BWLIMIT"]),
        (&json!("1"), &json!("unlimited"), &json!("2097152"))
    );
    assert_eq!(
        (&user["DISK_BLOCK_LIMIT"], &answer["data"]["setshell"]),
        (&json!("307200"), &json!("/usr/libexec/panelkeel/jailshell"))
    );
    let row = c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0].clone();
    assert_eq!((&row["email"], &row["disklimit"]), (&json!("new@alice.example"), &json!(300)));

    c.good("massmodifyacct", &[("user", "alice"), ("MAXSUB", "2")]);

    // All or nothing: a setting that cannot be changed stops the others.
    let e = c.bad("modifyacct", &[("user", "alice"), ("QUOTA", "1"), ("newuser", "carl"), ("STYLE", "Glass")]);
    assert!(e.contains("STYLE"), "{e}");
    c.bad("modifyacct", &[("user", "alice"), ("QUOTA", "1"), ("domain", "not a domain")]);
    c.bad("modifyacct", &[("user", "alice"), ("QUOTA", "1"), ("newuser", "1alice")]);
    c.bad("modifyacct", &[("user", "alice"), ("newuser", "carl"), ("rename_database_objects", "maybe")]);
    c.bad("modifyacct", &[("user", "alice"), ("QUOTA", "1"), ("contactemail", "no address")]);
    c.bad("modifyacct", &[("user", "alice"), ("QUOTA", "1"), ("LOCALE", "a\nb")]);
    c.bad("modifyacct", &[("user", "alice"), ("shell", "/bin/evil")]);
    assert_eq!(limit(&c, "alice"), Some(300));

    // New names, together with a setting. “DNS” counts more than “domain”.
    let change = [
        ("user", "alice"),
        ("newuser", "carl"),
        ("domain", "ignored.example"),
        ("DNS", "carl.example"),
        ("rename_database_objects", "0"),
        ("QUOTA", "310"),
    ];
    let answer = c.good("modifyacct", &change);
    assert_eq!((&answer["data"]["user"], &answer["data"]["domain"]), (&json!("carl"), &json!("carl.example")));
    assert_eq!(answer["data"]["cpuser"]["USER"], "carl");
    assert!(answer["metadata"]["output"]["warnings"][0].as_str().unwrap().contains("/home/carl"));
    assert_eq!(limit(&c, "carl"), Some(310));
    c.bad("accountsummary", &[("user", "alice")]);
    c.good("modifyacct", &[("user", "carl"), ("newuser", "alice"), ("domain", "alice.example")]);
    c.good("changepackage", &[("user", "alice"), ("pkg", "gold")]);
    assert_eq!(limit(&c, "alice"), Some(500));
    c.assert_all_checked(quota::FUNCTIONS.iter().map(|(n, _)| *n));
}

#[test]
fn missing_support_for_disk_limits_is_told() {
    let mut c = client();
    c.system(|s| s.quota.problem = Some("of this test".into()));
    assert_eq!(c.good("quota_enabled", &[])["data"]["quota_enabled"], 0);
    let says = |a: &Value| a.to_string().contains("not enforced, because of this test");
    assert!(says(&c.good("editquota", &[("user", "alice"), ("quota", "700")])));
    assert!(says(&c.good("modifyacct", &[("user", "alice"), ("QUOTA", "300")])));
    assert!(says(&c.good("changepackage", &[("user", "alice"), ("pkg", "gold")])));
    assert!(says(&c.good("createacct", &[("username", "carl"), ("domain", "carl.example")])));
    c.system(|s| assert_eq!(s.quota.limits.len(), 2, "only from before"));
}
