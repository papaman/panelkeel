//! Accounts, packages, tokens and server information, against the published shapes.

use panelkeel_testing::Client;
use serde_json::Value;

/// The life of an account as a billing system drives it.
#[test]
fn account_lifecycle_matches_the_documentation() {
    let mut c = Client::new();
    c.good("version", &[]);
    c.good("applist", &[]);
    c.good("gethostname", &[]);
    c.good("systemloadavg", &[]);
    assert_eq!(c.good("myprivs", &[])["data"]["privileges"][0]["create-acct"], 1);

    c.good("addpkg", &[("name", "gold"), ("quota", "500"), ("maxsub", "0"), ("bwlimit", "0"), ("hasshell", "1")]);
    let packages = c.good("listpkgs", &[]);
    let gold = &packages["data"]["pkg"][1];
    assert_eq!((&gold["QUOTA"], &gold["MAXSUB"], &gold["BWLIMIT"]), (&500.into(), &0.into(), &"unlimited".into()));

    c.good("verify_new_username", &[("user", "alice")]);
    let made = c.good(
        "createacct",
        &[
            ("username", "Alice"),
            ("domain", "alice.example"),
            ("password", "correct-horse"),
            ("plan", "default"),
            ("dkim", "1"),
            ("cgi", "1"),
        ],
    );
    let raw = made["metadata"]["output"]["raw"].as_str().unwrap();
    assert!(raw.contains("Not applied by this version: cgi"), "{raw}");
    assert!(raw.contains("correct-horse"));
    c.bad("verify_new_username", &[("user", "alice")]);

    let summary = |c: &mut Client| c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0].clone();
    assert_eq!(summary(&mut c)["disklimit"], 10240);

    c.good("suspendacct", &[("user", "alice"), ("reason", "Overdue"), ("disallowun", "1")]);
    let s = summary(&mut c);
    assert_eq!((&s["suspended"], &s["suspendreason"], &s["is_locked"]), (&1.into(), &"Overdue".into(), &1.into()));
    c.good("listaccts", &[]);
    c.bad("suspendacct", &[("user", "alice")]);
    c.good("unsuspendacct", &[("user", "alice")]);
    assert_eq!(summary(&mut c)["suspended"], 0);

    c.good("passwd", &[("user", "alice"), ("password", "new-password")]);
    c.good("changepackage", &[("user", "alice"), ("pkg", "gold")]);
    assert_eq!(
        (&summary(&mut c)["disklimit"], &summary(&mut c)["shell"]),
        (&500.into(), &"/usr/libexec/panelkeel/jailshell".into())
    );
    c.bad("killpkg", &[("pkgname", "gold")]);
    c.good("removeacct", &[("username", "alice")]);
    c.bad("accountsummary", &[("user", "alice")]);
    c.good("killpkg", &[("pkgname", "gold")]);

    c.good(
        "api_token_create",
        &[("token_name", "billing"), ("acl-0", "list-accts"), ("whitelist_ip-0", "192.0.2.0/24")],
    );
    assert_eq!(c.good("api_token_list", &[])["data"]["tokens"]["billing"]["acls"]["list-accts"], 1);
    c.good("api_token_revoke", &[("token_name", "billing")]);

    c.assert_all_checked(panelkeel_admin::CORE.iter().map(|(n, _)| *n));
}

#[test]
fn searches_and_output_controls() {
    let mut c = Client::new();
    for (u, d) in [("bob", "bob.example"), ("amy", "amy.example"), ("cat", "shop.example")] {
        c.good("createacct", &[("username", u), ("domain", d)]);
    }
    let users = |v: Value| -> Vec<String> {
        v["data"]["acct"].as_array().unwrap().iter().map(|a| a["user"].as_str().unwrap().into()).collect()
    };
    assert_eq!(users(c.good("listaccts", &[("searchtype", "domain"), ("search", "^(amy|bob)")])), ["amy", "bob"]);
    assert_eq!(
        users(c.good("listaccts", &[("searchtype", "user"), ("search", "bo"), ("searchmethod", "exact")])).len(),
        0
    );
    c.bad("listaccts", &[("searchtype", "user"), ("search", "(")]);
    let sorted = [
        ("api.sort.enable", "1"),
        ("api.sort.a.field", "user"),
        ("api.sort.a.reverse", "1"),
        ("api.chunk.enable", "1"),
        ("api.chunk.size", "2"),
    ];
    assert_eq!(users(c.good("listaccts", &sorted)), ["cat", "bob"]);
    let some = c.call("listaccts", &[("want", "user,domain")]);
    assert_eq!(some["data"]["acct"][0].as_object().unwrap().len(), 2);
}

#[test]
fn unsupported_requests_say_so() {
    let mut c = Client::new();
    c.bad("createacct", &[("username", "bob"), ("domain", "bob.example"), ("owner", "nobody")]);
    c.bad("createacct", &[("username", "bob")]);
    c.bad("createacct", &[("username", "bob"), ("domain", "bob.example"), ("plan", "missing")]);
    assert!(c.bad("install_rpm_plugin", &[("name", "x")]).contains("not available"));
}
