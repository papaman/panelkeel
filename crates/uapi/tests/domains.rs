//! Domains and disk usage of one account, against the published shapes.

use panelkeel_testing::{Client, check};
use panelkeel_uapi::{domains, quota};
use serde_json::json;

fn client() -> Client {
    let mut c = Client::new();
    let package = [("name", "gold"), ("maxsub", "5"), ("maxaddon", "2"), ("maxpark", "2"), ("quota", "500")];
    c.good("addpkg", &package);
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example")), ("plan", "gold")]);
    }
    // Only in answers to calls that ask for it, as documented.
    for f in ["SubDomain/listsubdomains", "AddonDomain/listaddondomains", "Park/listparkeddomains"] {
        for field in [".can_https_redirect: missing", ".is_https_redirecting: missing"] {
            c.accept(f, field);
        }
    }
    c
}

const HTTPS: (&str, &str) = ("return_https_redirect_status", "1");

#[test]
fn domains_match_the_documentation() {
    let mut c = client();
    let sub = [("domain", "shop"), ("rootdomain", "alice.example"), ("canoff", "0"), ("dir", "/public_html/shop")];
    c.uapi_good("alice", "SubDomain/addsubdomain", &sub);
    c.uapi_bad("alice", "SubDomain/addsubdomain", &sub);
    c.uapi_bad("alice", "SubDomain/addsubdomain", &[("domain", "x"), ("rootdomain", "bob.example")]);
    let dots = [("domain", "a.b"), ("rootdomain", "alice.example"), ("disallowdot", "1")];
    c.uapi_good("alice", "SubDomain/addsubdomain", &dots);
    let rows = c.uapi_good("alice", "SubDomain/listsubdomains", &[HTTPS]);
    let shop = &rows[1];
    assert_eq!(rows[0]["domain"], "ab.alice.example");
    assert_eq!((&shop["domainkey"], &shop["subdomain"]), (&json!("shop_alice.example"), &json!("shop")));
    assert_eq!((&shop["reldir"], &shop["can_https_redirect"]), (&json!("home:public_html/shop"), &json!(0)));
    assert_eq!(c.uapi_good("alice", "SubDomain/listsubdomains", &[("regex", "^SHOP")]).as_array().unwrap().len(), 1);
    c.uapi_bad("alice", "SubDomain/listsubdomains", &[("regex", "(")]);
    // Documented: new folders are inside public_html, unless the server's settings say otherwise.
    let moved = [("domain", "shop.alice.example"), ("docroot", "/shop")];
    assert_eq!(c.uapi_good("alice", "SubDomain/changedocroot", &moved)["documentroot"], "/home/alice/public_html/shop");
    c.uapi_bad("alice", "SubDomain/changedocroot", &[("domain", "alice.example"), ("docroot", "/shop")]);
    c.uapi_bad("alice", "SubDomain/changedocroot", &[("domain", "shop.alice.example"), ("docroot", "../bob")]);
    let reserved = c.uapi_good("alice", "SubDomain/getreservedsubdomains", &[]);
    assert!(reserved.as_array().unwrap().contains(&json!("www")));
    let valid = c.uapi_good("alice", "SubDomain/validregex", &[]);
    let valid = regex::Regex::new(valid[0].as_str().unwrap()).unwrap();
    assert!(["shop", "a.b", "*", "*.shop"].iter().all(|l| valid.is_match(l)));
    assert!(["-a", "a_b", "a..b", "", "a\n"].iter().all(|l| !valid.is_match(l)));

    let addon = [("newdomain", "second.example"), ("subdomain", "second")];
    assert_eq!(c.uapi_good("alice", "AddonDomain/addaddondomain", &addon)["domain"], "second.example");
    c.uapi_bad("bob", "AddonDomain/addaddondomain", &addon);
    c.uapi_bad("alice", "AddonDomain/addaddondomain", &[("create_temporary_domain", "1"), ("subdomain", "x")]);
    let row = c.uapi_good("alice", "AddonDomain/listaddondomains", &[HTTPS])[0].clone();
    assert_eq!(
        (&row["domainkey"], &row["dir"]),
        (&json!("second_alice.example"), &json!("/home/alice/public_html/second"))
    );
    assert_eq!(row["fullsubdomain"], "second.alice.example");

    let parked = c.uapi("alice", "Park/park", &[("domain", "www.third.example"), ("force", "1")]);
    assert!(parked["status"] == 1 && parked["warnings"].to_string().contains("force"));
    c.uapi_good("alice", "Park/park", &[("domain", "fourth.example"), ("topdomain", "shop")]);
    c.uapi_bad("alice", "Park/park", &[("domain", "fifth.example"), ("topdomain", "missing")]);
    let row = c.uapi_good("alice", "Park/listparkeddomains", &[HTTPS]);
    assert_eq!((row.as_array().unwrap().len(), &row[0]["domain"]), (1, &json!("third.example")));

    assert_eq!(c.uapi_good("alice", "DomainLookup/countbasedomains", &[])[0]["count"], 4);
    assert_eq!(c.uapi_good("alice", "DomainLookup/getbasedomains", &[])[1]["domain"], "fourth.example");
    let root = c.uapi_good("alice", "DomainLookup/getdocroot", &[("domain", "Fourth.example")]);
    assert_eq!(root, json!([{ "docroot": "/home/alice/public_html/shop", "reldocroot": "public_html/shop" }]));
    let root = c.uapi_good("alice", "DomainLookup/getdocroot", &[("domain", "bob.example")]);
    assert_eq!(root[0]["docroot"], "/home/alice/public_html");
    assert_eq!(c.uapi_good("alice", "DomainLookup/getdocroots", &[]).as_array().unwrap().len(), 7);

    domain_info(&mut c);

    c.uapi_bad("alice", "SubDomain/delsubdomain", &[("domain", "shop.alice.example")]);
    c.uapi_bad("alice", "Park/unpark", &[("domain", "fourth.example")]);
    c.uapi_bad("alice", "Park/unpark", &[("domain", "fourth.example"), ("subdomain", "second")]);
    c.uapi_good("alice", "Park/unpark", &[("domain", "fourth.example"), ("subdomain", "shop_alice.example")]);
    c.uapi_good("alice", "Park/unpark", &[("domain", "third.example")]);
    let gone = [("domain", "second.example"), ("subdomain", "second_alice.example")];
    c.uapi_bad("bob", "AddonDomain/deladdondomain", &gone);
    let no_dots = [gone[0], ("subdomain", "se.cond_alice.example"), ("disallowdot", "1")];
    c.uapi_good("alice", "AddonDomain/deladdondomain", &no_dots);
    let answer = c.uapi("alice", "SubDomain/delsubdomain", &[("domain", "shop_alice.example")]);
    assert!(answer["messages"][0].as_str().unwrap().contains("still there"), "{answer}");
    c.uapi_good("alice", "SubDomain/delsubdomain", &[("domain", "a.b.alice.example"), ("disallowdot", "1")]);
    assert_eq!(c.uapi_good("alice", "SubDomain/listsubdomains", &[]), json!([]));

    let all = [
        ("SubDomain", domains::SUB_DOMAIN),
        ("AddonDomain", domains::ADDON_DOMAIN),
        ("Park", domains::PARK),
        ("DomainLookup", domains::DOMAIN_LOOKUP),
        ("DomainInfo", domains::DOMAIN_INFO),
    ];
    let names: Vec<String> = all.iter().flat_map(|(m, f)| f.iter().map(move |(n, _)| format!("{m}/{n}"))).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

/// While alice has two subdomains, two addon domains and an alias.
fn domain_info(c: &mut Client) {
    let list = c.uapi_good("alice", "DomainInfo/list_domains", &[]);
    assert_eq!(list["addon_domains"], json!(["fourth.example", "second.example"]));
    assert_eq!(list["parked_domains"], json!(["third.example"]));
    assert_eq!(list["sub_domains"], json!(["ab.alice.example", "second.alice.example", "shop.alice.example"]));
    assert_eq!(c.uapi_good("alice", "DomainInfo/primary_domain", &[])["primary_domain"], "alice.example");
    let built_in = c.uapi_good("alice", "DomainInfo/main_domain_builtin_subdomain_aliases", &[]);
    assert_eq!(built_in, json!(["www.alice.example"]));

    // A choice of two forms cannot leave out values, so the values are compared here.
    c.accept("DomainInfo/domains_data", "fits none of the documented types");
    let status = ("return_https_redirects_status", "1");
    let hash = c.uapi_good("alice", "DomainInfo/domains_data", &[("format", "hash"), status]);
    assert_eq!(hash["main_domain"][0]["serveralias"], "www.alice.example third.example www.third.example");
    assert_eq!(hash["addon_domains"][1]["servername"], "second.alice.example");
    let list = c.uapi("alice", "DomainInfo/domains_data", &[("format", "list"), status]);
    assert_eq!((list["data"].as_array().unwrap().len(), &list["data"][0]), (7, &hash["main_domain"][0]));
    let all = panelkeel_testing::published_functions("uapi").unwrap_or_default();
    let shape = &all["/DomainInfo/domains_data"]["response"]["result"]["data"]["oneOf"][0];
    let mut problems = vec![];
    check(shape, &hash, "", &mut problems);
    // The documentation says that some may be absent. Each that is present must fit.
    problems.retain(|p| !p.ends_with(": missing"));
    assert!(problems.is_empty(), "{problems:?}");
    c.uapi_bad("alice", "DomainInfo/domains_data", &[("format", "x")]);

    // There are no CGI folders, suPHP or mod_userdir, and the log's format has no documented meaning.
    for name in ["customlog", "ifmodulemodsuphpc", "options", "scriptalias", "userdirprotect"] {
        c.accept("DomainInfo/single_domain_data", &format!(".{name}: missing"));
    }
    let one = c.uapi_good("alice", "DomainInfo/single_domain_data", &[("domain", "second.example"), HTTPS]);
    assert_eq!(
        (&one["type"], &one["documentroot"]),
        (&json!("addon_domain"), &json!("/home/alice/public_html/second"))
    );
    c.uapi_good("alice", "DomainInfo/single_domain_data", &[("domain", "alice.example"), HTTPS]);
    c.uapi_bad("alice", "DomainInfo/single_domain_data", &[("domain", "third.example")]);
    c.uapi_bad("alice", "DomainInfo/single_domain_data", &[("domain", "bob.example")]);
    let names = c.uapi("alice", "Variables/get_user_information", &[("name", "domains")]);
    assert_eq!(names["data"]["domains"].as_array().unwrap().len(), 7);
}

#[test]
fn redirects_match_the_documentation() {
    let mut c = client();
    let new = [
        ("domain", "alice.example"),
        ("redirect", "https://alice.example/"),
        ("redirect_wildcard", "1"),
        ("redirect_www", "0"),
        ("type", "permanent"),
    ];
    c.uapi_good("alice", "Mime/add_redirect", &new);
    c.uapi_bad("bob", "Mime/add_redirect", &new);
    c.uapi_bad(
        "alice",
        "Mime/add_redirect",
        &[("domain", "** All Public Domains **"), ("redirect", "http://x.example")],
    );
    let page = [("domain", "alice.example"), ("redirect", "http://x.example/y"), ("src", "old"), ("type", "temp")];
    c.uapi_good("alice", "Mime/add_redirect", &page);
    // Documented as always “ALL”, but each redirect here is for one domain.
    c.accept("Mime/list_redirects", ".displaydomain");
    // Empty where the box is not checked.
    c.accept("Mime/list_redirects", "wildcard_text: \"\"");
    let list = c.uapi_good("alice", "Mime/list_redirects", &[]);
    assert_eq!((&list[0]["wildcard"], &list[0]["statuscode"]), (&json!(1), &json!("301")));
    assert_eq!((&list[1]["sourceurl"], &list[1]["type"]), (&json!("/old"), &json!("temporary")));
    let some = c.uapi_good("alice", "Mime/list_redirects", &[("destination", "http://x.example/y"), ("regex", "old")]);
    assert_eq!(some.as_array().unwrap().len(), 1);
    let one = c.uapi_good("alice", "Mime/get_redirect", &[("domain", "alice.example")]);
    assert_eq!(one, json!({ "redirection_enabled": 1, "url": "https://alice.example/" }));
    c.uapi_bad("alice", "Mime/get_redirect", &[("domain", "bob.example")]);
    c.uapi_good("alice", "Mime/redirect_info", &[("domain", "alice.example"), ("url", "https://else.example")]);
    let rows = c.uapi_good("alice", "DomainInfo/list_domains", &[]);
    assert_eq!(rows["main_domain"], "alice.example");
    c.uapi_bad("alice", "Mime/delete_redirect", &[("domain", "alice.example"), ("args", "x")]);
    c.uapi_good("alice", "Mime/delete_redirect", &[("domain", "alice.example"), ("src", "/old")]);
    c.uapi_good("alice", "Mime/delete_redirect", &[("domain", "alice.example")]);
    c.uapi_bad("alice", "Mime/delete_redirect", &[("domain", "alice.example")]);
    let names: Vec<String> =
        domains::MIME.iter().map(|(n, _)| format!("Mime/{n}")).filter(|n| n.contains("redirect")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn disk_usage_matches_the_documentation() {
    let mut c = client();
    let info = c.uapi_good("alice", "Quota/get_quota_info", &[]);
    assert_eq!((&info["megabytes_used"], &info["megabytes_remain"]), (&json!(14.0), &json!(486.0)));
    let info = c.uapi_good("alice", "Quota/get_local_quota_info", &[]);
    assert_eq!((&info["bytes_used"], &info["byte_limit"]), (&json!(14 << 20), &json!(500 << 20)));
    let names: Vec<String> = quota::FUNCTIONS.iter().map(|(n, _)| format!("Quota/{n}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn what_changes_nothing_is_named() {
    let mut c = client();
    let says = |c: &mut Client, f: &str, params: &[(&str, &str)], word: &str| {
        let answer = c.uapi("alice", f, params);
        let text = answer.to_string();
        assert!(text.contains(&format!("“{word}” changed nothing")), "{text}");
    };
    says(&mut c, "Park/park", &[("domain", "alias.example"), ("force", "1")], "force");
    let addon = [("newdomain", "second.example"), ("subdomain", "second"), ("force", "1")];
    says(&mut c, "AddonDomain/addaddondomain", &addon, "force");
    let gone = [("domain", "second.example"), ("subdomain", "second_alice.example"), ("disallowdot", "1")];
    says(&mut c, "AddonDomain/deladdondomain", &gone, "disallowdot");
    let temporary = [("return_temporary_domain", "1")];
    says(&mut c, "DomainLookup/getbasedomains", &temporary, "return_temporary_domain");
    says(&mut c, "Email/list_mail_domains", &temporary, "return_temporary_domain");
}
