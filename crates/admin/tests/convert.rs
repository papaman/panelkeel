//! An addon domain that becomes an account, against the published shapes.

use panelkeel_testing::Client;
use serde_json::json;

const PASSWORD: &str = "correct-horse-9";

#[test]
fn an_addon_domain_becomes_an_account() {
    let mut c = Client::new();
    let dir = tempfile::tempdir().unwrap();
    c.system(|s| s.backup.root = dir.path().into());
    c.good("addpkg", &[("name", "gold"), ("maxaddon", "2")]);
    for user in ["alice", "rita"] {
        let domain = format!("{user}.example");
        c.good("createacct", &[("username", user), ("domain", &domain), ("plan", "gold"), ("password", PASSWORD)]);
    }
    let sub = [("domain", "shop.alice.example"), ("document_root", "shop")];
    c.good("create_subdomain", &sub);
    let park = [("domain", "addon.example"), ("username", "alice"), ("web_vhost_domain", "shop.alice.example")];
    c.good("create_parked_domain_for_user", &park);
    std::fs::create_dir_all(dir.path().join("home/alice/public_html/shop")).unwrap();
    std::fs::write(dir.path().join("home/alice/public_html/shop/index.html"), "hello").unwrap();
    c.uapi_good("alice", "Email/add_pop", &[("email", "info"), ("domain", "addon.example"), ("password", PASSWORD)]);

    let all = c.good("convert_addon_list_addon_domains", &[])["data"].clone();
    let shown = json!({
        "docroot": "/home/alice/public_html/shop", "domain_type": "addon", "ip": "192.0.2.1", "owner": "alice",
        "reseller": "root", "subdomain": "shop.alice.example",
    });
    assert_eq!(all, json!({ "addon.example": shown }));
    let domain = [("domain", "addon.example")];
    let d = c.good("convert_addon_fetch_domain_details", &domain)["data"].clone();
    assert_eq!((&d["number_of_email_accounts"], &d["has_ssl_cert_installed"]), (&json!(1), &json!(0)));
    let choices = c.good("panelkeel_convert_addon_choices", &domain)["data"].clone();
    assert_eq!(choices, json!({ "obstacle": "", "databases": [], "users": [] }));
    c.bad("convert_addon_fetch_domain_details", &[("domain", "alice.example")]);

    let start = "convert_addon_initiate_conversion";
    let order = [("domain", "addon.example"), ("username", "addon"), ("pkgname", "gold")];
    c.bad(start, &order[..1]);
    c.bad(start, &order[1..]);
    c.bad(start, &[order[0], ("username", "alice")]);
    c.bad(start, &[order[0], order[1], ("pkgname", "silver")]);
    for wrong in ["copymysqldb-alice_x", "movemysqldb", "movemysqluser-1"] {
        c.bad(start, &[order[0], order[1], (wrong, "x")]);
    }

    // A reseller with the privilege reaches only the accounts it owns.
    c.good("setupreseller", &[("user", "rita"), ("makeowner", "0")]);
    c.sign_in("rita", PASSWORD);
    c.bad("convert_addon_list_addon_domains", &[]);
    c.as_root();
    let acls = [("reseller", "rita"), ("acl-rearrange-accts", "1"), ("acl-create-acct", "1")];
    c.good("setacls", &acls);
    c.sign_in("rita", PASSWORD);
    assert_eq!(c.good("convert_addon_list_addon_domains", &[])["data"], json!({}));
    let hidden = c.bad("convert_addon_fetch_domain_details", &domain);
    assert_eq!(
        hidden.replace("addon.example", "x.example"),
        c.bad("convert_addon_fetch_domain_details", &[("domain", "x.example")])
    );
    c.bad(start, &order);
    c.as_root();

    let answer = c.good(start, &order);
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("number 1"));
    c.bad(start, &order);
    let job = [("job_id", "1")];
    let status = c.good("convert_addon_get_conversion_status", &job)["data"].clone();
    assert_eq!((&status["1"]["job_status"], &status["1"]["job_id"]), (&json!("IN PROGRESS"), &json!("1")));
    assert_eq!(c.good("convert_addon_fetch_conversion_details", &job)["data"]["job_status"], "QUEUED");
    assert!(c.broker.0.convert_next());
    let done = c.good("convert_addon_fetch_conversion_details", &job)["data"].clone();
    assert_eq!(done["job_status"], "DONE", "{done:#}");
    assert!(done["steps"].as_array().unwrap().len() > 5);
    let all = c.good("convert_addon_list_conversions", &[])["data"]["conversions"].clone();
    assert_eq!((&all[0]["status"], &all[0]["target_acct"]), (&json!("DONE"), &json!("addon")));
    for bad in ["0", "2", "x", ""] {
        c.bad("convert_addon_fetch_conversion_details", &[("job_id", bad)]);
        c.bad("convert_addon_get_conversion_status", &[("job_id", bad)]);
    }
    c.sign_in("rita", PASSWORD);
    c.bad("convert_addon_fetch_conversion_details", &job);
    assert_eq!(c.good("convert_addon_list_conversions", &[])["data"]["conversions"], json!([]));
    c.as_root();
    assert_eq!(c.good("accountsummary", &[("user", "addon")])["data"]["acct"][0]["domain"], "addon.example");
    assert_eq!(std::fs::read_to_string(dir.path().join("home/addon/public_html/index.html")).unwrap(), "hello");
    c.assert_all_checked(panelkeel_admin::convert::FUNCTIONS.iter().map(|(n, _)| *n));
}
