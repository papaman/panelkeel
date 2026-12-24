//! Certificates of websites, against the published shapes.

use panelkeel_proto::Op;
use panelkeel_proto::setup::Daemon;
use panelkeel_testing::Client;
use serde_json::Value;

/// Accepts what the documentation gives in prose, but not in its types.
fn client() -> Client {
    let mut c = Client::new();
    // Null for keys of the other algorithm, and for self-signed certificates.
    for f in ["fetch_ssl_certificates_for_fqdns", "fetch_ssl_vhosts", "listcrts"] {
        for field in
            ["ecdsa_curve_name", "ecdsa_public", "modulus", "modulus_length", "public_exponent", "validation_type"]
        {
            c.accept(f, &format!(".{field}: null"));
        }
    }
    // Null without a bundle, like the published example.
    c.accept("fetch_vhost_ssl_components", ".cabundle");
    // Text here, but an object with "raw" for other functions, which is what we send.
    c.accept("installssl", ".metadata.output");
    // There is nothing to warn about.
    c.accept("rebuildinstalledssldb", ".metadata.warnings");
    c
}

fn create(c: &mut Client, user: &str) {
    c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
}

/// A key and self-signed certificate.
fn made(c: &mut Client, domains: &str) -> (String, String) {
    let d = c.good("generatessl", &[("domains", domains)])["data"].clone();
    (d["key"].as_str().unwrap().into(), d["cert"].as_str().unwrap().into())
}

#[test]
fn certificates_match_the_documentation() {
    let mut c = client();
    create(&mut c, "alice");
    create(&mut c, "bob");
    let host = |c: &mut Client| c.good("fetch_ssl_vhosts", &[])["data"]["vhosts"][0].clone();
    let first = host(&mut c);
    assert_eq!((&first["servername"], &first["crt"]["is_self_signed"]), (&"alice.example".into(), &1.into()));
    assert_eq!(first["crt"]["domains"], serde_json::json!(["alice.example", "www.alice.example"]));

    let (key, cert) = made(&mut c, "alice.example,other.example");
    let done = c.good("installssl", &[("domain", "alice.example"), ("crt", &cert), ("key", &key), ("ip", "192.0.2.1")]);
    assert_eq!(done["data"]["working_domains"], serde_json::json!(["alice.example"]));
    assert_eq!(done["data"]["warning_domains"], serde_json::json!(["www.alice.example"]));
    assert_eq!(done["data"]["extra_certificate_domains"], serde_json::json!(["other.example"]));
    assert_ne!(host(&mut c)["crt"]["id"], first["crt"]["id"]);
    // With an RSA key as well as with the ECDSA key that every account starts with.
    assert_eq!(host(&mut c)["crt"]["modulus_length"], 2048);

    let parts = c.good("fetch_vhost_ssl_components", &[]);
    assert_eq!(parts["data"]["components"][0]["certificate"], cert);
    let found = c.good("fetchsslinfo", &[("domain", "alice.example")]);
    assert_eq!((&found["data"]["user"], &found["data"]["crt"]), (&"alice".into(), &cert.clone().into()));
    let same = |k: &Value| k.as_str().unwrap().replace('\n', "") == key.replace('\n', "");
    assert!(same(&found["data"]["key"]));
    assert!(same(&c.good("fetchsslinfo", &[("crtdata", &cert)])["data"]["key"]));

    assert_eq!(c.good("listcrts", &[])["data"]["crt"].as_array().unwrap().len(), 2);
    assert_eq!(c.good("listcrts", &[("user", "bob")])["data"]["crt"][0]["domain"], "bob.example");
    assert!(c.good("listcrts", &[("registered", "1")])["data"]["crt"].as_array().unwrap().is_empty());
    c.bad("listcrts", &[("user", "nobody")]);

    let gone = c.good("delete_ssl_vhost", &[("host", "www.alice.example")]);
    assert!(gone["data"]["removed_vhost_data"][0]["vhost_entry"].as_str().unwrap().contains(":443"));
    assert_eq!(host(&mut c)["user"], "bob");
    c.bad("delete_ssl_vhost", &[("host", "alice.example")]);
    c.good("rebuildinstalledssldb", &[]);

    // Automatic certificates, first without and then with the program that requests them.
    assert_eq!(c.good("get_autossl_providers", &[])["data"]["payload"][0]["enabled"], 0);
    assert!(c.bad("start_autossl_check_for_all_users", &[]).contains("not running"));
    hello(&c);
    assert_eq!(c.good("get_autossl_providers", &[])["data"]["payload"][0]["enabled"], 1);
    assert_eq!(c.good("start_autossl_check_for_all_users", &[])["data"]["pid"], 77);
    c.good("start_autossl_check_for_one_user", &[("username", "bob")]);
    c.bad("start_autossl_check_for_one_user", &[("username", "root")]);
    let problems = vec![panelkeel_proto::ssl::Problem { domain: "bob.example".into(), text: "No address.".into() }];
    agent(&c, AgentOp::Finished { user: "bob".into(), site: "bob.example".into(), certificate: None, problems })
        .unwrap();
    let seen = c.good("get_autossl_problems_for_user", &[("username", "bob")]);
    assert_eq!(seen["data"]["problems_by_domain"][0]["problem"], "No address.");
    let seen = c.good("get_autossl_problems_for_domain", &[("domain", "bob.example")]);
    assert_eq!(seen["data"]["problems_by_domain"].as_array().unwrap().len(), 1);

    let user = ("username", "bob");
    c.good("add_autossl_user_excluded_domains", &[user, ("domain", "bob.example"), ("domain-1", "www.bob.example")]);
    c.good("remove_autossl_user_excluded_domains", &[user, ("domain", "bob.example")]);
    let left = c.good("get_autossl_user_excluded_domains", &[user]);
    assert_eq!(left["data"]["payload"], serde_json::json!([{ "excluded_domain": "www.bob.example" }]));
    c.bad("add_autossl_user_excluded_domains", &[user, ("domain", "alice.example")]);
    c.good("set_autossl_user_excluded_domains", &[user]);

    stored(&mut c);
    around_automatic(&mut c);
    mail(&mut c);
    let all = panelkeel_admin::ssl::FUNCTIONS.iter().chain(panelkeel_admin::ssl::OWN);
    // Documented: it always fails.
    c.assert_all_checked(all.map(|(n, _)| *n).filter(|n| *n != "disable_mail_sni"));
}

use panelkeel_proto::ssl::AgentOp;

fn agent(c: &Client, op: AgentOp) -> panelkeel_proto::Outcome {
    let op = Op::Ssl(panelkeel_proto::ssl::Op::Agent(op));
    c.broker.0.handle_agent(panelkeel_proto::Request { auth: panelkeel_proto::Auth::AutoSsl, op })
}

fn hello(c: &Client) {
    let op = AgentOp::Hello {
        directory: "https://ca.example/dir".into(),
        account: "https://ca.example/a/1".into(),
        pid: 77,
    };
    agent(c, op).unwrap();
}

#[test]
fn wrong_certificates_are_refused() {
    let mut c = client();
    create(&mut c, "alice");
    let (key, cert) = made(&mut c, "alice.example");
    let (other_key, other_cert) = made(&mut c, "other.example");
    let mut refused = |crt: &str, key: &str, cab: &str, why: &str| {
        let e = c.bad("installssl", &[("domain", "alice.example"), ("crt", crt), ("key", key), ("cab", cab)]);
        assert!(e.contains(why), "{e}");
        assert!(!e.contains("BEGIN"), "{e}");
    };
    refused(&cert, &other_key, "", "does not belong");
    refused(&other_cert, &other_key, "", "not valid for");
    refused(&key, &key, "", "other than certificates");
    refused(&cert, &cert, "", "private key");
    refused("nonsense", &key, "", "no certificate");
    refused(&cert, &key, &other_cert, "issuer");
    c.bad("installssl", &[("domain", "missing.example"), ("crt", &cert), ("key", &key)]);
    c.bad("installssl", &[("domain", "alice.example"), ("crt", &cert), ("key", &key), ("ip", "203.0.113.9")]);
    c.bad("generatessl", &[("domains", "alice.example"), ("pass", "x")]);
    let locked = c.good("generatessl", &[("domains", "alice.example"), ("pass", "correct horse")]);
    assert!(locked["data"]["key"].as_str().unwrap().contains("ENCRYPTED"));
    c.bad("generatessl", &[("domains", "alice.example"), ("keysize", "1024")]);
    c.bad("generatessl", &[("domains", "a b")]);
    // The site still has the certificate from its creation.
    let hosts = c.good("fetch_ssl_vhosts", &[]);
    assert_eq!(hosts["data"]["vhosts"][0]["crt"]["encryption_algorithm"], "id-ecPublicKey");
}

#[test]
fn a_request_without_certificate() {
    let mut c = client();
    let d = c.good("generatessl", &[("domains", "*.a.example"), ("skip_certificate", "1"), ("countryName", "GR")]);
    assert!(d["data"]["csr"].as_str().unwrap().contains("CERTIFICATE REQUEST"));
    assert_eq!(d["data"]["cert"], "");
}

fn stored(c: &mut Client) {
    let own = c.good("generatessl", &[("domains", "shop.example")])["data"].clone();
    let items = |c: &mut Client| c.good("panelkeel_ssl_items", &[])["data"]["items"].as_array().unwrap().clone();
    let all = items(c);
    let of = |kind: &str, user: &str| all.iter().find(|i| i["type"] == kind && i["user"] == user).unwrap().clone();
    assert!(all.iter().any(|i| i["id"] == own["key_id"] && i["user"] == "root"));
    let crt = of("crt", "bob");
    assert_eq!((&crt["in_use"], &crt["domains"][0]), (&1.into(), &"bob.example".into()));

    for (user, kind, id) in [("bob", "crt", &crt["id"]), ("bob", "key", &of("key", "bob")["id"])] {
        let named = [("user", user), ("type", kind), ("id", id.as_str().unwrap())];
        assert!(!c.good("panelkeel_show_ssl_item", &named)["data"]["explained"].as_str().unwrap().is_empty());
        // A website uses it.
        c.bad("panelkeel_delete_ssl_item", &named);
    }
    let named = [("user", "root"), ("type", "key"), ("id", own["key_id"].as_str().unwrap())];
    assert_eq!(c.good("panelkeel_show_ssl_item", &named)["data"]["text"], own["key"]);
    c.good("panelkeel_delete_ssl_item", &named);
    c.bad("panelkeel_show_ssl_item", &named);
    c.bad("panelkeel_show_ssl_item", &[("user", "root"), ("type", "key"), ("id", "../../state")]);
    c.bad("panelkeel_show_ssl_item", &[("user", "bob"), ("type", "door"), ("id", "x")]);

    let info = c.good("fetchcrtinfo", &[("user", "bob"), ("id", crt["id"].as_str().unwrap())]);
    assert_eq!(
        (&info["data"]["is_self_signed"], &info["data"]["subject.commonName_ip"]),
        (&1.into(), &"192.0.2.1".into())
    );
    c.bad("fetchcrtinfo", &[("user", "alice"), ("id", crt["id"].as_str().unwrap())]);
    let found = c.good("fetch_ssl_certificates_for_fqdns", &[("domains", "bob.example")]);
    let row = &found["data"]["payload"][0];
    assert_eq!((&row["verify_error"], &row["users"][0]), (&"DEPTH_ZERO_SELF_SIGNED_CERT".into(), &"bob".into()));
    assert!(row["key"].as_str().unwrap().contains("PRIVATE KEY"));
    let users = c.good("rebuilduserssldb", &[]);
    assert!(users["data"]["records"].as_array().unwrap().contains(&"bob".into()));

    // The second certificate goes with the second key, in whatever order they come.
    let (one, other) = (made(c, "alice.example"), made(c, "bob.example"));
    let queue = [
        ("username-1", "alice"),
        ("username-2", "bob"),
        ("cab-1", ""),
        ("cab-2", ""),
        ("crt-2", other.1.as_str()),
        ("crt-1", one.1.as_str()),
        ("key-1", one.0.as_str()),
        ("key-2", other.0.as_str()),
        ("vhost_name-1", "alice.example"),
        ("vhost_name-2", "bob.example"),
    ];
    c.good("enqueue_deferred_ssl_installations", &queue);
    c.bad("enqueue_deferred_ssl_installations", &queue[1..]);
    c.broker.0.install_waiting();
    let hosts = c.good("fetch_ssl_vhosts", &[]).to_string();
    let id = |c: &mut Client, crt: &str| c.good("fetchsslinfo", &[("crtdata", crt)])["data"]["crt"].clone();
    assert_eq!(id(c, &one.1), one.1.as_str());
    assert!(hosts.contains("alice.example") && hosts.contains("bob.example"));
}

fn around_automatic(c: &mut Client) {
    let next = c.good("get_autossl_check_schedule", &[]);
    assert_eq!(next["data"]["cron"].as_array().unwrap().len(), 5);
    agent(c, AgentOp::NextWork).unwrap();
    let all = c.good("get_autossl_logs_catalog", &[]);
    let log = all["data"]["payload"][0].clone();
    assert_eq!(log["in_progress"], 1);
    let lines = c.good("get_autossl_log", &[("start_time", log["start_time"].as_str().unwrap())]);
    assert_eq!(lines["data"]["payload"][0]["type"], "out");
    c.bad("get_autossl_log", &[("start_time", "2016-06-09T14:25:37.000Z")]);

    let get = |c: &mut Client| c.good("get_autossl_metadata", &[])["data"]["payload"].clone();
    assert_eq!((&get(c)["clobber_externally_signed"], &get(c)["notify_autossl_expiry"]), (&0.into(), &1.into()));
    c.good("set_autossl_metadata_key", &[("key", "clobber_externally_signed"), ("value", "1")]);
    c.good("set_autossl_metadata", &[("metadata_json", r#"{"notify_autossl_expiry":0}"#)]);
    // Documented: what is not named goes back to its default.
    assert_eq!((&get(c)["clobber_externally_signed"], &get(c)["notify_autossl_expiry"]), (&0.into(), &0.into()));
    c.bad("set_autossl_metadata", &[("metadata_json", r#"{"notify_autossl_expiry":"maybe"}"#)]);
    c.bad("set_autossl_metadata_key", &[("key", "sing"), ("value", "1")]);

    let name = c.good("get_autossl_providers", &[])["data"]["payload"][0]["module_name"].clone();
    let terms = ("x_terms_of_service_accepted", "https://ca.example/terms");
    c.good("reset_autossl_provider", &[("provider", name.as_str().unwrap())]);
    let done = c.call("reset_autossl_provider", &[("provider", name.as_str().unwrap()), terms]);
    assert!(done["metadata"]["reason"].as_str().unwrap().contains("Not used: x_terms"), "{done}");
    c.bad("reset_autossl_provider", &[("provider", "Somebody")]);
}

fn mail(c: &mut Client) {
    assert_eq!(c.good("is_sni_supported", &[])["data"]["sni"], 1);
    c.good("enable_mail_sni", &[("domain", "bob.example")]);
    let mixed = c.good("enable_mail_sni", &[("domain-1", "bob.example"), ("domain-2", "missing.example")]);
    assert_eq!(mixed["data"]["failed_domains"].as_object().unwrap().keys().collect::<Vec<_>>(), ["missing.example"]);
    assert_eq!(mixed["metadata"]["warnings"].as_array().unwrap().len(), 1);
    c.bad("enable_mail_sni", &[("domain", "missing.example")]);
    c.bad("disable_mail_sni", &[("domain", "bob.example")]);
    let built = c.good("rebuild_mail_sni_config", &[("reload_dovecot", "1")]);
    assert_eq!(built["data"]["configs_built"].as_array().unwrap().len(), 2);
    assert_eq!(c.good("mail_sni_status", &[("domain", "bob.example")])["data"]["enabled"], 0, "no certificate");

    let host = c.good("gethostname", &[])["data"]["hostname"].as_str().unwrap().to_owned();
    let (key, own) = made(c, &host);
    let pairs = [Daemon::Panel, Daemon::Mail].map(|d| (d, (own.clone(), key.clone())));
    c.broker.0.with_system(|s| s.setup.certificates = pairs.to_vec());
    assert_eq!(c.good("mail_sni_status", &[("domain", "bob.example")])["data"]["enabled"], 1);
    c.bad("mail_sni_status", &[("domain", "missing.example")]);
    let best = c.good("get_best_ssldomain_for_service", &[("service", "whostmgr")])["data"].clone();
    assert_eq!((&best["cert_match_method"], &best["ssldomain"]), (&"hostname".into(), &host.as_str().into()));
    assert_eq!((&best["is_self_signed"], &best["is_currently_valid"]), (&1.into(), &0.into()));
    c.bad("get_best_ssldomain_for_service", &[("service", "doorbell")]);
}
