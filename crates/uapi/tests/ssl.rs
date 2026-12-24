//! Certificates of one account, against the published shapes.

use panelkeel_proto::setup::Daemon;
use panelkeel_proto::{Auth, Op, Request, ssl, ssl::AgentOp};
use panelkeel_testing::{Client, authority::issued};
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    // Null for keys of the other algorithm and for self-signed certificates: documented in prose only.
    for f in panelkeel_uapi::ssl::FUNCTIONS.iter().map(|(n, _)| format!("SSL/{n}")) {
        for field in ["ecdsa_curve_name", "ecdsa_public", "modulus", "modulus_length", "validation_type"] {
            c.accept(&f, &format!(".{field}: null"));
        }
    }
    // Documented as null, though the type says object.
    for f in ["add_autossl_excluded_domains", "remove_autossl_excluded_domains", "set_autossl_excluded_domains"] {
        c.accept(&format!("SSL/{f}"), ": null is not object");
    }
    c.accept("SSL/start_autossl_check", ": null is not object");
    // Documented in prose: null is what a domain gets that passes.
    c.accept("DCV/check_domains_via_http", ".failure_reason: null");
    c.accept("DCV/ensure_domains_can_pass_dcv", "null is not string");
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c
}

fn made(c: &mut Client, domains: &str) -> (String, String) {
    let d = c.good("generatessl", &[("domains", domains)])["data"].clone();
    (d["key"].as_str().unwrap().into(), d["cert"].as_str().unwrap().into())
}

fn ids(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap().to_owned()).collect()
}

fn request(key: &str) -> [(&str, &str); 6] {
    [
        ("key_id", key),
        ("domains", "alice.example,www.alice.example"),
        ("countryName", "GR"),
        ("stateOrProvinceName", "Attica"),
        ("localityName", "Athens"),
        ("organizationName", "Alice"),
    ]
}

#[test]
fn certificates_match_the_documentation() {
    let mut c = client();
    let hosts = c.uapi_good("alice", "SSL/installed_hosts", &[]);
    assert_eq!((hosts.as_array().unwrap().len(), &hosts[0]["servername"]), (1, &json!("alice.example")));
    assert_eq!(hosts[0]["certificate"]["is_autossl"], 0);

    for kind in ["rsa-2048", "ecdsa-prime256v1", "ecdsa-secp384r1"] {
        let key = c.uapi_good("alice", "SSL/generate_key", &[("keytype", kind), ("friendly_name", kind)]);
        assert!(key["text"].as_str().unwrap().contains("PRIVATE KEY"));
    }
    c.uapi_good("alice", "SSL/generate_key", &[("keysize", "2048")]);
    c.uapi_bad("alice", "SSL/generate_key", &[("keysize", "2048"), ("keytype", "rsa-2048")]);
    let keys = c.uapi_good("alice", "SSL/list_keys", &[]);
    assert_eq!(keys.as_array().unwrap().len(), 5);
    assert!(!keys.to_string().contains("PRIVATE KEY"));
    let key = keys.as_array().unwrap().iter().find(|k| k["friendly_name"] == "ecdsa-secp384r1").unwrap();
    let csr = c.uapi_good("alice", "SSL/generate_csr", &request(key["id"].as_str().unwrap()));
    assert_eq!(csr["commonName"], "alice.example");
    assert_eq!(c.uapi_good("alice", "SSL/list_csrs", &[])[0]["id"], csr["id"]);
    c.uapi_good("alice", "SSL/delete_csr", &[("id", csr["id"].as_str().unwrap())]);
    c.uapi_good("alice", "SSL/delete_key", &[("friendly_name", "rsa-2048")]);
    c.uapi_bad("alice", "SSL/delete_key", &[("friendly_name", "rsa-2048")]);

    let (key, cert) = made(&mut c, "alice.example");
    c.uapi_good("alice", "SSL/upload_key", &[("key", &key), ("friendly_name", "mine")]);
    c.uapi_bad("alice", "SSL/upload_key", &[("key", &key)]);
    let up = c.uapi_good("alice", "SSL/upload_cert", &[("crt", &cert), ("friendly_name", "mine")]);
    // The key is already stored, so the certificate is enough.
    let install = [("domain", "alice.example"), ("cert", cert.as_str()), ("order_item_id", "1")];
    let done = c.uapi_good("alice", "SSL/install_ssl", &install);
    assert_eq!((&done["action"], &done["cert_id"]), (&json!("update"), &up[0]["id"]));
    assert!(done["message"].as_str().unwrap().contains("Not used by this version: order_item_id"));
    let best = c.uapi_good("alice", "SSL/fetch_best_for_domain", &[("domain", "alice.example")]);
    assert_eq!((&best["crt"], &best["key_origin"]), (&json!(cert), &json!("alice")));
    c.uapi_bad("alice", "SSL/delete_cert", &[("friendly_name", "mine")]);
    c.uapi_bad("alice", "SSL/delete_key", &[("friendly_name", "mine")]);
    let certs = c.uapi_good("alice", "SSL/list_certs", &[]);
    assert_eq!((certs.as_array().unwrap().len(), &certs[0]["domain_is_configured"]), (1, &json!(1)));

    c.uapi_good("alice", "SSL/delete_ssl", &[("domain", "alice.example")]);
    assert_eq!(c.uapi_good("alice", "SSL/installed_hosts", &[]), json!([]));
    c.uapi_good("alice", "SSL/delete_cert", &[("friendly_name", "mine")]);

    automatic(&mut c);
    stored(&mut c);
    mail_and_redirects(&mut c);
    domain_checks(&mut c);
    let all = panelkeel_uapi::ssl::FUNCTIONS.iter().map(|(n, _)| format!("SSL/{n}"));
    // Without an address of its own, an account gets no answer from these.
    let all = all.filter(|n| !["SSL/installed_host", "SSL/set_primary_ssl"].contains(&n.as_str()));
    let all: Vec<String> = all
        .chain(panelkeel_uapi::ssl::DCV.iter().map(|(n, _)| format!("DCV/{n}")))
        .chain(["PanelKeelCertificates/get_key_type".into()])
        .collect();
    c.assert_all_checked(all.iter().map(String::as_str));
}

fn domain_checks(c: &mut Client) {
    let gone = |c: &Client, names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        c.broker.0.with_system(|s| s.server.now.lock().unwrap().unreachable = names);
    };
    gone(c, &["www.alice.example"]);
    let two = [("domain-1", "alice.example"), ("domain-2", "www.alice.example")];
    let all = c.uapi_good("alice", "DCV/check_domains_via_http", &two);
    assert_eq!((&all[0]["failure_reason"], &all[0]["redirects_count"]), (&Value::Null, &0.into()));
    assert!(all[1]["failure_reason"].is_string());
    let all = c.uapi_good("alice", "DCV/ensure_domains_can_pass_dcv", &two);
    assert!(all[0].is_null() && all[1].is_string());
    let choices = [
        ("domain", "alice.example"),
        ("dcv_file_allowed_characters", "[\"a\",\"b\"]"),
        ("dcv_file_extension", "txt"),
        ("dcv_file_random_character_count", "32"),
        ("dcv_file_relative_path", ""),
        ("dcv_max_redirects", "0"),
        ("dcv_user_agent_string", "test"),
    ];
    assert!(c.uapi_good("alice", "DCV/check_domains_via_http", &choices)[0]["failure_reason"].is_null());
    c.uapi_bad("alice", "DCV/check_domains_via_http", &[two[0], ("dcv_file_allowed_characters", "ab")]);
    c.uapi_bad("alice", "DCV/check_domains_via_http", &[two[0], ("dcv_file_relative_path", "../x")]);
    c.uapi_bad("alice", "DCV/check_domains_via_http", &[]);

    let dns = c.uapi_good("alice", "DCV/check_domains_via_dns", &two);
    assert_eq!((&dns[1]["zone"], &dns[1]["succeeded"]), (&"alice.example".into(), &1.into()));
    assert_eq!(dns[0]["query_results"][0], dns[0]["dcv_string"]);
    gone(c, &["alice.example"]);
    assert_eq!(c.uapi_good("alice", "DCV/check_domains_via_dns", &two[..1])[0]["succeeded"], 0);
    for f in ["check_domains_via_dns", "check_domains_via_http", "ensure_domains_can_pass_dcv"] {
        c.uapi_bad("alice", &format!("DCV/{f}"), &[("domain", "bob.example")]);
    }
}

/// The customer's side of automatic certificates.
fn automatic(c: &mut Client) {
    let excluded = |c: &mut Client| c.uapi_good("alice", "SSL/get_autossl_excluded_domains", &[]).to_string();
    let e = c.uapi_bad("alice", "SSL/start_autossl_check", &[]);
    assert!(e.contains("not running"), "{e}");
    let hello = AgentOp::Hello { directory: String::new(), account: String::new(), pid: 1 };
    let request = Request { auth: Auth::AutoSsl, op: Op::Ssl(ssl::Op::Agent(hello)) };
    c.broker.0.handle_agent(request).unwrap();
    c.uapi_good("alice", "SSL/start_autossl_check", &[]);
    c.uapi_good("alice", "SSL/add_autossl_excluded_domains", &[("domains", "alice.example,www.alice.example")]);
    c.uapi_bad("alice", "SSL/add_autossl_excluded_domains", &[("domains", "bob.example")]);
    c.uapi_bad("alice", "SSL/add_autossl_excluded_domains", &[]);
    c.uapi_good("alice", "SSL/remove_autossl_excluded_domains", &[("domains", "www.alice.example")]);
    assert_eq!(excluded(c), r#"[{"excluded_domain":"alice.example"}]"#);
    let status = c.uapi_good("alice", "SSL/get_autossl_renewal_status", &[("domain", "alice.example")]);
    assert_eq!(status, json!({"has_problems": 0, "is_active": 1, "is_excluded": 1, "will_renew": 0}));
    c.uapi_bad("alice", "SSL/get_autossl_renewal_status", &[("domain", "bob.example")]);
    c.uapi_good("alice", "SSL/set_autossl_excluded_domains", &[("domains", "www.alice.example")]);
    assert_eq!(excluded(c), r#"[{"excluded_domain":"www.alice.example"}]"#);
    c.uapi_good("alice", "SSL/set_autossl_excluded_domains", &[]);
    assert_eq!(excluded(c), "[]");
    assert_eq!(c.uapi_good("alice", "SSL/get_autossl_problems", &[]), json!([]));
    // A problem that the agent reports reaches the customer whom it concerns.
    let agent = |op| Request { auth: Auth::AutoSsl, op: Op::Ssl(ssl::Op::Agent(op)) };
    let problem = ssl::Problem { domain: "alice.example".into(), text: "No address.".into() };
    let end = AgentOp::Finished {
        user: "alice".into(),
        site: "alice.example".into(),
        certificate: None,
        problems: vec![problem],
    };
    c.broker.0.handle_agent(agent(end)).unwrap();
    assert_eq!(c.uapi_good("alice", "SSL/get_autossl_problems", &[])[0]["problem"], "No address.");
    assert_eq!(c.uapi_good("bob", "SSL/get_autossl_problems", &[]), json!([]));
}

fn stored(c: &mut Client) {
    let pem = |v: &Value| v.as_str().unwrap().starts_with("-----BEGIN");
    // The published body of the request calls it “crt”.
    let (key, _) = made(c, "alice.example");
    let up = c.uapi_good("alice", "SSL/upload_key", &[("crt", &key), ("friendly_name", "first")]);
    let id = up[0]["id"].as_str().unwrap().to_owned();
    c.uapi_bad("alice", "SSL/upload_key", &[("crt", &key), ("key", "another")]);
    let shown = c.uapi_good("alice", "SSL/show_key", &[("id", &id)]);
    assert!(pem(&shown["details"]["key"]) && shown["text"].as_str().unwrap().starts_with("Private-Key"));

    let mut subject = request(&id).to_vec();
    subject.push(("friendly_name", "mine"));
    let csr = c.uapi_good("alice", "SSL/generate_csr", &subject);
    let shown = c.uapi_good("alice", "SSL/show_csr", &[("friendly_name", "mine")]);
    assert_eq!((&shown["details"]["localityName"], &shown["csr"]), (&json!("Athens"), &csr["text"]));
    let own = c.uapi_good("alice", "SSL/generate_cert", &subject);
    assert!(pem(&own["text"]) && own["friendly_name"] == "mine" && own["is_self_signed"] == 1);
    let shown = c.uapi_good("alice", "SSL/show_cert", &[("id", own["id"].as_str().unwrap())]);
    assert_eq!((&shown["details"]["issuer"]["organizationName"], &shown["cert"]), (&json!("Alice"), &own["text"]));
    let info = c.uapi_good("alice", "SSL/fetch_cert_info", &[("friendly_name", "mine")]);
    assert_eq!((&info["key"], &info["subject.commonName_ip"]), (&json!(key), &json!("192.0.2.1")));

    for (function, id) in [("SSL/find_certificates_for_key", &own["id"]), ("SSL/find_csrs_for_key", &csr["id"])] {
        assert_eq!(c.uapi_good("alice", function, &[("friendly_name", "first")])[0]["id"], *id);
        c.uapi_bad("alice", function, &[("friendly_name", "second")]);
    }
    let kinds = |c: &mut Client, more: &[(&str, &str)]| {
        let all = c.uapi_good("alice", "SSL/list_ssl_items", more);
        all.as_array().unwrap().iter().filter(|i| i["host"] == "alice.example").count()
    };
    assert!(kinds(c, &[]) >= 1);
    assert!(kinds(c, &[("item", "key,csr,crt"), ("domains", "alice.example")]) >= 3);
    assert_eq!(kinds(c, &[("item", "csr"), ("domains", "other.example")]), 0);
    c.uapi_bad("alice", "SSL/list_ssl_items", &[("item", "door")]);

    let all = c.uapi_good("alice", "SSL/fetch_certificates_for_fqdns", &[("domains", "alice.example")]);
    let row = all.as_array().unwrap().iter().find(|i| i["id"] == own["id"]).unwrap();
    assert_eq!((&row["verify_error"], &row["key"]), (&json!("DEPTH_ZERO_SELF_SIGNED_CERT"), &json!(key)));
    let text = own["text"].as_str().unwrap();
    let found = c.uapi_good("alice", "SSL/fetch_key_and_cabundle_for_certificate", &[("certificate", text)]);
    assert_eq!(found["key"], json!(key));
    c.uapi_bad("bob", "SSL/fetch_key_and_cabundle_for_certificate", &[("certificate", text)]);
    // Nobody signed this one but its owner.
    c.uapi_bad("alice", "SSL/get_cabundle", &[("cert", text)]);
    let made = issued(&["alice.example"]);
    let (chain, leaf) = (made.chain.replace('\r', ""), made.certificate);
    c.broker.0.with_system(|s| s.ssl.authorities = made.trusted);
    let bundle = c.uapi_good("alice", "SSL/get_cabundle", &[("cert", &leaf)]);
    assert_eq!((&bundle["cab"], &bundle["domain"]), (&json!(chain), &json!("alice.example")));
    assert_eq!(c.api2_good("alice", "SSL/fetchcabundle", &[("crt", &leaf)]), json!([bundle]));

    for (function, id) in [("cert", &own["id"]), ("csr", &csr["id"]), ("key", &json!(id))] {
        let (rename, id) = (format!("SSL/set_{function}_friendly_name"), id.as_str().unwrap());
        // Documented for certificates: by name only.
        let by = if function == "cert" { ("friendly_name", "mine") } else { ("id", id) };
        c.uapi_bad("alice", &rename, &[by, ("new_friendly_name", "a\nb")]);
        c.uapi_bad("alice", &rename, &[by]);
        c.uapi_bad("bob", &rename, &[by, ("new_friendly_name", "stolen")]);
        c.uapi_good("alice", &rename, &[by, ("new_friendly_name", "better")]);
        let shown = c.uapi_good("alice", &format!("SSL/show_{function}"), &[("friendly_name", "better")]);
        assert_eq!(shown["details"]["id"], id);
        c.uapi_bad("bob", &format!("SSL/show_{function}"), &[("id", id)]);
    }
    c.uapi_bad("bob", "SSL/fetch_cert_info", &[("id", own["id"].as_str().unwrap())]);
    c.uapi_good("alice", "SSL/set_default_key_type", &[("type", "ecdsa-prime256v1")]);
    let made = c.uapi_good("alice", "SSL/generate_key", &[]);
    assert_eq!(made["ecdsa_curve_name"], "prime256v1");
    c.uapi_bad("alice", "SSL/set_default_key_type", &[("type", "dsa-512")]);
    c.uapi_good("alice", "SSL/set_default_key_type", &[("type", "system")]);
    let kind = c.uapi_good("alice", "PanelKeelCertificates/get_key_type", &[]);
    assert_eq!(kind, json!({ "type": "system", "system": "rsa-2048" }));
    c.uapi_good("alice", "SSL/rebuildssldb", &[]);
}

fn mail_and_redirects(c: &mut Client) {
    for (function, answer) in [
        ("SSL/is_sni_supported", 1),
        ("SSL/is_mail_sni_supported", 1),
        ("SSL/check_shared_cert", 0),
        ("SSL/is_autossl_check_in_progress", 1),
        ("SSL/can_ssl_redirect", 0),
    ] {
        assert_eq!(c.uapi_good("alice", function, &[]), json!(answer), "{function}");
    }
    c.uapi_bad("alice", "SSL/installed_host", &[]);
    c.uapi_bad("alice", "SSL/set_primary_ssl", &[("servername", "alice.example")]);

    let mixed = [("domains", "alice.example|bob.example")];
    let on = c.uapi_good("alice", "SSL/enable_mail_sni", &mixed);
    assert_eq!(on["failed_domains"].as_object().unwrap().keys().collect::<Vec<_>>(), ["bob.example"]);
    let off = c.uapi_good("alice", "SSL/disable_mail_sni", &mixed);
    assert_eq!((off["failed_domains"].as_object().unwrap().len(), &off["updated_domains"]), (2, &json!({})));
    assert_eq!(c.uapi_good("alice", "SSL/rebuild_mail_sni_config", &[]), json!({ "success": 1 }));
    let (key, own) = made(c, "server.example.com");
    let pairs = [Daemon::Panel, Daemon::Mail].map(|d| (d, (own.clone(), key.clone())));
    c.broker.0.with_system(|s| s.setup.certificates = pairs.to_vec());
    assert_eq!(c.uapi_good("alice", "SSL/mail_sni_status", &[("domain", "alice.example")]), json!({ "enabled": 1 }));
    c.uapi_bad("alice", "SSL/mail_sni_status", &[("domain", "bob.example")]);
    for given in ["alice", "alice.example", "info@alice.example"] {
        let best = c.uapi_good("alice", "SSL/get_cn_name", &[("domain", given), ("service", "imap")]);
        assert_eq!(best["is_currently_valid"], 0, "nothing here is signed by an authority");
    }
    c.uapi_bad("alice", "SSL/get_cn_name", &[("domain", "bob.example"), ("service", "imap")]);
    c.uapi_bad("alice", "SSL/get_cn_name", &[("domain", "bob"), ("service", "cpanel")]);

    let toggle = |state| [("domains", "alice.example"), ("state", state)];
    let e = c.uapi_bad("alice", "SSL/toggle_ssl_redirect_for_domains", &toggle("1"));
    assert!(e.contains("no certificate"), "{e}");
    let made = issued(&["alice.example", "www.alice.example"]);
    let install = [("domain", "alice.example"), ("cert", made.certificate.as_str()), ("key", &made.key)];
    c.uapi_good("alice", "SSL/install_ssl", &install);
    assert_eq!(c.uapi_good("alice", "SSL/can_ssl_redirect", &[]), json!(1));
    let leads = |c: &mut Client| {
        c.uapi_good("alice", "Mime/get_redirect", &[("domain", "alice.example")])["redirection_enabled"].clone()
    };
    for (state, there) in [("1", 1), ("1", 1), ("0", 0), ("0", 0)] {
        let done = c.uapi_good("alice", "SSL/toggle_ssl_redirect_for_domains", &toggle(state));
        assert_eq!((done, leads(c)), (json!(["alice.example"]), json!(there)));
    }
    c.uapi_bad("alice", "SSL/toggle_ssl_redirect_for_domains", &[("domains", "bob.example"), ("state", "1")]);
}

/// Another account's certificate is public. Knowing it must not help to reach its key.
#[test]
fn accounts_never_get_each_others_keys() {
    let mut c = client();
    let (key, cert) = made(&mut c, "bob.example,alice.example");
    c.uapi_good("bob", "SSL/install_ssl", &[("domain", "bob.example"), ("cert", &cert), ("key", &key)]);
    let keys = ids(&c.uapi_good("bob", "SSL/list_keys", &[]));
    assert!(ids(&c.uapi_good("alice", "SSL/list_keys", &[])).iter().all(|k| !keys.contains(k)));

    c.uapi_bad("alice", "SSL/fetch_best_for_domain", &[("domain", "bob.example")]);
    c.uapi_good("alice", "SSL/upload_cert", &[("crt", &cert)]);
    let best = c.uapi_good("alice", "SSL/fetch_best_for_domain", &[("domain", "bob.example")]);
    assert_eq!((&best["key"], &best["key_origin"]), (&json!(""), &json!("")));
    let e = c.uapi_bad("alice", "SSL/install_ssl", &[("domain", "alice.example"), ("cert", &cert)]);
    assert!(e.contains("no private key"), "{e}");
    c.uapi_bad("alice", "SSL/install_ssl", &[("domain", "bob.example"), ("cert", &cert), ("key", &key)]);
    c.uapi_bad("alice", "SSL/delete_ssl", &[("domain", "bob.example")]);
    c.uapi_bad("alice", "SSL/delete_key", &[("id", &keys[0])]);
    c.uapi_bad("alice", "SSL/generate_csr", &request(&keys[0]));
    // An administrator who asks about alice's site does not get bob's key either.
    let found = c.call("fetchsslinfo", &[("domain", "alice.example")]);
    assert_eq!(found["data"]["user"], "alice");
    assert_ne!(found["data"]["key"], json!(key));
}
