//! The certificates of the server's own services, against the published shapes.

use panelkeel_proto::setup::Daemon;
use panelkeel_testing::Client;

fn client() -> Client {
    let mut c = Client::new();
    // Null for keys of the other algorithm, for self-signed certificates, and without a chain.
    for f in ["fetch_service_ssl_components", "install_service_ssl_certificate", "reset_service_ssl_certificate"] {
        for field in ["ecdsa_curve_name", "ecdsa_public", "modulus", "modulus_length", "validation_type", "cabundle"] {
            c.accept(f, &format!(".{field}: null"));
        }
    }
    c
}

#[test]
fn certificates_of_services_match_the_documentation() {
    let mut c = client();
    let made = c.good("generatessl", &[("domains", "host.example.com")])["data"].clone();
    let (key, cert) = (made["key"].as_str().unwrap().to_owned(), made["cert"].as_str().unwrap().to_owned());
    assert_eq!(c.good("fetch_service_ssl_components", &[])["data"]["services"], serde_json::json!([]));
    let install = [("service", "cpanel"), ("crt", cert.as_str()), ("key", key.as_str())];
    assert!(c.bad("install_service_ssl_certificate", &install).contains("not set up"));
    c.system(|s| {
        s.setup.certificates =
            [Daemon::Panel, Daemon::Mail, Daemon::Ftp].map(|d| (d, (cert.clone(), key.clone()))).to_vec();
    });
    let all = c.good("fetch_service_ssl_components", &[])["data"]["services"].clone();
    let names: Vec<_> = all.as_array().unwrap().iter().map(|s| s["service"].as_str().unwrap()).collect();
    assert_eq!(names, ["cpanel", "dovecot", "exim", "ftp"]);
    assert_eq!(all[0]["key"], key);
    let done = c.good("install_service_ssl_certificate", &install);
    assert_eq!(done["data"]["certificate_info"]["domains"][0], "host.example.com");
    let bell = [("service", "doorbell"), install[1], install[2]];
    assert!(c.bad("install_service_ssl_certificate", &bell).contains("ftp"));

    let reset = c.good("reset_service_ssl_certificate", &[("service", "dovecot")]);
    assert!(reset["metadata"]["reason"].as_str().unwrap().contains("share"));
    assert_eq!(
        (&reset["data"]["service"], &reset["data"]["certificate_info"]["is_self_signed"]),
        (&"dovecot".into(), &1.into())
    );
    let all = c.good("fetch_service_ssl_components", &[])["data"]["services"].clone();
    assert_eq!(
        (&all[1]["certificate"], &all[2]["certificate"]),
        (&reset["data"]["certificate"], &reset["data"]["certificate"])
    );
    assert_eq!(all[3]["certificate"], cert, "FTP keeps its own");
    c.bad("reset_service_ssl_certificate", &[("service", "doorbell")]);
    c.good("install_service_ssl_certificate", &[("service", "exim"), install[1], install[2]]);

    let named = c.good("sethostname", &[("hostname", "Other.example.com")]);
    let warning = |answer: &serde_json::Value| answer["metadata"]["output"]["warnings"].as_str().unwrap().to_owned();
    assert!(warning(&named).contains("certificate"));
    assert_eq!(c.good("gethostname", &[])["data"]["hostname"], "other.example.com");
    assert!(!warning(&c.good("sethostname", &[("hostname", "host.example.com")])).contains("certificate"));

    let provider = ("provider", "LetsEncrypt");
    let terms = c.good("get_autossl_providers", &[])["data"]["payload"][0]["x_terms_of_service"].clone();
    assert!(c.bad("set_autossl_provider", &[provider]).contains(terms.as_str().unwrap()));
    c.bad("set_autossl_provider", &[("provider", "Other"), ("x_terms_of_service_accepted", "1")]);
    let accepted = ("x_terms_of_service_accepted", terms.as_str().unwrap());
    let done = c.good("set_autossl_provider", &[provider, accepted, ("x_other", "1")]);
    assert!(done["metadata"]["reason"].as_str().unwrap().contains("x_other"));
    c.system(|s| assert_eq!(s.setup.authority, Some(true)));
    c.good("disable_autossl", &[]);
    c.system(|s| assert_eq!(s.setup.authority, Some(false)));

    c.assert_all_checked(panelkeel_admin::setup::FUNCTIONS.iter().map(|(n, _)| *n));
}

#[test]
fn the_answer_says_which_password_of_root_changed() {
    let mut c = client();
    let root = ("user", "root");
    c.bad("passwd", &[root, ("password", "short")]);
    let done = c.good("passwd", &[root, ("password", "a-long-password")]);
    assert!(done["metadata"]["reason"].as_str().unwrap().contains("system's root password is not"));
}
