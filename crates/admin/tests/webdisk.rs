//! The administrator's side of the web disk, against the published shapes.

use panelkeel_proto::{Auth, Op, Reply, Request, webdisk};
use panelkeel_testing::Client;

const USER: (&str, &str) = ("user", "alice");
const PASSWORD: (&str, &str) = ("password", "first-pass");
const ON: (&str, &str) = ("enabledigest", "1");

#[test]
fn digest_sign_in_matches_the_documentation() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), PASSWORD]);
    assert_eq!(c.good("has_digest_auth", &[USER])["data"]["digestauth"], 0);
    c.bad("set_digest_auth", &[USER, PASSWORD]);
    c.bad("set_digest_auth", &[USER, ON, ("password", "wrong")]);
    c.bad("set_digest_auth", &[USER, ON, PASSWORD, ("digestauth", "0")]);
    c.good("set_digest_auth", &[USER, ON, PASSWORD]);
    assert_eq!(c.good("has_digest_auth", &[USER])["data"]["digestauth"], 1);
    c.good("set_digest_auth", &[USER, ("enabledigest", "0"), PASSWORD, ("digestauth", "0")]);
    assert_eq!(c.good("has_digest_auth", &[USER])["data"]["digestauth"], 0);
    c.bad("has_digest_auth", &[("user", "nobody")]);
    c.assert_all_checked(["has_digest_auth", "set_digest_auth"]);
}

#[test]
fn the_web_server_learns_the_encryption() {
    let mut c = Client::new();
    let ask = |c: &Client| {
        let auth = Auth::Nobody { ip: "127.0.0.1".parse().unwrap() };
        match c.broker.0.handle(Request { auth, op: Op::WebDisk(webdisk::Op::Encryption) }, false) {
            Ok(Reply::WebDisk(webdisk::Reply::Encryption(e))) => e,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        (ask(&c).only_newest, ask(&c).ciphers),
        (false, webdisk::CIPHERS.iter().map(|c| c.to_string()).collect())
    );
    let key = ("key", "webdisk_tls_ciphers");
    let two = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256";
    for bad in ["", "ALL", "ECDHE-RSA-AES128-GCM-SHA256", "RC4-SHA:ECDHE-RSA-AES128-GCM-SHA256"] {
        c.bad("set_tweaksetting", &[key, ("value", bad)]);
    }
    c.good("set_tweaksetting", &[key, ("value", two)]);
    c.good("set_tweaksetting", &[("key", "webdisk_tls_protocol"), ("value", "TLSv1.3")]);
    assert_eq!((ask(&c).only_newest, ask(&c).ciphers.join(":")), (true, two.to_owned()));
}
