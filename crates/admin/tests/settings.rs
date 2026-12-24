//! Settings of the whole server, against the published shapes.

use panelkeel_proto::{Auth, Failure, Op, Request, domains};
use panelkeel_testing::Client;

#[test]
fn settings_match_the_documentation() {
    let mut c = Client::new();
    let value = |c: &mut Client| {
        c.good("get_tweaksetting", &[("key", "create_account_spf")])["data"]["tweaksetting"]["value"].clone()
    };
    assert_eq!(value(&mut c), "1");
    c.good("set_tweaksetting", &[("module", "Main"), ("key", "create_account_spf"), ("value", "0")]);
    assert_eq!(value(&mut c), "0");
    c.bad("set_tweaksetting", &[("key", "create_account_spf"), ("value", "perhaps")]);
    c.bad("set_tweaksetting", &[("key", "create_account_spf")]);
    assert_eq!(value(&mut c), "0");

    // What is always the same, what makes no sense here, and what is not built.
    let reason = c.bad("set_tweaksetting", &[("key", "csp"), ("value", "0")]);
    assert!(reason.contains("always “1”"), "{reason}");
    assert_eq!(c.good("get_tweaksetting", &[("key", "csp")])["data"]["tweaksetting"]["value"], "1");
    for (key, why) in [("maxmem", "cannot be set"), ("loadthreshold", "no effect")] {
        let reason = c.bad("set_tweaksetting", &[("key", key), ("value", "1")]);
        assert!(reason.contains(why), "{reason}");
        c.bad("get_tweaksetting", &[("key", key)]);
    }
    c.bad("get_tweaksetting", &[("module", "Mail"), ("key", "create_account_spf")]);
    c.bad("get_tweaksetting", &[("module", "Other"), ("key", "create_account_spf")]);

    // The mail part reads it, and DMARC needs it too.
    let made = c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("spf", "1")]);
    let raw = made["metadata"]["output"]["raw"].as_str().unwrap();
    assert!(raw.contains("Not applied: spf: The server's settings"), "{raw}");
    let states = ["dkims", "spfs", "dmarcs"].map(|n| {
        let function = format!("EmailAuth/validate_current_{n}");
        c.uapi("alice", &function, &[("domain", "alice.example")])["data"][0]["state"].clone()
    });
    assert_eq!(states, ["VALID", "MISSING", "MISSING"]);

    // The domains part reads this one, for customers only.
    let add = |c: &Client| {
        let (account, domain) = ("alice".into(), "shop.server.example.com".into());
        let op = Op::Domains(domains::Op::AddAlias { account, domain, on: None });
        c.broker.0.handle_local_user(Request { auth: Auth::LocalUser, op }, 1001)
    };
    c.good("addpkg", &[("name", "wide"), ("maxpark", "2")]);
    c.good("changepackage", &[("user", "alice"), ("pkg", "wide")]);
    assert_eq!(add(&c).unwrap_err(), Failure::Rejected("This domain belongs to the server.".into()));
    c.good("set_tweaksetting", &[("key", "allowparkhostnamedomainsubdomains"), ("value", "1")]);
    add(&c).unwrap();

    // Only resellers get the shell, and only after it was allowed.
    let shell = |c: &mut Client, on: u8, user: &str| {
        let value = on.to_string();
        c.good("set_tweaksetting", &[("key", "api_shell"), ("value", value.as_str())]);
        let asked = c.uapi(user, "Variables/get_server_information", &[("name", "api_shell")]);
        asked["data"]["api_shell"].as_i64()
    };
    c.good("createacct", &[("username", "seller"), ("domain", "seller.example"), ("reseller", "1")]);
    c.good("createacct", &[("username", "plain"), ("domain", "plain.example")]);
    let all = [(0, "seller"), (1, "plain"), (1, "seller")].map(|(on, user)| shell(&mut c, on, user));
    assert_eq!(all, [Some(0), Some(0), Some(1)]);

    c.assert_all_checked(panelkeel_admin::settings::FUNCTIONS.iter().map(|(n, _)| *n));
}
