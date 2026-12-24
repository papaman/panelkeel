//! The security functions of customers, against the published shapes.

use panelkeel_broker::security::twofactor::code_at;
use panelkeel_testing::Client;
use panelkeel_uapi::security::*;
use serde_json::json;

fn client() -> Client {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("modifyacct", &[("user", "alice"), ("HASSHELL", "1")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

#[test]
fn everything_matches_the_documentation() {
    let mut c = client();
    let ip = |ip| [("ip", ip)];
    assert_eq!(c.uapi_good("alice", "BlockIP/add_ip", &ip("203.0.113.0-203.0.113.1")), json!(["203.0.113.0/31"]));
    let all =
        json!([{ "ip": "203.0.113.0/31", "range": "203.0.113.0/31", "start": "203.0.113.0", "end": "203.0.113.1" }]);
    assert_eq!(c.uapi_good("alice", "DenyIp/listdenyips", &[]), all);
    assert_eq!(c.uapi_good("bob", "DenyIp/listdenyips", &[]), json!([]));
    c.uapi_bad("alice", "BlockIP/add_ip", &ip("example.com"));
    c.uapi_bad("bob", "BlockIP/remove_ip", &ip("203.0.113.0/31"));
    assert_eq!(c.uapi_good("alice", "BlockIP/remove_ip", &ip("203.0.113.0/31")), json!(["203.0.113.0/31"]));

    // Documented only for errors.
    for name in ["disable_all_domains", "enable_all_domains"] {
        c.accept(&format!("ModSecurity/{name}"), ".exception: missing");
    }
    for name in ["disable_domains", "enable_domains"] {
        c.accept(&format!("ModSecurity/{name}"), "fits none of the documented types");
    }
    let domain = [("domains", "alice.example")];
    assert_eq!(c.uapi_good("alice", "ModSecurity/disable_domains", &domain)[0]["enabled"], 0);
    c.uapi_bad("bob", "ModSecurity/disable_domains", &domain);
    let list = c.uapi("alice", "ModSecurity/list_domains", &[]);
    assert_eq!(list["metadata"]["modsec"], json!({ "total_enabled": 0, "total_disabled": 1 }));
    c.uapi_good("alice", "ModSecurity/list_domains", &[]);
    assert_eq!(c.uapi_good("alice", "ModSecurity/enable_domains", &domain)[0]["enabled"], 1);
    assert_eq!(c.uapi_good("alice", "ModSecurity/disable_all_domains", &[])[0]["enabled"], 0);
    c.uapi_good("alice", "ModSecurity/enable_all_domains", &[]);
    c.uapi_good("alice", "ModSecurity/has_modsecurity_installed", &[]);

    c.good("setminimumpasswordstrengths", &[("default", "30"), ("virtual", "50")]);
    let strength = |c: &mut Client, app| {
        c.uapi_good("alice", "PasswdStrength/get_required_strength", &[("app", app)])["strength"].clone()
    };
    assert_eq!((strength(&mut c, "webdisk"), strength(&mut c, "mysql")), (json!(50), json!(30)));
    c.uapi_bad("alice", "PasswdStrength/get_required_strength", &[("app", "nonsense")]);

    let shell = c.uapi_good("alice", "SSH/get_shell", &[]);
    assert_eq!(shell, json!({ "has_terminal_access": true, "shell": "/usr/libexec/panelkeel/jailshell" }));
    assert_eq!(c.uapi_good("bob", "SSH/get_shell", &[])["has_terminal_access"], false);
    let set = |c: &mut Client, shell| {
        c.good("modifyacct", &[("user", "alice"), ("shell", shell)])["data"]["setshell"].clone()
    };
    assert_eq!(set(&mut c, "/bin/bash"), "/bin/bash");
    assert_eq!(set(&mut c, "/opt/other/bin/jailshell"), "/usr/libexec/panelkeel/jailshell");
    assert_eq!(set(&mut c, "/usr/sbin/nologin"), "/usr/sbin/nologin");
    c.bad("modifyacct", &[("user", "alice"), ("shell", "/bin/zsh")]);

    let new = c.uapi_good("alice", "TwoFactorAuth/generate_user_configuration", &[]);
    let secret = new["secret"].as_str().unwrap().to_owned();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let good = [("secret", secret.as_str()), ("tfa_token", &code_at(&secret, now))];
    c.uapi_bad("alice", "TwoFactorAuth/set_user_configuration", &[good[0], ("tfa_token", "1")]);
    c.uapi_good("alice", "TwoFactorAuth/set_user_configuration", &good);
    let on =
        |c: &mut Client, user| c.uapi_good(user, "TwoFactorAuth/get_user_configuration", &[])["is_enabled"].clone();
    assert_eq!((on(&mut c, "alice"), on(&mut c, "bob")), (json!(1), json!(0)));
    c.uapi_good("alice", "TwoFactorAuth/remove_user_configuration", &[]);
    c.uapi_bad("alice", "TwoFactorAuth/remove_user_configuration", &[]);
    assert_eq!(on(&mut c, "alice"), json!(0));

    for (module, functions) in [
        ("BlockIP", BLOCK_IP),
        ("DenyIp", DENY_IP),
        ("ModSecurity", MOD_SECURITY),
        ("PasswdStrength", PASSWD_STRENGTH),
        ("TwoFactorAuth", TWO_FACTOR_AUTH),
    ] {
        // The one for team users is tried in people.rs.
        let here = functions.iter().filter(|(n, _)| *n != "get_team_user_configuration");
        let names: Vec<String> = here.map(|(n, _)| format!("{module}/{n}")).collect();
        c.assert_all_checked(names.iter().map(String::as_str));
    }
}
