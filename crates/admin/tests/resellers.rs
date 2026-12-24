//! Resellers: against the published shapes, and against each other.

use panelkeel_admin::{features, packages, resellers};
use panelkeel_testing::Client;
use serde_json::json;

const RESELLER: &str = "mallory";

/// "mallory" and "rita" are resellers. "mine" is mallory's customer, "bob" is rita's, and "dora" belongs to root.
fn client() -> Client {
    let mut c = Client::new();
    for (user, owner) in [("mallory", "root"), ("rita", "root"), ("mine", "mallory"), ("bob", "rita"), ("dora", "root")]
    {
        let reseller = if ["mallory", "rita"].contains(&user) { "1" } else { "0" };
        let domain = format!("{user}.example");
        let password = format!("{user}-password");
        c.good(
            "createacct",
            &[
                ("username", user),
                ("domain", &domain),
                ("password", &password),
                ("owner", owner),
                ("reseller", reseller),
            ],
        );
    }
    c
}

/// Every privilege that a reseller can have except "all".
fn strongest(c: &mut Client, user: &str) {
    let all = c.call("myprivs", &[])["data"]["privileges"][0].clone();
    let names = all
        .as_object()
        .unwrap()
        .keys()
        .filter(|a| !["all", "disallow-shell", "panelkeel-resellers"].contains(&a.as_str()));
    let names: Vec<String> = names.map(|a| format!("acl-{a}")).collect();
    let mut pairs = vec![("reseller", user)];
    pairs.extend(names.iter().map(|n| (n.as_str(), "1")));
    // Not every privilege of the chart is a parameter in the documentation.
    assert_eq!(c.call("setacls", &pairs)["metadata"]["result"], 1);
}

#[test]
fn every_function_matches_the_documentation() {
    let mut c = client();
    // Null without a limit. The documentation says only "integer".
    c.accept("acctcounts", ".limit");
    // The published lists of privileges differ slightly from each other.
    c.accept("listacls", ".privileges");

    assert_eq!(c.good("listresellers", &[])["data"]["reseller"], json!(["mallory", "rita"]));
    let user = ("user", RESELLER);
    c.good("setupreseller", &[("user", "dora"), ("makeowner", "1")]);
    assert_eq!(c.good("accountsummary", &[("user", "dora")])["data"]["acct"][0]["owner"], "dora");
    c.bad("setupreseller", &[("user", "dora")]);
    c.bad("setupreseller", &[("user", "nobody")]);
    c.good("unsetupreseller", &[("user", "dora")]);
    c.bad("unsetupreseller", &[("user", "dora")]);

    // Privileges, one by one and as a saved list.
    let set = c.good("setacls", &[("reseller", RESELLER), ("acl-create-acct", "1"), ("acl-list-accts", "1")]);
    assert_eq!(set["data"]["acl"], json!(["create-acct", "list-accts"]));
    c.good("saveacllist", &[("acllist", "helpers"), ("acl-suspend-acct", "1"), ("acl-kill-acct", "0")]);
    let list = c.good("listacls", &[])["data"]["acl"][0].clone();
    assert_eq!((&list["name"], &list["privileges"]["suspend-acct"]), (&json!("helpers"), &json!(1)));
    assert_eq!(
        c.good("setacls", &[("reseller", RESELLER), ("acllist", "helpers")])["data"]["acl"],
        json!(["suspend-acct"])
    );
    c.bad("setacls", &[("reseller", RESELLER), ("acllist", "helpers"), ("acl-create-acct", "1")]);
    c.bad("setacls", &[("reseller", RESELLER), ("acllist", "others")]);
    c.bad("setacls", &[("reseller", RESELLER), ("acl-create-acct", "0")]);
    c.bad("setacls", &[("reseller", RESELLER), ("acl-no-such", "1")]);
    c.bad("setacls", &[("reseller", "bob"), ("acl-create-acct", "1")]);
    assert!(c.bad("setacls", &[("reseller", RESELLER), ("acl-disallow-shell", "1")]).contains("contradict"));

    // Limits.
    let counts = c.good("acctcounts", &[user])["data"]["reseller"].clone();
    assert_eq!(counts, json!({ "active": 1, "suspended": 0, "limit": null, "user": "mallory" }));
    c.good("acctcounts", &[]);
    c.good(
        "setresellerlimits",
        &[
            user,
            ("enable_account_limit", "1"),
            ("account_limit", "3"),
            ("enable_resource_limits", "1"),
            ("diskspace_limit", "50000"),
            ("bandwidth_limit", "9000000"),
            ("enable_overselling", "1"),
            ("enable_overselling_diskspace", "1"),
            ("enable_package_limits", "1"),
            ("enable_package_limit_numbers", "1"),
        ],
    );
    c.bad("setresellerlimits", &[user, ("enable_account_limit", "1")]);
    assert_eq!(c.good("acctcounts", &[user])["data"]["reseller"]["limit"], 3);
    c.good("setresellerpackagelimit", &[user, ("package", "default"), ("allowed", "1"), ("number", "2")]);
    c.bad("setresellerpackagelimit", &[user, ("package", "missing"), ("allowed", "1")]);
    c.bad("setresellerpackagelimit", &[user, ("number", "2")]);
    // Ours: shows what the others set. Null stands for “no limit”, or none chosen.
    for at in [".account_limit", ".resources", ".main_address", ".addresses"] {
        c.accept("panelkeel_reseller", at);
    }
    let shown = c.good("panelkeel_reseller", &[user])["data"]["reseller"].clone();
    assert_eq!((&shown["privileges"], &shown["account_limit"]), (&json!(["suspend-acct"]), &json!(3)));
    assert_eq!(shown["packages"], json!({ "default": { "allowed": 1, "number": 2 } }));
    assert_eq!((&shown["resources"]["disk_mb"], &shown["resources"]["oversell_disk"]), (&json!(50000), &json!(1)));
    c.bad("panelkeel_reseller", &[("user", "bob")]);
    c.good("setresellerpackagelimit", &[user, ("no_limit", "1")]);

    // Addresses and name servers.
    let address = c.good("getresellerips", &[user])["data"]["ip"][0].as_str().unwrap().to_owned();
    // Documented only for the answer without a restriction.
    c.accept("setresellerips", ".all: missing");
    c.good("setresellerips", &[user, ("delegate", "1"), ("ips", &address)]);
    c.good("setresellerips", &[user, ("delegate", "0")]);
    c.bad("setresellerips", &[user, ("ips", "203.0.113.9")]);
    c.good("setresellermainip", &[user, ("ip", &address)]);
    c.bad("setresellermainip", &[user, ("ip", "203.0.113.9")]);
    c.good("setresellernameservers", &[user, ("nameservers", "ns1.mallory.example,ns2.mallory.example")]);
    c.bad("setresellernameservers", &[user, ("nameservers", "not a name")]);

    // All accounts of a reseller at once.
    let stats = c.good("resellerstats", &[user, ("filter_suspended", "1")])["data"]["reseller"].clone();
    assert_eq!((&stats["diskquota"], &stats["acct"][0]["user"]), (&json!(50000), &json!("mine")));
    c.bad("resellerstats", &[user, ("month", "13")]);
    c.good("suspendreseller", &[user, ("reason", "Overdue"), ("disallow", "1")]);
    c.bad("suspendreseller", &[user]);
    assert_eq!(c.good("listsuspended", &[])["data"]["account"].as_array().unwrap().len(), 2);
    c.good("unsuspendreseller", &[user]);
    c.bad("unsuspendreseller", &[user]);
    c.good("suspendreseller", &[user, ("reseller-only", "1")]);
    let row = c.good("listsuspended", &[])["data"]["account"].as_array().unwrap().clone();
    assert_eq!((row.len(), &row[0]["user"]), (1, &json!("mallory")));
    c.good("unsuspendreseller", &[user, ("reseller-only", "1")]);
    // Not while there are customers.
    assert!(c.bad("removeacct", &[("username", RESELLER)]).contains("owns 1 other"));
    c.good("terminatereseller", &[user, ("terminatereseller", "0")]);
    c.bad("accountsummary", &[("user", "mine")]);
    c.good("terminatereseller", &[user, ("terminatereseller", "1")]);
    c.bad("accountsummary", &[user]);
    assert_eq!(c.good("listresellers", &[])["data"]["reseller"], json!(["rita"]));

    c.good("list_users", &[]);
    assert_eq!(c.good("get_current_users_count", &[])["data"]["users"], 3);
    c.good("get_maximum_users", &[]);
    c.good("editpkg", &[("name", "gold"), ("quota", "700")]);
    c.good("changepackage", &[("user", "bob"), ("pkg", "gold")]);
    c.good("editpkg", &[("name", "gold"), ("maxsql", "7")]);
    let gold = c.good("getpkginfo", &[("pkg", "gold")])["data"]["pkg"].clone();
    assert_eq!((&gold["QUOTA"], &gold["MAXSQL"]), (&json!(700), &json!(7)));
    assert_eq!(c.good("accountsummary", &[("user", "bob")])["data"]["acct"][0]["maxsql"], 7);
    c.bad("getpkginfo", &[("pkg", "missing")]);

    c.assert_all_checked(resellers::FUNCTIONS.iter().chain(packages::FUNCTIONS).map(|(n, _)| *n));
}

/// What a reseller does all day.
#[test]
fn a_reseller_works() {
    let mut c = client();
    strongest(&mut c, RESELLER);
    c.sign_in(RESELLER, "mallory-password");
    let users = |c: &mut Client| -> Vec<String> {
        let all = c.good("listaccts", &[])["data"]["acct"].clone();
        all.as_array().unwrap().iter().map(|a| a["user"].as_str().unwrap().to_owned()).collect()
    };
    // Its own account belongs to root, so it is not among them.
    assert_eq!(users(&mut c), ["mine"]);
    assert_eq!(c.good("addpkg", &[("name", "gold"), ("quota", "500")])["data"]["pkg"], "mallory_gold");
    c.good("createacct", &[("username", "new"), ("domain", "new.example"), ("plan", "gold")]);
    let new = c.good("accountsummary", &[("user", "new")])["data"]["acct"][0].clone();
    assert_eq!((&new["owner"], &new["plan"]), (&json!("mallory"), &json!("mallory_gold")));
    c.good("editpkg", &[("name", "gold"), ("quota", "600")]);
    assert_eq!(c.good("getpkginfo", &[("pkg", "mallory_gold")])["data"]["pkg"]["QUOTA"], 600);
    // For root the short name is another package.
    c.as_root();
    assert_eq!(c.good("editpkg", &[("name", "gold"), ("quota", "1")])["data"]["pkg"], "gold");
    assert_eq!(c.good("getpkginfo", &[("pkg", "mallory_gold")])["data"]["pkg"]["QUOTA"], 600);
    c.good("killpkg", &[("pkgname", "gold")]);
    c.sign_in(RESELLER, "mallory-password");
    c.good("modifyacct", &[("user", "new"), ("QUOTA", "650")]);
    c.good("suspendacct", &[("user", "new")]);
    c.good("unsuspendacct", &[("user", "new")]);
    c.good("passwd", &[("user", "new"), ("password", "another-password")]);
    c.good("create_user_session", &[("user", "new"), ("service", "cpaneld")]);
    c.good("removeacct", &[("username", "new")]);
    assert_eq!(c.good("list_users", &[])["data"]["users"], json!(["mine", "root"]));
    assert_eq!(c.good("get_current_users_count", &[])["data"]["users"], 1);
}

/// Calls every server function there is with every parameter that can name an
/// account, a domain or a database of somebody else.
#[test]
fn a_reseller_gets_nothing_of_others_through_any_function() {
    std::thread::scope(|all| {
        for victim in ["bob", "dora", "rita"] {
            all.spawn(move || attack(victim));
        }
    });
}

fn attack(victim: &str) {
    let mut c = client();
    strongest(&mut c, RESELLER);
    // Things to steal, and words that must not come back.
    for user in ["bob", "dora"] {
        let package = format!("{user}_plan");
        c.good("addpkg", &[("name", &package)]);
        let list = format!("{user}_list");
        c.good("create_featurelist", &[("featurelist", &list)]);
    }
    c.op(panelkeel_proto::Op::Db(panelkeel_proto::db::Op::CreateDatabase {
        account: "bob".into(),
        name: "bob_data".into(),
        prefix_size: 16,
    }));
    let picture = |c: &Client| {
        let all = c.op(panelkeel_proto::Op::ListAccounts { search: None });
        let zones = c.op(panelkeel_proto::Op::Dns(panelkeel_proto::dns::Op::ListZones));
        format!("{all:?} {zones:?}").replace("mallory_mine", "")
    };
    let before = picture(&c);
    c.sign_in(RESELLER, "mallory-password");
    for function in panelkeel_admin::functions() {
        let domain = format!("{victim}.example");
        let package = format!("{victim}_plan");
        let list = format!("{victim}_list");
        let data = format!("{victim}_data");
        let other = format!("{victim}_other");
        for named in ["user", "domain", "zone"] {
            // Everything that a function could want at once, so that it gets as far as it can.
            let mut pairs = vec![
                ("reason", "x"),
                ("password", "stolen-password"),
                ("pass", "stolen-password"),
                ("owner", victim),
                ("OWNER", victim),
                ("plan", &package),
                ("pkg", &package),
                ("pkgname", &package),
                ("featurelist", &list),
                ("features", "{\"mysql\":\"1\"}"),
                ("feature", "mysql"),
                ("oldname", &data),
                ("newname", &other),
                ("service", "cpaneld"),
                ("ip", "192.0.2.1"),
                ("QUOTA", "1"),
                ("quota", "1"),
                ("terminatereseller", "1"),
                ("cpanel.user", victim),
                ("cpanel_jsonapi_user", victim),
                ("cpanel_jsonapi_module", "Mysql"),
                ("cpanel.module", "Mysql"),
                ("cpanel.function", "list_databases"),
                ("line", "1"),
                ("record", "v=spf1 -all"),
            ];
            match named {
                "user" => pairs.extend([
                    ("user", victim),
                    ("username", victim),
                    ("reseller", victim),
                    ("cpuser", victim),
                    ("account", victim),
                ]),
                "domain" => pairs.push(("domain", &domain)),
                _ => pairs.extend([("zone", domain.as_str()), ("domain", &domain), ("name", "x")]),
            }
            let answer = c.call(function, &pairs);
            // Says for each name that there is no such user, also for those that exist.
            let mut data = answer["data"]
                .to_string()
                .replace(&format!("{{\"{victim}\":\"There is no user with this name.\"}}"), "");
            if function == "has_local_authority" {
                // It repeats the name that was asked for, and says that this server has no such zone.
                let nothing = format!(
                    r#""error":"There is no DNS zone “{domain}”.","local_authority":0,"nameservers":[],"zone":null"#
                );
                data = data.replace(&format!(r#""domain":"{domain}",{nothing}"#), "");
            }
            assert!(answer["metadata"]["result"] == 0 || !data.contains(victim), "{function} by {named}: {answer}");
        }
    }
    // The customers' functions, with one of them as the account.
    for function in panelkeel_uapi::functions() {
        let ask = |c: &mut Client, user: &str| {
            let domain = format!("{user}.example");
            let mut pairs = vec![("domain", domain.as_str()), ("password", "stolen-password"), ("name", "mysql")];
            pairs.extend([("email", "box"), ("zone", &domain), ("pattern", "m"), ("type", "all")]);
            c.uapi(user, &function, &pairs).to_string().replace(user, "NAME")
        };
        let answer = ask(&mut c, victim);
        // The same as for an account that does not exist.
        assert_eq!(answer, ask(&mut c, "ghost"), "{function} on {victim}");
    }
    c.as_root();
    assert_eq!(picture(&c), before);
}

#[test]
fn feature_lists_match_the_documentation() {
    let mut c = client();
    // An object with the unknown names as keys, which the published shape cannot say.
    c.accept("update_featurelist", ".invalid_features");
    c.accept("update_featurelist", ".updated_features");
    // Null where the account has no setting of its own.
    c.accept("get_users_features_settings", ".cpuser_setting");

    assert_eq!(c.good("get_feature_names", &[])["data"]["feature"][0]["id"], "addondomains");
    c.good("get_feature_metadata", &[]);
    assert_eq!(c.good("get_featurelists", &[])["data"]["featurelists"], json!(["Mail Only", "default", "disabled"]));
    c.good("create_featurelist", &[("featurelist", "small")]);
    c.bad("create_featurelist", &[("featurelist", "small")]);
    c.good("create_featurelist", &[("featurelist", "small"), ("overwrite", "1")]);
    assert_eq!(
        c.good("read_featurelist", &[("featurelist", "small")])["data"]["features"]["mysql"],
        0,
        "what is not named is off"
    );
    let answer = c.call("update_featurelist", &[("featurelist", "small"), ("popaccts", "1"), ("no_such_tool", "1")]);
    assert_eq!(answer["data"]["invalid_features"], json!([{ "no_such_tool": 0 }]));
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("no_such_tool"));
    c.good("update_featurelist", &[("featurelist", "small")]);
    let answer = c.call("update_featurelist", &[("featurelist", "small"), ("popaccts", "1")]);
    assert_eq!(answer["data"]["updated_features"]["popaccts"], 1);
    c.good("get_available_featurelists", &[]);
    c.good("get_featurelist_data", &[("featurelist", "small")]);
    c.bad("get_featurelist_data", &[("featurelist", "missing")]);

    c.good("addpkg", &[("name", "tiny"), ("featurelist", "small")]);
    c.bad("addpkg", &[("name", "other"), ("featurelist", "missing")]);
    c.bad("addpkg", &[("name", "other"), ("featurelist", "disabled")]);
    c.good("changepackage", &[("user", "bob"), ("pkg", "tiny")]);
    let has = |c: &mut Client, feature: &str| {
        c.good("verify_user_has_feature", &[("user", "bob"), ("feature", feature)])["data"]["has_feature"] == 1
    };
    assert!(has(&mut c, "popaccts") && !has(&mut c, "mysql"));
    c.good("add_override_features_for_user", &[("user", "bob"), ("features", "{\"mysql\":\"1\"}")]);
    assert!(has(&mut c, "mysql"));
    let rows = c.good("get_users_features_settings", &[("user", "bob"), ("feature", "mysql")]);
    assert_eq!(
        rows["data"]["users_features_settings"],
        json!([{ "user": "bob", "feature": "mysql", "feature_list": "small", "feature_list_setting": 0,
            "cpuser_setting": 1 }])
    );
    c.good("remove_override_features_for_user", &[("user", "bob"), ("features", "[\"mysql\"]")]);
    assert!(!has(&mut c, "mysql"));
    c.bad("add_override_features_for_user", &[("user", "bob"), ("features", "{\"nothing\":\"1\"}")]);
    c.bad("add_override_features_for_user", &[("user", "bob"), ("features", "mysql")]);

    // Its packages and accounts go back to the default list.
    c.good("delete_featurelist", &[("featurelist", "small")]);
    c.bad("delete_featurelist", &[("featurelist", "small")]);
    c.bad("delete_featurelist", &[("featurelist", "default")]);
    assert!(has(&mut c, "mysql"));
    c.assert_all_checked(features::FUNCTIONS.iter().map(|(n, _)| *n));
}
