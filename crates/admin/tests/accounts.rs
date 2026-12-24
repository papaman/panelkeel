//! Account enhancements, package extensions, forced password changes, tokens, the look of the customers' screens and
//! saved preferences, against the published shapes. And everything that can be chosen for one new account.

use panelkeel_admin::accounts;
use panelkeel_proto::accounts::Extension;
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    for (user, reseller) in [("alice", "0"), ("rita", "1")] {
        let (domain, password) = (format!("{user}.example"), format!("{user}-password"));
        let account = [("username", user), ("domain", &domain), ("password", &password), ("reseller", reseller)];
        c.good("createacct", &account);
    }
    c
}

fn extension(c: &Client, name: &str, defaults: &[(&str, &str)]) {
    let defaults = defaults.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let form = format!("<p id=\"{name}\">[% data %]</p>");
    c.system(|s| drop(s.accounts.extensions.insert(name.into(), Extension { label: name.into(), defaults, form })));
}

fn tools_for_many_accounts(c: &mut Client) {
    c.good("panelkeel_set_demo", &[("user", "alice"), ("demo", "1")]);
    assert_eq!(c.good("panelkeel_demos", &[])["data"]["users"], json!(["alice"]));
    c.bad("panelkeel_set_demo", &[("user", "rita"), ("demo", "1")]);
    c.good("panelkeel_set_demo", &[("user", "alice"), ("demo", "0")]);
    assert_eq!(c.good("panelkeel_over_traffic", &[])["data"]["users"], json!([]));
    c.good("panelkeel_reopen_websites", &[]);
    // Documented as a number, and as null in the description.
    c.accept("list_accounts_retention", ".retention_days");
    let all = c.good("list_accounts_retention", &[])["data"].clone();
    assert_eq!(all["default_retention"], 0, "documented: saved logs stay");
    assert!(all["accounts"].as_array().unwrap().iter().all(|a| a["using_default"] == true), "{all}");

    assert_eq!(c.good("panelkeel_notices", &[])["data"]["notices"].as_array().unwrap().len(), 3);
    let changed = c.good("panelkeel_set_notice", &[("notice", "traffic"), ("text", "Later")])["data"].clone();
    assert_eq!(
        changed["notices"][2],
        json!({ "notice": "traffic", "text": "Later", "original": false, "page": "Later" })
    );
    c.bad("panelkeel_set_notice", &[("notice", "traffic"), ("text", "[% INCLUDE x %]")]);
    c.bad("panelkeel_set_notice", &[("notice", "moving")]);
    c.good("panelkeel_set_notice", &[("notice", "traffic")]);

    let letter = [("to", "all"), ("sender", "a@b.example"), ("subject", "Hello"), ("text", "Hi")];
    let readers = c.good("panelkeel_write_to", &letter)["data"]["readers"].clone();
    assert!(readers.as_array().unwrap().iter().all(|r| r["sent"] == false), "{readers}");
    c.bad("panelkeel_write_to", &[("to", "everyone"), letter[1], letter[2], letter[3]]);
    c.bad("panelkeel_write_to", &[letter[0], ("sender", "nobody"), letter[2], letter[3]]);
    c.bad("panelkeel_set_root_password", &[("password", "x\ny")]);
    c.good("panelkeel_set_root_password", &[("password", "a-long-new-password")]);
}

#[test]
fn every_function_matches_the_documentation() {
    let mut c = client();
    tools_for_many_accounts(&mut c);
    // Documented as one object, although there can be many.
    c.accept("list_account_enhancements", ".enhancements");
    c.accept("matchpkgs", ".data.pkg");
    // The documented shape shows one example entry, whose name is made up.
    c.accept("personalization_get", ".personalization");

    // Enhancements.
    c.good("create_account_enhancement", &[("name", "Fast 5000"), ("id", "fast-cache")]);
    c.bad("create_account_enhancement", &[("name", "Fast 5000"), ("id", "other")]);
    c.bad("create_account_enhancement", &[("name", "x"), ("id", "no spaces please")]);
    let changed = c.good("modify_account_enhancement", &[("name", "Fast 5000"), ("id", "faster")]);
    assert_eq!(changed["data"], json!({ "id": "faster", "name": "Fast 5000" }));
    c.bad("modify_account_enhancement", &[("name", "nothing")]);
    let all = c.good("list_account_enhancements", &[]);
    assert_eq!(all["data"]["enhancements"], json!([{ "id": "faster", "name": "Fast 5000" }]));
    let both = [("account", "alice"), ("name", "Fast 5000")];
    c.good("assign_account_enhancement", &both);
    c.good("unassign_account_enhancement", &both);
    c.bad("unassign_account_enhancement", &both);
    c.bad("assign_account_enhancement", &[("account", "nobody"), ("name", "Fast 5000")]);
    let limit = |v| [("account", "rita"), ("id", "faster"), ("limited", "1"), ("limit", v)];
    c.good("set_enhancement_limit", &limit("3"));
    c.bad("set_enhancement_limit", &limit("many"));
    c.bad("set_enhancement_limit", &[("account", "alice"), ("id", "faster"), ("limited", "0")]);
    let limits = |c: &mut Client| c.good("list_enhancement_limits", &[("account", "rita")])["data"]["limits"].clone();
    assert_eq!(limits(&mut c), json!({ "faster": 3 }));
    c.good("set_enhancement_limit", &[("account", "rita"), ("id", "faster"), ("limited", "0")]);
    assert_eq!(limits(&mut c), json!({ "faster": null }));

    // Package extensions.
    extension(&c, "shop", &[("SHOP_SIZE", "10"), ("SHOP_NAME", "")]);
    extension(&c, "cloud", &[]);
    c.good("addpkg", &[("name", "gold")]);
    c.good("addpkgext", &[("name", "gold"), ("_PACKAGE_EXTENSIONS", "shop cloud")]);
    c.bad("addpkgext", &[("name", "gold"), ("_PACKAGE_EXTENSIONS", "Shop")]);
    c.bad("addpkgext", &[("name", "lead"), ("_PACKAGE_EXTENSIONS", "shop")]);
    let form = c.good("_getpkgextensionform", &[("pkg", "gold")])["data"]["html"].to_string();
    assert!(form.contains("shop") && form.contains("cloud"), "{form}");
    c.good("delpkgext", &[("name", "gold"), ("_DELETE_EXTENSIONS", "cloud")]);
    c.bad("delpkgext", &[("name", "gold"), ("_DELETE_EXTENSIONS", "cloud")]);
    assert!(c.call("_getpkgextensionform", &[("pkg", "default")])["data"].is_null());
    let names = |v: Value| -> Vec<String> {
        v["data"]["pkg"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap().into()).collect()
    };
    assert_eq!(names(c.good("matchpkgs", &[])), ["default", "gold"]);
    assert_eq!(names(c.good("matchpkgs", &[("_PACKAGE_EXTENSIONS", "'shop'")])), ["gold"]);
    assert_eq!(names(c.good("matchpkgs", &[("HASSHELL", "1")])).len(), 0);
    c.bad("matchpkgs", &[("SIZE", "1")]);

    // Passwords and tokens.
    let answer = c.good("forcepasswordchange", &[("users_json", r#"{"alice":1,"rita":0}"#)]);
    assert_eq!(answer["data"]["updated"], json!(["alice"]));
    assert_eq!(c.good("panelkeel_must_change_password", &[])["data"]["users"], json!(["alice"]));
    c.bad("forcepasswordchange", &[("users_json", "alice")]);
    let e = c.bad("forcepasswordchange", &[("users_json", r#"{"nobody":1,"rita":1}"#)]);
    assert!(e.contains("Done for rita"), "{e}");
    c.good("passwd", &[("user", "alice"), ("password", "a-new-password-1")]);
    assert_eq!(c.good("panelkeel_must_change_password", &[])["data"]["users"], json!(["rita"]));

    let token = c.good("api_token_create", &[("token_name", "one"), ("acl", "list-accts")])["data"]["token"].clone();
    let token = token.as_str().unwrap();
    let change = [("token_name", "one"), ("new_name", "two"), ("whitelist_ip", "192.0.2.0/24")];
    let changed = c.good("api_token_update", &change)["data"].clone();
    assert_eq!((&changed["name"], &changed["whitelist_ips"]), (&json!("two"), &json!(["192.0.2.0/24"])));
    c.bad("api_token_update", &change);
    c.bad("api_token_update", &[("token_name", "two"), ("expires_at", "5")]);
    c.good("api_token_update", &[("token_name", "two"), ("whitelist_ip", "any"), ("acl", "list-accts")]);
    // Documented without the form of its data.
    c.accept("api_token_get_details", ".data");
    let found = c.good("api_token_get_details", &[("token", token)])["data"].clone();
    assert_eq!((&found["name"], &found["acls"]), (&json!("two"), &json!(["list-accts"])));
    c.bad("api_token_get_details", &[("token", "wrong")]);
    let old = c.good("accesshash", &[("user", "root"), ("generate", "1")])["data"]["accesshash"].clone();
    let new = c.good("accesshash", &[("user", "root"), ("generate", "1")])["data"]["accesshash"].clone();
    assert_ne!(old, new);
    c.bad("api_token_get_details", &[("token", old.as_str().unwrap())]);
    c.bad("accesshash", &[("user", "root"), ("generate", "0")]);
    c.bad("accesshash", &[("user", "rita"), ("generate", "1")]);

    // The look of the customers' screens.
    let which = [("application", "cpanel"), ("theme", "jupiter")];
    let look = json!({ "brand": { "colors": { "primary": "#961218", "link": "" } },
        "help": { "url": "https://help.example/" } });
    let save = |look: &str, c: &mut Client| {
        let mut all = which.to_vec();
        all.push(("data", look));
        c.call("update_customizations", &all)["metadata"]["result"].clone()
    };
    let mut all = which.to_vec();
    let look = look.to_string();
    all.push(("data", &look));
    c.good("update_customizations", &all);
    let now = c.good("retrieve_customizations", &which)["data"].clone();
    assert_eq!(now["brand"]["colors"]["primary"], "#961218");
    assert_eq!(save(&now.to_string(), &mut c), 1, "what was read can be sent back");
    for wrong in ["{", "[]", r#"{"brand":{"company":"x"}}"#, r#"{"help":{"url":"javascript:1"}}"#] {
        assert_eq!(save(wrong, &mut c), 0, "{wrong}");
    }
    c.good("delete_customizations", &[which[0], which[1], ("path", "brand.colors.primary")]);
    let now = c.good("retrieve_customizations", &which)["data"].clone();
    assert_eq!(
        (&now["brand"]["colors"]["primary"], &now["help"]["url"]),
        (&json!(""), &json!("https://help.example/"))
    );
    c.good("set_public_contact", &[("name", "Example Hosting"), ("url", "https://hosting.example")]);
    c.good("set_public_contact", &[("name", "Example")]);
    let contact = c.good("get_public_contact", &[])["data"].clone();
    assert_eq!(contact, json!({ "name": "Example", "url": "https://hosting.example" }));
    c.good("panelkeel_set_news", &[("customers", "Work on Sunday."), ("resellers", "New prices.")]);
    assert_eq!(c.good("panelkeel_news", &[])["data"]["resellers"], "New prices.");

    // Saved preferences.
    let set = [("store", "drinks"), ("personalization", r#"{"coffee":"hot","cups":2}"#)];
    assert_eq!(c.good("personalization_set", &set)["data"]["personalization"]["cups"]["value"], "2");
    let got = c.good("personalization_get", &[("store", "drinks"), ("names", r#"["coffee","tea"]"#)]);
    let got = &got["data"]["personalization"];
    assert_eq!((&got["coffee"]["value"], &got["tea"]["value"]), (&json!("hot"), &Value::Null));
    c.good("set_scoped_userdata", &[("scope", "look"), ("key", "theme"), ("value", "dark")]);
    let both = c.good("set_scoped_userdata", &[("scope", "look"), ("json", r#"{"rows":50}"#)])["data"].clone();
    assert_eq!(both, json!({ "theme": "dark", "rows": "50" }));
    assert_eq!(c.good("get_scoped_userdata", &[("scope", "look")])["data"], both);
    assert_eq!(c.good("get_scoped_userdata", &[("scope", "drinks")])["data"], json!({}));
    c.bad("set_scoped_userdata", &[("scope", "look"), ("json", "{}"), ("key", "x")]);

    // The rest.
    c.good("get_homedir_roots", &[]);
    c.good("panelkeel_home_roots", &[]);
    c.good("panelkeel_package_extensions", &[]);
    assert_eq!(c.good("has_mycnf_for_cpuser", &[("user", "alice")])["data"]["has_mycnf_for_cpuser"], 0);
    c.good("suspendacct", &[("user", "alice"), ("disallowun", "1")]);
    assert_eq!(c.good("listlockedaccounts", &[])["data"]["account"], json!(["alice"]));
    let lists = c.good("get_featurelists_by_package_types", &[])["data"]["package_types_feature_lists"].clone();
    assert!(lists["standard"].as_array().unwrap().contains(&json!("default")), "{lists}");
    let uid = c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0]["uid"].to_string();
    c.bad("untrack_acct_id", &[("uid", &uid)]);
    c.bad("untrack_acct_id", &[]);
    c.good("removeacct", &[("username", "alice")]);
    // The pretended system finds files of every number.
    c.bad("untrack_acct_id", &[("uid", &uid)]);
    c.good("untrack_acct_id", &[("uid", &uid), ("gid", &uid), ("check_quota", "0")]);
    c.good("createacct", &[("username", "again"), ("domain", "again.example"), ("uid", &uid)]);

    let answer = c.good("batch", &[("command", "version"), ("command-1", "accountsummary?user=rita")]);
    assert_eq!(answer["data"]["result"][1]["data"]["acct"][0]["domain"], "rita.example");
    let wrong =
        [("command", "accountsummary?user=nobody"), ("command", "version"), ("command", "batch?command=version")];
    let answer = c.call("batch", &wrong);
    assert_eq!(
        (&answer["metadata"]["result"], &answer["data"]["result"][1]["metadata"]["result"]),
        (&json!(0), &json!(1))
    );
    let stopped = c.call("batch", &[wrong[0], wrong[1], ("abort_on_error", "1")]);
    assert_eq!(stopped["data"]["result"].as_array().unwrap().len(), 1);

    c.good("delete_account_enhancement", &[("name", "Fast 5000")]);
    c.bad("delete_account_enhancement", &[("name", "Fast 5000")]);
    c.good("panelkeel_move_home", &[("user", "rita"), ("root", "/home2")]);
    c.assert_all_checked(accounts::FUNCTIONS.iter().chain(accounts::OWN).map(|(n, _)| *n));
}

#[test]
fn a_new_account_gets_what_was_chosen_for_it_alone() {
    let mut c = client();
    c.good("create_account_enhancement", &[("name", "Fast 5000"), ("id", "fast")]);
    let all = [
        ("username", "carl"),
        ("domain", "carl.example"),
        ("quota", "0"),
        ("maxaddon", "0"),
        ("maxpop", "0"),
        ("maxsub", "unlimited"),
        ("maxsql", "7"),
        ("hasshell", "1"),
        ("cgi", "0"),
        ("language", "el"),
        ("homedir", "/home2/carl"),
        ("account_enhancements", "Fast 5000"),
        ("pkgname", "carls"),
        ("savepkg", "1"),
        ("frontpage", "1"),
        ("useregns", "1"),
    ];
    let answer = c.good("createacct", &all);
    let raw = answer["metadata"]["output"]["raw"].as_str().unwrap();
    assert!(raw.contains("Not applied by this version: frontpage, useregns\n"), "{raw}");
    assert!(raw.contains("HomeRoot: /home2\n") && answer["data"]["package"] == "carls", "{answer}");
    let row = c.good("accountsummary", &[("user", "carl")])["data"]["acct"][0].clone();
    assert_eq!(
        (&row["disklimit"], &row["maxpop"], &row["maxsub"]),
        (&json!("unlimited"), &json!("unlimited"), &json!("unlimited"))
    );
    assert_eq!((&row["maxaddons"], &row["maxsql"], &row["plan"]), (&json!(0), &json!(7), &json!("carls")));
    let package = c.good("getpkginfo", &[("pkg", "carls")])["data"]["pkg"].clone();
    assert_eq!((&package["MAXSQL"], &package["LANG"], &package["CGI"]), (&json!(7), &json!("el"), &json!(0)));
    let file = c.good("modifyacct", &[("user", "carl")])["data"]["cpuser"].clone();
    assert_eq!(file["ACCOUNT_ENHANCEMENTS"], "Fast 5000");

    let mut wrong = |more: &[(&str, &str)]| {
        let mut all = vec![("username", "dan"), ("domain", "dan.example")];
        all.extend(more);
        c.bad("createacct", &all)
    };
    wrong(&[("maxsql", "-1")]);
    wrong(&[("mailbox_format", "mdbox")]);
    wrong(&[("mail_node_alias", "other")]);
    wrong(&[("uid", "2000"), ("gid", "2001")]);
    wrong(&[("uid", "5")]);
    wrong(&[("homedir", "/etc/dan")]);
    wrong(&[("homedir", "/home/other")]);
    wrong(&[("customip", "198.51.100.1")]);
    wrong(&[("ip", "y")]);
    wrong(&[("account_enhancements", "Slow")]);
    wrong(&[("pkgname", "carls")]);
    wrong(&[("max_team_users", "1000")]);
    assert!(c.call("accountsummary", &[("user", "dan")])["metadata"]["result"] == 0);
}

#[test]
fn packages_carry_the_settings_of_their_extensions_to_accounts() {
    let mut c = client();
    extension(&c, "shop", &[("SHOP_SIZE", "10"), ("SHOP_NAME", "")]);
    // The settings of an extension are parameters, whose names only the extension knows.
    let made =
        c.call("addpkg", &[("name", "gold"), ("_PACKAGE_EXTENSIONS", "shop"), ("SHOP_SIZE", "20"), ("frontpage", "1")]);
    assert_eq!(made["metadata"]["reason"], "OK (without effect here: frontpage)");
    let info = c.call("getpkginfo", &[("pkg", "gold")])["data"]["pkg"].clone();
    assert_eq!((&info["_PACKAGE_EXTENSIONS"], &info["SHOP_SIZE"]), (&json!("shop"), &json!("20")));
    c.good("createacct", &[("username", "carl"), ("domain", "carl.example"), ("plan", "gold")]);
    let file =
        |c: &mut Client, more: (&str, &str)| c.call("modifyacct", &[("user", "carl"), more])["data"]["cpuser"].clone();
    assert_eq!(file(&mut c, ("QUOTA", "5"))["SHOP_SIZE"], "20");
    assert_eq!(file(&mut c, ("SHOP_SIZE", "30"))["SHOP_SIZE"], "30");
    // A change of the package reaches its accounts, except for what one of them has for itself.
    c.call("editpkg", &[("name", "gold"), ("SHOP_NAME", "Big")]);
    let now = file(&mut c, ("QUOTA", "6"));
    assert_eq!((&now["SHOP_SIZE"], &now["SHOP_NAME"]), (&json!("30"), &json!("Big")));
    assert_eq!(file(&mut c, ("remove_missing_extensions", "shop"))["_PACKAGE_EXTENSIONS"], "");
    c.good("editpkg", &[("name", "gold"), ("_PACKAGE_EXTENSIONS", "")]);
    assert_eq!(c.good("getpkginfo", &[("pkg", "gold")])["data"]["pkg"]["_PACKAGE_EXTENSIONS"], "");
}

#[test]
fn several_accounts_are_changed_at_once() {
    let mut c = client();
    let all = [("user", "alice"), ("user-1", "rita"), ("QUOTA", "70"), ("STARTDATE", "1549471343"), ("BACKUP", "0")];
    let answer = c.good("massmodifyacct", &all);
    assert_eq!(answer["data"]["payload"][1]["extended"]["cpuser"]["STARTDATE"], "1549471343");
    for user in ["alice", "rita"] {
        let row = c.good("accountsummary", &[("user", user)])["data"]["acct"][0].clone();
        assert_eq!((&row["disklimit"], &row["backup"]), (&json!(70), &json!(0)));
    }
    let answer = c.call("massmodifyacct", &[("user", "alice"), ("user", "nobody"), ("QUOTA", "80")]);
    assert_eq!(answer["metadata"]["result"], 0);
    let results: Vec<_> = answer["data"]["payload"].as_array().unwrap().iter().map(|p| p["result"].clone()).collect();
    assert_eq!(results, [1, 0]);
    c.bad("massmodifyacct", &[("QUOTA", "80")]);
}

#[test]
fn mail_settings_of_an_account_follow() {
    let mut c = client();
    for (on, text) in [("0", false), ("1", true)] {
        let all = [("user", "alice"), ("HASDKIM", on), ("HASSPF", on), ("HASDMARC", on)];
        c.good("modifyacct", &all);
        let zone = c.good("dumpzone", &[("domain", "alice.example")]).to_string();
        for record in ["v=spf1", "v=DMARC1", "v=DKIM1"] {
            assert_eq!(zone.contains(record), text, "{record}: {zone}");
        }
    }
    c.good("modifyacct", &[("user", "alice"), ("OUTGOING_EMAIL_SUSPENDED", "1")]);
    assert_eq!(c.good("accountsummary", &[("user", "alice")])["data"]["acct"][0]["outgoing_mail_suspended"], 1);
    c.bad("modifyacct", &[("user", "alice"), ("update_existing_email_account_quotas", "1")]);
}

#[test]
fn other_accounts_and_resellers_stay_out() {
    let mut c = client();
    c.good("create_account_enhancement", &[("name", "Fast"), ("id", "fast")]);
    c.good(
        "setacls",
        &[
            ("reseller", "rita"),
            ("acl-create-acct", "1"),
            ("acl-list-accts", "1"),
            ("acl-passwd", "1"),
            ("acl-edit-account", "1"),
        ],
    );
    c.sign_in("rita", "rita-password");
    for (function, more) in [
        ("assign_account_enhancement", vec![("account", "alice"), ("name", "Fast")]),
        ("create_account_enhancement", vec![("name", "Slow"), ("id", "slow")]),
        ("delete_account_enhancement", vec![("name", "Fast")]),
        ("set_enhancement_limit", vec![("account", "rita"), ("id", "fast"), ("limited", "0")]),
        ("forcepasswordchange", vec![("users_json", r#"{"alice":1}"#)]),
        ("has_mycnf_for_cpuser", vec![("user", "alice")]),
        ("untrack_acct_id", vec![("uid", "1001")]),
        ("get_homedir_roots", vec![]),
        ("panelkeel_move_home", vec![("user", "alice"), ("root", "/home2")]),
        ("panelkeel_set_news", vec![("resellers", "x")]),
        ("massmodifyacct", vec![("user", "alice"), ("QUOTA", "1")]),
        ("batch", vec![("command", "removeacct?username=alice")]),
        ("createacct", vec![("username", "eve"), ("domain", "eve.example"), ("homedir", "/home2/eve")]),
        ("createacct", vec![("username", "eve"), ("domain", "eve.example"), ("uid", "3000")]),
        ("createacct", vec![("username", "eve"), ("domain", "eve.example"), ("account_enhancements", "Fast")]),
        ("createacct", vec![("username", "eve"), ("domain", "eve.example"), ("pkgname", "mine")]),
        ("update_customizations", vec![("application", "cpanel"), ("theme", "jupiter"), ("data", "{}")]),
    ] {
        let answer = c.call(function, &more);
        assert_eq!(answer["metadata"]["result"], 0, "{function}: {answer}");
    }
}
