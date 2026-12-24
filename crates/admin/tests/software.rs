//! Packages, versions of PHP and updates, against the published shapes.

use panelkeel_admin::software::{FUNCTIONS, OWN};
use panelkeel_proto::software::Work;
use panelkeel_software::{Release, Releases};
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn row<'a>(all: &'a Value, key: &str, name: &str) -> &'a Value {
    all.as_array().unwrap().iter().find(|r| r[key] == name).unwrap_or_else(|| panic!("no {name} in {all}"))
}

fn release(c: &mut Client, version: &str, looked: i64) {
    let release = Release { version: version.into(), files: Default::default() };
    let tiers = ["release", "stable"].map(|t| (t.to_owned(), release.clone())).into();
    c.system(|s| {
        let mut now = s.software.now();
        now.can_update = true;
        now.releases = Some(Releases { written: 1, tiers, looked });
    });
}

#[test]
fn packages_match_the_documentation() {
    let mut c = Client::new();
    c.system(|s| s.software.now().instant = true);
    for (state, some) in [("any", "cowsay"), ("installed", "htop"), ("not_installed", "cowsay"), ("updatable", "htop")]
    {
        let all = c.good("package_manager_list_packages", &[("state", state)])["data"]["packages"].clone();
        row(&all, "package", some);
    }
    c.bad("package_manager_list_packages", &[("state", "broken")]);

    let one = |c: &mut Client, name: &str| {
        c.good("package_manager_get_package_info", &[("package", name)])["data"]["packages"][0].clone()
    };
    let htop = one(&mut c, "htop");
    assert_eq!(
        (&htop["state"], &htop["version_installed"], &htop["version_latest"]),
        (&json!("updatable"), &json!("1.0"), &json!("1.1-2"))
    );
    assert_eq!(one(&mut c, "ea-php83-php-gd")["package"], "ea-php83-php-gd");
    assert_eq!(one(&mut c, "php8.3-gd")["package"], "php8.3-gd");
    let ours = c.good("package_manager_get_package_info", &[("ns", "ea")])["data"]["packages"].clone();
    assert_eq!(row(&ours, "package", "ea-php83-php-imagick")["state"], "not_installed");
    c.bad("package_manager_get_package_info", &[]);
    c.bad("package_manager_get_package_info", &[("ns", "other")]);
    c.bad("package_manager_get_package_info", &[("ns", "ea"), ("package", "htop")]);
    c.bad("package_manager_get_package_info", &[("package", "htop"), ("disable-excludes", "1")]);

    // Everything of a namespace that is not named goes, except what the panel needs.
    let plan =
        c.good("package_manager_resolve_actions", &[("ns", "ea"), ("package", "ea-php83-php-imagick")])["data"].clone();
    assert_eq!((&plan["install"], &plan["uninstall"]), (&json!(["ea-php83-php-imagick"]), &json!(["ea-php81"])));
    let plan = c.good("package_manager_resolve_actions", &[("package", "htop")])["data"].clone();
    assert_eq!((&plan["unaffected"], &plan["uninstall"]), (&json!(["htop"]), &json!([])));
    c.bad("package_manager_resolve_actions", &[]);

    let build = c.good(
        "package_manager_submit_actions",
        &[("install", "ea-php83-php-imagick"), ("install", "cowsay"), ("uninstall", "ea-php81")],
    );
    let build = build["data"]["build"].to_string();
    c.system(|s| {
        let Work::Change(change) = s.software.now().jobs[0].work.clone() else { panic!() };
        assert_eq!(change.install, ["cowsay", "php8.3-imagick"]);
        assert_eq!(change.remove, ["php8.1-common"]);
        s.software.now().log = "one\ntwo\n".into();
    });
    assert_eq!(c.good("package_manager_is_performing_actions", &[("build", &build)])["data"]["active"], 0);
    let log = c.good("package_manager_get_build_log", &[("build", &build), ("offset", "4")])["data"].clone();
    assert_eq!(log, json!({ "content": ["two"], "offset": 8, "still_running": 0 }));
    c.bad("package_manager_get_build_log", &[("build", "99"), ("offset", "0")]);
    c.bad("package_manager_submit_actions", &[]);
    c.bad("package_manager_submit_actions", &[("install", "ea-nginx")]);
    c.bad("package_manager_submit_actions", &[("install", "--purge")]);
    c.bad("package_manager_submit_actions", &[("uninstall", "apache2")]);
    c.good("package_manager_upgrade", &[]);
    c.good("package_manager_fixcache", &[]);
    c.good("panelkeel_refresh_packages", &[]);
    c.good("panelkeel_refresh_packages", &[("repair", "1")]);
    c.good("list_rpms", &[]);
    c.bad("list_rpms", &[("target", "3rdparty")]);
}

#[test]
fn profiles_match_the_documentation() {
    let mut c = Client::new();
    assert_eq!(c.good("ea4_get_additional_pkg_prefixes", &[])["data"]["additional_pkg_prefixes"], json!([]));
    let names = c.good("ea4_get_currently_installed_packages", &[])["data"]["packages"].clone();
    assert!(names.as_array().unwrap().contains(&json!("ea-php83-php-gd")), "{names}");
    assert_eq!(c.good("ea4_metainfo", &[])["data"]["default_php_package"], "ea-php83");
    assert_eq!(c.good("ea4_recommendations", &[])["data"], json!({}));

    // Documented: only there if there are some.
    c.accept("ea4_list_profiles", ".custom: missing");
    c.good("ea4_list_profiles", &[]);
    let save =
        [("filename", "mine.json"), ("name", "Mine"), ("pkg-1", "ea-php83-php-gd"), ("pkg-2", "nothing-like-this")];
    // Documented: each answer has one of the two fields.
    c.accept("ea4_save_profile", ".already_exists: missing");
    c.accept("ea4_save_profile", ".path: missing");
    assert!(c.good("ea4_save_profile", &save)["data"]["path"].as_str().unwrap().ends_with("mine.json"));
    assert_eq!(c.good("ea4_save_profile", &save)["data"]["already_exists"], 1);
    c.good("ea4_save_profile", &[&save[..], &[("overwrite", "1")]].concat());
    let all = c.good("ea4_list_profiles", &[])["data"].clone();
    assert_eq!(all["custom"][0]["validation_data"]["not_on_server"], json!(["nothing-like-this"]));
    c.bad("ea4_save_profile", &[("filename", "../x"), ("name", "Mine"), ("pkg", "ea-php83")]);
    c.bad("ea4_save_profile", &[("filename", "x"), ("name", "Mine"), ("pkg", "ea-nginx")]);
    c.bad("ea4_save_profile", &[("filename", "x"), ("name", "Mine")]);
}

#[test]
fn updates_match_the_documentation() {
    let mut c = Client::new();
    c.system(|s| s.software.now().instant = true);
    let answer = c.good("get_update_availability", &[]);
    assert_eq!(answer["data"]["update_available"], 0);
    assert!(answer["metadata"]["reason"].as_str().unwrap().contains("does not know an address"));
    c.bad("start_cpanel_update", &[]);
    c.bad("panelkeel_look_for_update", &[]);

    release(&mut c, "99.1", 0);
    let answer = c.good("get_update_availability", &[])["data"].clone();
    assert_eq!((&answer["update_available"], &answer["newest_version"]), (&json!(1), &json!("99.1")));
    c.system(|s| assert!(matches!(s.software.now().jobs[0].work, Work::Look { .. })));
    c.good("panelkeel_look_for_update", &[]);
    assert_eq!(c.good("set_cpanel_updates", &[("updates", "never")])["data"]["updates"], "never");
    c.bad("start_cpanel_update", &[]);
    c.good("set_cpanel_updates", &[("updates", "manual")]);
    c.bad("set_cpanel_updates", &[("updates", "sometimes")]);
    c.system(|s| s.software.now().instant = false);
    let first = c.good("start_cpanel_update", &[])["data"].clone();
    assert_eq!(first["is_new"], 1);
    let again = c.good("start_cpanel_update", &[("mode", "force")])["data"].clone();
    assert_eq!((&again["is_new"], &again["pid"]), (&json!(0), &first["pid"]));
    c.system(|s| s.software.end(true, ""));
    c.good("start_cpanel_update", &[("mode", "sync")]);
    c.system(|s| {
        assert_eq!(s.software.now().jobs[0].work, Work::RepairPanel);
        s.software.end(true, "");
    });
    c.bad("start_cpanel_update", &[("mode", "other")]);

    c.good("update_updateconf", &[("CPANEL", "STABLE"), ("RPMUP", "daily"), ("UPDATES", "daily")]);
    let now = c.good("panelkeel_updates", &[])["data"].clone();
    assert_eq!((&now["tier"], &now["system"], &now["panel"]), (&json!("stable"), &json!("daily"), &json!("daily")));
    assert_eq!(now["packages"][0]["package"], "htop");
    for refused in [("CPANEL", "11.140"), ("SARULESUP", "daily"), ("SECURITY_UPDATES", "hourly"), ("STAGING_DIR", "/x")]
    {
        c.bad("update_updateconf", &[("RPMUP", "never"), refused]);
    }
    c.bad("update_updateconf", &[]);
    c.good("panelkeel_set_updates", &[("system", "manual"), ("tier", "edge")]);
    assert_eq!(c.good("panelkeel_updates", &[])["data"]["system"], "manual");
    c.good("panelkeel_update_system", &[("kernel", "1")]);
    c.bad("panelkeel_update_system", &[]);
}

#[test]
fn versions_match_the_documentation() {
    let mut c = Client::new();
    // Documented: these three are only there when they are asked for.
    for list in ["cpanel_packages", "ea_4_packages", "os_packages"] {
        c.accept("installed_versions", &format!(".{list}: missing"));
    }
    let all = c.good("installed_versions", &[])["data"].clone();
    assert_eq!(
        (&all["apache"], &all["exim"], &all["apache_php_versions"]),
        (&json!("1.0"), &json!(0), &json!(["1.0", "1.0"]))
    );
    let all = c.good("installed_versions", &[("packages", "1")])["data"].clone();
    assert!(all["os_packages"].as_array().unwrap().contains(&json!("htop-1.0")));
}

#[test]
fn the_screens_get_what_they_show() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let versions = c.good("panelkeel_php", &[])["data"]["versions"].clone();
    let own = row(&versions, "version", "8.3");
    assert_eq!((&own["fixed"], &own["websites"], &own["outdated"]), (&json!(1), &json!(1), &json!(0)));
    assert_eq!(row(&versions, "version", "8.1")["outdated"], 1);
    let plan = c.good("panelkeel_plan_packages", &[("install", "php8.4-fpm")])["data"].clone();
    assert!(plan["notes"][0].as_str().unwrap().contains("packages.sury.org"));
    let found = c.good("panelkeel_search_packages", &[("text", "cow")])["data"].clone();
    assert_eq!((&found["count"], &found["packages"][0]["package"]), (&json!(1), &json!("cowsay")));
    c.bad("panelkeel_search_packages", &[("text", "c")]);
    c.good("package_manager_submit_actions", &[("install", "cowsay")]);
    let jobs = c.good("panelkeel_software_jobs", &[])["data"]["jobs"].clone();
    assert_eq!(
        (&jobs[0]["kind"], &jobs[0]["active"], &jobs[0]["install"]),
        (&json!("change"), &json!(1), &json!(["cowsay"]))
    );
}

#[test]
fn only_administrators() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("password", "long-enough-1")]);
    c.good("setupreseller", &[("user", "alice"), ("makeowner", "0")]);
    c.sign_in("alice", "long-enough-1");
    // With what each needs, so that the missing privilege is the only reason.
    let all = [
        ("build", "1"),
        ("offset", "0"),
        ("package", "htop"),
        ("install", "cowsay"),
        ("filename", "x"),
        ("name", "x"),
        ("pkg", "ea-php83"),
        ("updates", "daily"),
        ("UPDATES", "daily"),
        ("text", "cow"),
    ];
    for (name, _) in FUNCTIONS.iter().chain(OWN) {
        let answer = c.call(name, &all).to_string();
        assert!(answer.contains("privilege"), "{name}: {answer}");
    }
    c.system(|s| assert!(s.software.now().jobs.is_empty() && s.software.now().profiles.is_empty()));
}
