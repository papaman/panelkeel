//! PHP, hotlinks, traffic and logs of one account, against the published shapes.

use panelkeel_proto::{Auth, Op, Request, stats, web};
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn client() -> Client {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c.broker.0.keep_php_default();
    // Both parts are documented in one object, although only one applies.
    c.accept("LangPHP/php_get_vhost_versions", ".phpversion_source[].domain: missing");
    c.accept("LangPHP/php_get_vhost_versions", ".phpversion_source[].system_default: missing");
    c
}

fn functions(modules: &[&str]) -> Vec<String> {
    let ours = |f: &String| modules.contains(&f.split('/').next().unwrap());
    panelkeel_uapi::functions().filter(ours).collect()
}

fn setting(all: &Value, name: &str) -> Value {
    all["directives"].as_array().unwrap().iter().find(|d| d["key"] == name).unwrap()["value"].clone()
}

#[test]
fn php_matches_the_documentation() {
    let mut c = client();
    c.uapi_good("alice", "SubDomain/addsubdomain", &[("domain", "shop"), ("rootdomain", "alice.example")]);
    let versions = c.uapi_good("alice", "LangPHP/php_get_installed_versions", &[]);
    assert_eq!(versions["versions"], json!(["ea-php81", "ea-php83"]));
    assert_eq!(c.uapi_good("alice", "LangPHP/php_get_system_default_version", &[])["version"], "ea-php83");
    let shop = ("vhost", "shop.alice.example");
    let set = c.uapi_good("alice", "LangPHP/php_set_vhost_versions", &[("version", "ea-php81"), shop]);
    assert_eq!(set["vhosts"], json!(["shop.alice.example"]));
    c.uapi_bad("alice", "LangPHP/php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "bob.example")]);
    c.uapi_bad("alice", "LangPHP/php_set_vhost_versions", &[("version", "../../etc"), shop]);
    let all = c.uapi_good("alice", "LangPHP/php_get_vhost_versions", &[]);
    assert_eq!((&all[0]["version"], &all[1]["version"]), (&json!("ea-php83"), &json!("ea-php81")));
    let one = c.uapi("alice", "LangPHP/php_get_vhost_versions", &[shop]);
    assert_eq!(one["data"]["vhost"], "shop.alice.example");
    let domains = c.uapi_good("alice", "LangPHP/php_get_impacted_domains", &[("system_default", "1")]);
    assert_eq!(domains["domains"], json!(["alice.example"]));

    c.uapi_good("alice", "LangPHP/php_set_vhost_versions", &[("version", "inherit"), shop]);
    assert_eq!(c.uapi_good("alice", "LangPHP/php_get_vhost_versions", &[])[1]["version"], "ea-php83");

    let site = [("type", "vhost"), shop];
    let home = [("type", "home")];
    let set = |c: &mut Client, place: &[(&str, &str)], what| {
        c.uapi("alice", "LangPHP/php_ini_set_user_basic_directives", &[place, &[("directive", what)]].concat())["status"]
            == 1
    };
    assert!(set(&mut c, &home, "memory_limit:200M") && set(&mut c, &site, "memory_limit:300M"));
    assert!(set(&mut c, &site, "date.timezone:Europe/Athens"));
    let get = |c: &mut Client, place: &[(&str, &str)], name| {
        setting(&c.uapi_good("alice", "LangPHP/php_ini_get_user_basic_directives", place), name)
    };
    assert_eq!(
        (get(&mut c, &home, "memory_limit"), get(&mut c, &site, "memory_limit")),
        (json!("200M"), json!("300M"))
    );
    assert_eq!(get(&mut c, &site, "date.timezone"), "Europe/Athens");
    let text = c.uapi_good("alice", "LangPHP/php_ini_get_user_content", &site);
    assert_eq!(text["content"], "memory_limit = 300M\ndate.timezone = \"Europe/Athens\"\n");
    let refused = [
        "disable_functions:",
        "allow_url_include:1",
        "open_basedir:/",
        "sendmail_path:/bin/sh",
        "auto_prepend_file:/etc/passwd",
        "memory_limit:1M\nphp_admin_value[open_basedir] = /",
        "date.timezone:\"\nuser = root",
        "error_reporting:E_ALL\n[www]",
        "include_path:/a;b",
    ];
    for what in refused {
        assert!(!set(&mut c, &home, what) && !set(&mut c, &site, what), "{what}");
    }
    let mut pool = None;
    c.system(|s| pool = Some(s.sites["alice"].php.settings.clone()));
    assert_eq!(pool.unwrap(), [("memory_limit".to_owned(), "200M".to_owned())].into());
    // The administrator's fixed value wins, and the answer says so.
    let config = r#"[{"base_flag_name":"memory_limit","trinary_admin_value":1,"value":"64M"}]"#;
    c.good("php_fpm_config_set", &[("config", config)]);
    assert!(!set(&mut c, &site, "memory_limit:300M"));
    assert_eq!(get(&mut c, &site, "memory_limit"), "64M");

    c.uapi_good(
        "alice",
        "LangPHP/php_ini_set_user_basic_directives",
        &[&home[..], &[("directive", "log_errors:1")]].concat(),
    );
    c.accept("LangPHP/php_ini_set_user_content", "null is not object");
    let content = ("content", "; mine\nmax_input_vars = 5000\n");
    c.uapi_good("alice", "LangPHP/php_ini_set_user_content", &[&site[..], &[content]].concat());
    c.uapi_good("alice", "LangPHP/php_ini_set_user_content", &[&home[..], &[content]].concat());
    for bad in ["enable_dl = 1", "extension = /home/alice/x.so", "[www]\nuser", "x\0"] {
        c.uapi_bad("alice", "LangPHP/php_ini_set_user_content", &[&home[..], &[("content", bad)]].concat());
    }
    c.uapi_bad("alice", "LangPHP/php_ini_get_user_content", &[("type", "vhost"), ("vhost", "bob.example")]);
    let paths = c.uapi_good("alice", "LangPHP/php_ini_get_user_paths", &[])["paths"].clone();
    assert_eq!((&paths[0]["type"], &paths[1]["path"]), (&json!("home"), &json!(".user.ini")));

    c.uapi_good("alice", "LangPHP/php_set_vhost_versions", &[("version", "ea-php81"), shop]);
    // The settings of a website that is gone are not for a new one with its name.
    c.uapi_good("alice", "SubDomain/delsubdomain", &[("domain", "shop.alice.example")]);
    c.uapi_good("alice", "SubDomain/addsubdomain", &[("domain", "shop"), ("rootdomain", "alice.example")]);
    assert_eq!(c.uapi_good("alice", "LangPHP/php_get_vhost_versions", &[])[1]["version"], "ea-php83");
    c.uapi_good("alice", "LangPHP/php_get_domain_handler", &[("type", "home")]);
    c.assert_all_checked(functions(&["LangPHP"]).iter().map(String::as_str));
}

#[test]
fn hotlinks_match_the_documentation() {
    let mut c = client();
    let before = c.uapi_good("alice", "Mime/list_hotlinks", &[]);
    assert_eq!((&before["state"], &before["urls"][0]), (&json!("disabled"), &json!("https://alice.example")));
    let good = [
        ("urls", "http://alice.example/\nhttps://friend.example/shop"),
        ("extensions", ".jpg, PNG"),
        ("redirect_url", "https://alice.example/no.png"),
        ("allow_null", "1"),
    ];
    c.uapi_good("alice", "Mime/add_hotlink", &good);
    let after = c.uapi_good("alice", "Mime/list_hotlinks", &[]);
    assert_eq!((&after["state"], &after["extensions"]), (&json!("enabled"), &json!("jpg,png")));
    for (n, bad) in [
        (0, "https://a.example/\" [L]\n"),
        (0, "alice.example"),
        (1, "jpg)|(.*"),
        (1, ","),
        (2, "https://a.example/\n    Include /etc/passwd"),
        (2, "file:///etc/passwd"),
    ] {
        let mut all = good;
        all[n].1 = bad;
        c.uapi_bad("alice", "Mime/add_hotlink", &all);
    }
    c.uapi_good("alice", "Mime/delete_hotlink", &[]);
    assert_eq!(c.uapi_good("alice", "Mime/list_hotlinks", &[])["state"], "disabled");
    c.assert_all_checked(["Mime/add_hotlink", "Mime/delete_hotlink", "Mime/list_hotlinks"]);
}

#[test]
fn traffic_and_logs_match_the_documentation() {
    let mut c = client();
    let now = chrono::Local::now().format("%d/%b/%Y:%H:%M:%S %z").to_string();
    let line = |ip: &str, path: &str, agent: &str| {
        format!("{ip} - - [{now}] \"GET {path} HTTP/1.1\" 200 1000 \"https://www.search.example/q?x\" \"{agent}\"\n")
    };
    let log = [
        line("203.0.113.9", "/a?secret=1", "Mozilla"),
        line("203.0.113.9", "/b.css", "Mozilla"),
        line("203.0.113.9", "/b", "Mozilla"),
        line("203.0.113.10", "/a", "Googlebot"),
        // A visitor who tries to write a second line and to end the quotes.
        line("203.0.113.11", r#"/<script>\" 200 9999999 \""#, r"x\\"),
        "damaged\n".into(),
    ]
    .concat();
    let error = "[Fri Feb 13 19:58:24.420593 2009] [core:error] one\nmore\n".to_owned();
    c.system(|s| {
        s.stats.logs = [("alice.example".to_owned(), log), ("alice.example-error".to_owned(), error)].into();
        s.stats.files = [("/home/alice/error_log".to_owned(), "a\nb\nc\n".to_owned())].into();
        s.stats.archives = vec![
            ("alice.example-Jan-2026.gz".into(), 5),
            ("alice.example-Dec-2026.gz".into(), 1 << 40),
            ("own.gz".into(), 6),
        ];
    });
    c.broker.0.count_visits();
    c.broker.0.count_visits();

    let today = chrono::Local::now().date_naive().to_string();
    // Neither of the two documented programs counts here.
    c.accept("Stats/get_stats_daily", ".source");
    let daily = c.uapi_good("alice", "Stats/get_stats_daily", &[("domain", "alice.example")]);
    assert_eq!(daily["stats"][&today], json!({ "bandwidth": 5000, "hits": 5, "pages": 3, "visits": 2 }));
    c.uapi_bad("alice", "Stats/get_stats_daily", &[("domain", "bob.example")]);
    let row = c.uapi_good("alice", "Stats/get_bandwidth", &[])[0].clone();
    assert_eq!((&row["bytes"], &row["protocol"]), (&json!(5000), &json!("http")));
    c.uapi_bad("alice", "Stats/get_bandwidth", &[("timezone", "Asia/Tokyo")]);
    let errors = c.uapi_good("alice", "Stats/get_site_errors", &[("domain", "alice.example"), ("maxlines", "2")]);
    assert_eq!((&errors[1]["entry"], &errors[1]["date"]), (&json!("more"), &errors[0]["date"]));
    c.uapi_bad("alice", "Stats/get_site_errors", &[("domain", "alice.example"), ("log", "suexec")]);
    c.uapi_bad("alice", "Stats/get_site_errors", &[("domain", "alice.example"), ("maxlines", "5001")]);

    let query = |c: &mut Client, grouping, more: &[(&str, &str)]| {
        c.uapi_good("alice", "Bandwidth/query", &[&[("grouping", grouping)], more].concat())
    };
    assert_eq!(query(&mut c, "domain|protocol", &[]), json!({ "alice.example": { "http": 5000 } }));
    let hour = query(&mut c, "year_month_day_hour", &[("interval", "hourly")]);
    assert_eq!(hour.as_object().unwrap().values().collect::<Vec<_>>(), [&json!(5000)]);
    let nested = query(&mut c, "year|domain", &[]);
    assert_eq!(nested.as_object().unwrap().values().next().unwrap(), &json!({ "alice.example": 5000 }));
    for none in [("domains", "bob.example"), ("protocols", "imap"), ("end", "5")] {
        assert_eq!(query(&mut c, "domain", &[none]), json!({}));
    }
    for bad in ["", "year|year_month", "domain|domain", "user"] {
        c.uapi_bad("alice", "Bandwidth/query", &[("grouping", bad)]);
    }
    c.uapi_bad("alice", "Bandwidth/query", &[("grouping", "domain"), ("interval", "5min")]);
    assert_eq!(c.uapi_good("alice", "Bandwidth/get_enabled_protocols", &[]), json!(["http"]));
    c.uapi_good("alice", "Bandwidth/get_retention_periods", &[]);

    // One field or the other, as documented in prose.
    for field in [".error: missing", ".size: missing", ".mtime: missing", ".modified_today: missing"] {
        c.accept("LogManager/list_error_logs", field);
    }
    let files = c.uapi_good("alice", "LogManager/list_error_logs", &[("domain", "alice.example")]);
    assert_eq!(files[0]["path"], "/home/alice/logs/alice_example.php.error.log");
    assert_eq!((&files[2]["size"], &files[2]["modified_today"]), (&json!(6), &json!(1)));
    let file = [("domain", "alice.example"), ("file_id", "homedir_error_log"), ("limit", "2")];
    let end = c.uapi_good("alice", "LogManager/view_error_log", &file);
    assert_eq!((&end["log_content"], &end["partial"]), (&json!(["b", "c"]), &json!(1)));
    c.uapi_bad("alice", "LogManager/view_error_log", &[file[0], ("file_id", "docroot_error_log")]);
    c.uapi_bad("alice", "LogManager/view_error_log", &[file[0], ("file_id", "../x")]);
    c.uapi_good("alice", "LogManager/set_settings", &[("archive_logs", "1"), ("retention_days", "7")]);
    let settings = c.uapi_good("alice", "LogManager/get_settings", &[]);
    assert_eq!(settings, json!({ "archive_logs": 1, "prune_archive": 1, "retention_days": 7, "using_default": 0 }));
    c.uapi_good("alice", "LogManager/set_settings", &[("retention_days", "-1")]);
    assert_eq!(c.uapi_good("alice", "LogManager/get_settings", &[])["using_default"], 1);
    c.uapi_bad("alice", "LogManager/set_settings", &[]);
    // Counting removed the old one of ours, and left the customer's own file.
    let left = c.uapi_good("alice", "LogManager/list_archives", &[]);
    assert_eq!((&left[0]["file"], &left[1]["file"]), (&json!("alice.example-Dec-2026.gz"), &json!("own.gz")));
    c.uapi_good("alice", "LogManager/delete_archive", &[("file", "own.gz")]);
    c.uapi_bad("alice", "LogManager/delete_archive", &[("file", "../.profile.gz")]);
    c.uapi_good("alice", "Stats/list_sites", &[("engine", "awstats")]);
    c.uapi_good("alice", "Stats/list_stats_by_domain", &[("engine", "awstats"), ("domain", "alice.example")]);
    c.assert_all_checked(functions(&["Bandwidth", "LogManager", "Stats"]).iter().map(String::as_str));

    let visits = c.uapi_good("alice", "PanelKeel/get_visits_summary", &[("domain", "alice.example")]);
    assert!(visits["pages"].as_array().unwrap().contains(&json!({ "name": "/a", "count": 1 })));
    assert_eq!((&visits["referrers"][0]["name"], &visits["robots"]), (&json!("search.example"), &json!(1)));
    assert!(!visits.to_string().contains("secret") && !visits.to_string().contains("203.0.113"));
    let last = c.uapi_good("alice", "PanelKeel/last_visitors", &[("domain", "alice.example")]);
    assert_eq!(last.as_array().unwrap().len(), 5);
    assert_eq!((&last[4]["path"], &last[4]["bytes"]), (&json!(r#"/<script>" 200 9999999 ""#), &json!(1000)));
    let one = |on: u8| json!([{ "website": "alice.example", "counted": on }]);
    assert_eq!(c.uapi_good("alice", "PanelKeel/list_visit_counting", &[]), one(1));
    c.uapi_good("alice", "PanelKeel/set_visit_counting", &[("domain", "alice.example"), ("counted", "0")]);
    assert_eq!(c.uapi_good("alice", "PanelKeel/list_visit_counting", &[]), one(0));
    c.uapi_bad("alice", "PanelKeel/set_visit_counting", &[("domain", "bob.example"), ("counted", "0")]);
    let summary = c.uapi_good("alice", "PanelKeel/get_traffic_summary", &[]);
    assert_eq!((&summary["used"], &summary["stopped"]), (&json!(5000), &json!(0)));
}

/// Everything here takes the name of an account, and must refuse the name of another one.
#[test]
fn customers_reach_only_their_own_account() {
    let c = client();
    let mut bob = 0;
    c.system(|s| bob = s.users.len() as u32 + 1000);
    let (account, domain) = (|| "alice".to_owned(), || "alice.example".to_owned());
    let site = || web::Scope::Website { account: account(), site: domain() };
    let ops: Vec<Op> = vec![
        Op::Web(web::Op::Websites { account: Some(account()) }),
        Op::Web(web::Op::Websites { account: None }),
        Op::Web(web::Op::SetDefault { version: None }),
        Op::Web(web::Op::Choose {
            account: Some(account()),
            sites: vec![domain()],
            version: Some(web::Choice::Server),
            pool: None,
        }),
        Op::Web(web::Op::Choose {
            account: None,
            sites: vec![domain()],
            version: Some(web::Choice::Server),
            pool: None,
        }),
        Op::Web(web::Op::Choose {
            account: Some("bob".into()),
            sites: vec!["bob.example".into()],
            version: None,
            pool: Some(web::Pool { max_children: Some(100), ..Default::default() }),
        }),
        Op::Web(web::Op::ReadSettings { scope: web::Scope::Version("8.3".into()) }),
        Op::Web(web::Op::ReadSettings { scope: web::Scope::Account(account()) }),
        Op::Web(web::Op::ReadSettings { scope: site() }),
        Op::Web(web::Op::WriteSettings { scope: site(), text: panelkeel_proto::Secret(String::new()) }),
        Op::Web(web::Op::WriteSettings {
            scope: web::Scope::Account(account()),
            text: panelkeel_proto::Secret(String::new()),
        }),
        Op::Web(web::Op::WriteSettings {
            scope: web::Scope::Version("8.3".into()),
            text: panelkeel_proto::Secret(String::new()),
        }),
        Op::Web(web::Op::ChangeSettings { scope: site(), values: vec![] }),
        Op::Web(web::Op::ReadPool { site: None }),
        Op::Web(web::Op::WritePool { site: None, changes: Default::default(), only_check: true }),
        Op::Web(web::Op::Hotlinks { account: account() }),
        Op::Web(web::Op::SetHotlinks { account: account(), hotlinks: None }),
        Op::Web(web::Op::Memory),
        Op::Stats(stats::Op::Traffic { account: account() }),
        Op::Stats(stats::Op::TrafficOfAll { year: 2026, month: 1 }),
        Op::Stats(stats::Op::Limit { user: "bob".into(), megabytes: None }),
        Op::Stats(stats::Op::Visits { account: account(), domain: domain() }),
        Op::Stats(stats::Op::Visitors { account: account(), domain: domain(), most: 5 }),
        Op::Stats(stats::Op::Visitors { account: "bob".into(), domain: domain(), most: 5 }),
        Op::Stats(stats::Op::WebErrors { account: account(), domain: domain(), most: 5 }),
        Op::Stats(stats::Op::ErrorFiles { account: account(), domain: domain() }),
        Op::Stats(stats::Op::ErrorFile {
            account: account(),
            domain: domain(),
            which: stats::ErrorFile::Home,
            most: 5,
        }),
        Op::Stats(stats::Op::ArchiveSettings { account: account() }),
        Op::Stats(stats::Op::SetArchive { account: account(), archive: Some(true), only_this_month: None, days: None }),
        Op::Stats(stats::Op::Archives { account: account() }),
        Op::Stats(stats::Op::DeleteArchive { account: account(), file: "own.gz".into() }),
    ];
    for op in ops {
        let what = format!("{op:?}");
        let answer = c.broker.0.handle_local_user(Request { auth: Auth::LocalUser, op }, bob);
        assert!(answer.is_err(), "{what}: {answer:?}");
    }
    let own = Op::Stats(stats::Op::Traffic { account: "bob".into() });
    let answer = c.broker.0.handle_local_user(Request { auth: Auth::LocalUser, op: own }, bob);
    assert!(answer.is_ok(), "{answer:?}");
}
