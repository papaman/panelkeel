//! What customers decide for themselves, smaller work on files, keys, and facts
//! about the server, against the published shapes and our own.

use panelkeel_testing::Client;
use serde_json::{Value, json};
use std::path::PathBuf;

const A: &str = "alice";
const PASSWORD: &str = "correct horse 9 battery";

/// Documented as null in prose, or by their example, though the type says object.
const NULL: &[&str] = &[
    "GPG/delete_keypair",
    "GPG/generate_key",
    "KnownHosts/delete",
    "Locale/set_locale",
    "Mime/add_handler",
    "Mime/add_mime",
    "Mime/delete_handler",
    "Mime/delete_mime",
    "Themes/update",
];

fn client() -> (Client, PathBuf) {
    let mut c = Client::new();
    for name in NULL {
        c.accept(name, ": null is not object");
    }
    c.good("createacct", &[("username", A), ("domain", "alice.example"), ("password", PASSWORD)]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut home = PathBuf::new();
    c.system(|s| home = s.files.0.home(A, "/home/alice").root);
    (c, home)
}

#[test]
fn contacts_messages_and_language() {
    let (mut c, _) = client();
    // The shape names what extra values would be. There are none.
    for f in ["ContactInformation/get_notification_preferences", "ContactInformation/set_notification_preferences"] {
        c.accept(f, ".additionalProperties: missing");
    }
    let set = |old: &'static str, new: &'static str| [("password", PASSWORD), ("old_address", old), ("address", new)];
    c.uapi_good(A, "ContactInformation/set_email_addresses", &set("", "one@else.example"));
    let two = r#"["one@else.example","two@else.example"]"#;
    c.uapi_good(A, "ContactInformation/set_email_addresses", &set("one@else.example", two));
    for at in [": missing", ".mxcheck."] {
        c.accept("Variables/get_user_information", at);
    }
    let facts = c.uapi_good(A, "Variables/get_user_information", &[]);
    assert_eq!(
        (&facts["contact_email"], &facts["contact_email_2"]),
        (&json!("one@else.example"), &json!("two@else.example"))
    );
    assert_eq!((&facts["notify_password_change"], &facts["notify_account_login"]), (&json!(1), &json!(0)));
    let old = set("one@else.example", "three@else.example");
    c.uapi_bad(A, "ContactInformation/set_email_addresses", &old);
    c.uapi_bad(A, "ContactInformation/unset_email_addresses", &[("old_address", two), ("password", "wrong")]);
    c.uapi_good(A, "ContactInformation/unset_email_addresses", &[("old_address", two), ("password", PASSWORD)]);

    let on = [("preferences", r#"{"notify_account_login":1,"notify_password_change":"0"}"#)];
    let rows = c.uapi_good(A, "ContactInformation/set_notification_preferences", &on);
    let state = |rows: &Value, name: &str| {
        rows.as_array().unwrap().iter().find(|r| r["name"] == name).map(|r| r["enabled"].clone())
    };
    assert_eq!(state(&rows, "notify_account_login"), Some(json!(1)));
    let rows = c.uapi_good(A, "ContactInformation/get_notification_preferences", &[]);
    assert_eq!(state(&rows, "notify_password_change"), Some(json!(0)));
    for bad in ["", "[]", r#"{"notify_pigeon":1}"#, r#"{"notify_account_login":2}"#] {
        c.uapi_bad(A, "ContactInformation/set_notification_preferences", &[("preferences", bad)]);
    }

    c.uapi_good(A, "Contactus/is_enabled", &[]);
    assert_eq!(c.uapi_good(A, "News/does_news_exist", &[]), json!([""]));
    assert_eq!(c.uapi_good(A, "News/does_news_type_exist", &[("type", "global")]), json!([0]));
    assert_eq!(c.uapi_good(A, "News/get_news", &[("type", "cpanel")]), json!([]));
    c.uapi_bad(A, "News/get_news", &[("type", "weather")]);
    assert_eq!(c.uapi_good(A, "Notifications/get_notifications_count", &[]), json!(0));
    c.uapi_good(A, "LastLogin/get_last_or_current_logged_in_ip", &[]);
    assert_eq!(c.uapi_good(A, "Locale/get_attributes", &[])["locale"], "en");
    c.uapi_good(A, "Locale/list_locales", &[]);
    c.uapi_good(A, "Locale/set_locale", &[("locale", "en")]);
    c.uapi_bad(A, "Locale/set_locale", &[("locale", "tlh")]);

    let id = c.uapi_good(A, "CacheBuster/read", &[]);
    assert_eq!(c.uapi_good(A, "CacheBuster/read", &[]), id);
    assert_ne!(c.uapi_good(A, "CacheBuster/update", &[]), id);
    c.uapi_good(A, "Themes/get_default_theme", &[]);
    c.uapi_good(A, "Themes/get_theme_base", &[]);
    c.uapi_good(A, "Themes/list", &[]);
    c.uapi_good(A, "Themes/update", &[("theme", "jupiter")]);
    c.uapi_bad(A, "Themes/update", &[("theme", "saturn")]);
}

#[test]
fn values_that_screens_keep() {
    let (mut c, _) = client();
    let saved = c.uapi_good(A, "Personalization/set", &[("personalization", r#"{"coffee":"hot","cups":2}"#)]);
    assert_eq!(saved["personalization"]["cups"], json!({ "reason": "OK", "success": 1, "value": "2" }));
    let found = c.uapi_good(A, "Personalization/get", &[("names", r#"["coffee","tea"]"#)]);
    assert_eq!(found["personalization"]["coffee"]["value"], "hot");
    assert_eq!(found["personalization"]["tea"]["value"], Value::Null);
    c.uapi_bad(A, "Personalization/get", &[("names", r#"["../x"]"#)]);
    c.uapi_bad(A, "Personalization/set", &[("personalization", r#"{"a":{}}"#)]);

    let scope = |more: &'static [(&'static str, &'static str)]| [&[("scope", "shop")], more].concat();
    c.uapi_good(A, "UserData/set_scoped_userdata", &scope(&[("json", r#"{"theme":"dark"}"#)]));
    c.uapi_good(A, "UserData/set_scoped_userdata", &scope(&[("key", "rows"), ("value", "50")]));
    assert_eq!(c.uapi_good(A, "UserData/get_scoped_userdata", &scope(&[])), json!({ "theme": "dark", "rows": "50" }));
    c.uapi_bad(A, "UserData/set_scoped_userdata", &scope(&[("json", "{}"), ("key", "a")]));
    c.uapi_bad(A, "UserData/set_scoped_userdata", &scope(&[("key", "a")]));
    c.uapi_bad(A, "UserData/get_scoped_userdata", &[("scope", "../../x")]);
}

#[test]
fn work_on_files() {
    let (mut c, home) = client();
    let www = home.join("public_html");
    std::fs::create_dir_all(www.join("pictures")).unwrap();
    std::fs::create_dir_all(home.join("empty")).unwrap();
    image::RgbImage::new(40, 20).save(www.join("pictures/a.png")).unwrap();
    std::fs::write(www.join("pictures/broken.png"), "no picture").unwrap();
    std::fs::write(
        www.join("old.txt"),
        b"\xca\xe1\xeb\xe7\xec\xdd\xf1\xe1 \xf3\xe1\xf2, \xf4\xe9 \xea\xdc\xed\xe5\xf4\xe5;",
    )
    .unwrap();
    std::fs::write(www.join("plain.txt"), "plain").unwrap();

    // An empty path is the home directory, whose folders the test does not make readable for all.
    let all = c.uapi_good(A, "DiskUsage/fetchdiskusage", &[]);
    assert_eq!(all[0]["name"], "/home/alice");
    let one = c.uapi_good(A, "DiskUsage/fetchdiskusage", &[("path", "public_html"), ("nocache", "1")]);
    assert_eq!((&one[0]["name"], &one[0]["contents"][0]["name"]), (&json!("public_html"), &json!("pictures")));
    c.uapi_bad(A, "DiskUsage/fetchdiskusage", &[("path", "../bob")]);
    let extras = c.uapi_good(A, "DiskUsage/fetchdiskusagewithextras", &[]);
    assert_eq!(extras[0]["mysql"], json!(0));

    assert_eq!(c.uapi_good(A, "FSTest/dirisempty", &[("dir", "empty")]), json!({ "empty": 1 }));
    assert_eq!(c.uapi_good(A, "FSTest/dirisempty", &[("dir", "public_html")]), json!({ "empty": 0 }));

    let guess = c.uapi_good(A, "Encoding/guess_file", &[("file", "public_html/old.txt")]);
    assert_eq!(guess, json!([{ "encoding": "windows-1253", "file": "/home/alice/public_html/old.txt" }]));
    let guess = c.uapi_good(A, "Encoding/guess_file", &[("file", "/home/alice/public_html/plain.txt")]);
    assert_eq!(guess[0]["encoding"], "us-ascii");
    let options = c.uapi_good(A, "Encoding/guess_file_opts", &[("file", "public_html/plain.txt")]);
    let chosen: Vec<&Value> = options.as_array().unwrap().iter().filter(|o| o["selected"] == "selected").collect();
    assert_eq!(chosen, [&json!({ "map": "utf-8", "selected": "selected" })]);

    let picture = ("image_file", "public_html/pictures/a.png");
    assert_eq!(c.uapi_good(A, "ImageManager/get_dimensions", &[picture]), json!({ "width": 40, "height": 20 }));
    let made = c.uapi_good(A, "ImageManager/convert_file", &[picture, ("type", "jpg")]);
    assert!(made["converted_file"].as_str().unwrap().ends_with("public_html/pictures/a.jpg"), "{made}");
    let keep = ("save_original_as", "public_html/pictures/big.png");
    c.uapi_good(A, "ImageManager/resize_image", &[picture, ("width", "20"), ("height", "10"), keep]);
    assert_eq!(c.uapi_good(A, "ImageManager/get_dimensions", &[picture])["width"], 20);
    // Only a thumbnail that failed has the reason.
    c.accept("ImageManager/create_thumbnails", ".failed: missing");
    c.accept("ImageManager/create_thumbnails", ".reason: missing");
    let half = [("dir", "public_html/pictures"), ("width_percentage", "50"), ("height_percentage", "50")];
    let small = c.uapi_good(A, "ImageManager/create_thumbnails", &half);
    let small = small.as_array().unwrap();
    assert_eq!(small.iter().filter(|s| s["failed"] == 1).count(), 1, "{small:?}");
    assert!(small.iter().any(|s| s["thumbnail_file"] == "/home/alice/public_html/pictures/thumbnails/tn_a.png"));

    c.accept("Trash/remove", ".alreadyGone: missing");
    assert_eq!(c.uapi_good(A, "Trash/usage", &[])["exists"], 0);
    std::fs::create_dir_all(home.join(".trash")).unwrap();
    std::fs::write(home.join(".trash/x"), "12345").unwrap();
    assert_eq!(c.uapi_good(A, "Trash/usage", &[]), json!({ "bytes": 5, "exists": 1, "items": 1 }));
    c.uapi_good(A, "Trash/remove", &[("path", ".trash/x")]);
    assert_eq!(c.uapi_good(A, "Trash/remove", &[("path", ".trash/x")])["alreadyGone"], true);
    c.uapi_bad(A, "Trash/remove", &[("path", "public_html/plain.txt")]);

    c.accept("ExtractInfo/progress", ".startedAtEpoch: null");
    assert_eq!(c.uapi_good(A, "ExtractInfo/progress", &[])["state"], "none");
    c.uapi_bad(A, "ExtractInfo/start", &[("archive", "public_html/none.zip"), ("directory", "empty")]);
    c.uapi_good(A, "ExtractInfo/finish", &[]);

    c.uapi_good(A, "DirectoryProtection/list_directories", &[("dir", "public_html")]);
    c.uapi_good(A, "Passwd/has_digest_auth", &[]);
    assert_eq!(c.uapi_good(A, "Passwd/has_user_config_file", &[])["has_mycnf_for_cpuser"], 0);
    std::fs::write(home.join(".my.cnf"), "[client]\nuser=alice\n").unwrap();
    assert_eq!(c.uapi_good(A, "Passwd/has_user_config_file", &[])["has_mycnf_for_cpuser"], 1);
}

#[test]
fn types_of_files_and_what_php_runs() {
    let (mut c, home) = client();
    std::fs::create_dir_all(home.join("public_html")).unwrap();
    let kind = [("extension", ".foo bar"), ("type", "application/x-foo")];
    c.uapi_good(A, "Mime/add_mime", &kind);
    let mine = c.uapi_good(A, "Mime/list_mime", &[("type", "user")]);
    assert_eq!(mine.as_array().map(Vec::len), Some(2), "{mine}");
    let text = std::fs::read_to_string(home.join("public_html/.htaccess")).unwrap();
    assert!(text.contains("AddType"), "{text}");
    c.uapi_bad(A, "Mime/add_mime", &[("extension", "x"), ("type", "text/x\nRequire all denied")]);
    c.uapi_good(A, "Mime/delete_mime", &[("type", "application/x-foo")]);
    assert_eq!(c.uapi_good(A, "Mime/list_mime", &[("type", "user")]), json!([]));
    c.uapi_good(A, "Mime/list_mime", &[("type", "system")]);

    let php = "application/x-httpd-php";
    c.uapi_good(A, "Mime/add_handler", &[("extension", ".html"), ("handler", php)]);
    let row = json!([{ "extension": ".html", "handler": php, "origin": "user" }]);
    assert_eq!(c.uapi_good(A, "Mime/list_handlers", &[("type", "user")]), row);
    c.uapi_good(A, "Mime/list_handlers", &[("type", "system")]);
    c.uapi_bad(A, "Mime/add_handler", &[("extension", ".pl"), ("handler", "cgi-script")]);
    c.uapi_good(A, "Mime/delete_handler", &[("extension", ".html")]);
    assert_eq!(c.uapi_good(A, "Mime/list_handlers", &[("type", "user")]), json!([]));
    c.uapi_good(A, "Mime/redirect_info", &[("domain", "alice.example"), ("url", "https://else.example")]);

    let dir = ("dir", "public_html");
    c.uapi_good(A, "PanelKeelFiles/set_compression", &[dir, ("type", "text/html"), ("type-1", "text/css")]);
    let now = c.uapi_good(A, "PanelKeelFiles/get_compression", &[dir]);
    assert_eq!(now, json!({ "types": ["text/html", "text/css"] }));
    assert_eq!(c.uapi_good(A, "PanelKeelFiles/set_compression", &[dir]), json!({ "types": [] }));
}

#[test]
fn keys() {
    let (mut c, _) = client();
    // A key without an end.
    c.accept("GPG/list_secret_keys", ".expires: null");
    let who = [("name", "Alice"), ("email", "alice@alice.example"), ("passphrase", "long and secret")];
    c.uapi_good(A, "GPG/generate_key", &who);
    c.uapi_good(A, "GPG/list_public_keys", &[]);
    c.uapi_good(A, "GPG/list_secret_keys", &[]);
    let id = ("key_id", "0123456789ABCDEF");
    c.uapi_good(A, "GPG/export_public_key", &[id]);
    c.uapi_good(A, "GPG/export_secret_key", &[id, ("passphrase", "long and secret")]);
    c.uapi_good(
        A,
        "GPG/import_key",
        &[("key_data", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nx\n-----END PGP PUBLIC KEY BLOCK-----")],
    );
    c.uapi_good(A, "GPG/delete_keypair", &[id]);
    c.uapi_bad(A, "GPG/delete_keypair", &[("key_id", "--homedir=/root")]);
    c.uapi_bad(A, "GPG/generate_key", &[who[0], who[1], who[2], ("keysize", "17")]);

    // Only an answer that says no has a reason.
    c.accept("KnownHosts/verify", ".errors: missing");
    c.accept("KnownHosts/verify", ".failure_type: missing");
    let host = ("host_name", "git.example");
    c.uapi_good(A, "KnownHosts/create", &[host]);
    assert_eq!(c.uapi_good(A, "KnownHosts/verify", &[host, ("port", "2222")])["status"], 1);
    assert_eq!(c.uapi_good(A, "KnownHosts/verify", &[("host_name", "new.example")])["failure_type"], "new");
    c.uapi_good(A, "KnownHosts/update", &[host]);
    c.uapi_good(A, "KnownHosts/delete", &[host]);
    c.uapi_bad(A, "KnownHosts/create", &[("host_name", "-oProxyCommand=x")]);
    c.uapi_bad(A, "KnownHosts/create", &[host, ("port", "0")]);
}

#[test]
fn facts() {
    let (mut c, _) = client();
    c.accept("Variables/get_server_information", ": missing");
    let facts = c.uapi_good(A, "Variables/get_server_information", &[]);
    assert_eq!(facts["default_theme"], "jupiter");
    let one = c.uapi_good(A, "Variables/get_server_information", &[("name", "mailbox_storage_format")]);
    assert_eq!(one, json!({ "mailbox_storage_format": "maildir" }));
    c.uapi_bad(A, "Variables/get_server_information", &[("name", "cpanel_root_directory")]);
    c.uapi_good(A, "Variables/get_session_information", &[]);
    c.uapi_good(A, "Chkservd/get_exim_ports", &[]);
    c.uapi_good(A, "Chkservd/get_exim_ports_ssl", &[]);
    assert_eq!(c.uapi_good(A, "Domain/is_temporary_domain", &[("domain", "alice.example")]), json!(0));
    c.uapi_bad(A, "Domain/is_temporary_domain", &[("domain", "bob.example")]);
    c.uapi_bad(
        A,
        "Domain/convert_temporary_to_registered",
        &[("domain", "alice.example"), ("registered", "x.example")],
    );
    // Nothing is behind these, and they say so.
    for (name, params) in [
        ("Branding/include", &[("file", "header.tt")][..]),
        ("Branding/get_information_for_applications", &[("docroot", "/x")]),
        ("CSVImport/doimport", &[("domain", "alice.example"), ("id", "x"), ("type", "email")]),
        ("ContactInformation/set_pushbullet_access_token", &[("pushbullet_access_token", "x")]),
        ("Parser/firstfile_relative_uri", &[]),
        ("Pushbullet/send_test_message", &[("access_token", "x-secret")]),
    ] {
        let why = c.uapi_bad(A, name, params);
        assert!(!why.contains("x-secret"), "{why}");
    }
    assert_eq!(c.uapi_good(A, "ContactInformation/get_pushbullet_access_token", &[]), "");
    let frame = c.uapi_good(A, "Chrome/get_dom", &[("page_title", "A & <b>")]);
    assert!(frame["header"].as_str().unwrap().contains("<title>A &amp; &lt;b&gt;</title>"));
    let rename = "Domain/rename_domain";
    let names = [("domain", "alice.example"), ("new_domain", "bob.example")];
    c.uapi_bad(A, rename, &names);
    c.uapi_bad(A, rename, &[names[0], ("new_domain", "wonder.example"), ("docroot", "x")]);
    let done = c.uapi_good(A, rename, &[names[0], ("new_domain", "wonder.example")]);
    assert_eq!(done["message"], "The domain alice.example is wonder.example now.");
    c.uapi_good(A, rename, &[("domain", "wonder.example"), ("new_domain", "alice.example")]);
    c.uapi_good(A, "Domain/temporary_domain_is_disabled", &[]);
    c.uapi_good(A, "EA4/get_php_recommendations", &[]);
    c.uapi_good(A, "EA4/get_recommendations", &[]);
    c.uapi_good(A, "LangPHP/php_get_domain_handler", &[("type", "home")]);
    c.uapi_good(A, "LangPHP/php_get_domain_handler", &[("type", "vhost"), ("vhost", "alice.example")]);
    c.uapi_bad(A, "LangPHP/php_get_domain_handler", &[("type", "vhost"), ("vhost", "bob.example")]);
    let names = c.uapi_good(A, "WebVhosts/list_ssl_capable_domains", &[]);
    assert_eq!(names[1]["domain"], "www.alice.example");
    c.uapi_good(A, "WebVhosts/list_domains", &[]);
    assert_eq!(c.uapi_good(A, "Stats/list_sites", &[("engine", "awstats")]), json!([]));
    c.uapi_good(A, "Stats/list_stats_by_domain", &[("engine", "awstats"), ("domain", "alice.example")]);
    c.uapi_good(A, "StatsManager/get_configuration", &[]);
    let save = "StatsManager/save_configuration";
    let change = |domain: &str, name: &str, enabled: Value| {
        json!([{ "domain": domain, "analyzers": [{ "name": name, "enabled": enabled }] }]).to_string()
    };
    c.uapi_good(A, save, &[("changes", &change("alice.example", "awstats", json!(0)))]);
    c.uapi_bad(A, save, &[("changes", &change("alice.example", "awstats", json!(1)))]);
    c.uapi_bad(A, save, &[("changes", &change("bob.example", "awstats", json!(0)))]);
    c.uapi_bad(A, save, &[("changes", &change("alice.example", "other", json!(0)))]);
    c.uapi_bad(A, save, &[("changes", "{")]);

    // Texts have no numbers.
    c.accept("StatsBar/get_stats", ": missing");
    c.accept("StatsBar/get_stats", ".value: not documented");
    let all = "bandwidthusage|diskusage|fileusage|addondomains|subdomains|parkeddomains|emailaccounts|emailfilters|\
        emailforwarders|autoresponders|ftpaccounts|mysqldatabases|mysqldiskusage|sqldatabases|postgresqldatabases|\
        hostname|shorthostname|sharedip|theme|hostingpackage|kernelversion|operatingsystem|machinetype|cpanelversion";
    let rows = c.uapi_good(A, "StatsBar/get_stats", &[("display", all)]);
    let row = |id: &str| rows.as_array().unwrap().iter().find(|r| r["id"] == id).cloned().unwrap_or_default();
    assert_eq!((&row("addondomains")["_max"], &row("addondomains")["is_maxed"]), (&json!("0"), &json!(1)));
    assert_eq!((&row("diskusage")["_max"], &row("diskusage")["max"]), (&json!("10240.00"), &json!("10 GB")));
    assert_eq!(row("autoresponders")["max"], "unlimited");
    let full = c.uapi_good(A, "StatsBar/get_stats", &[("display", "diskusage|addondomains"), ("warnings", "1")]);
    assert_eq!((full.as_array().map(Vec::len), &full[0]["id"]), (Some(1), &json!("addondomains")));
}

#[test]
fn tools_by_their_names() {
    let (mut c, _) = client();
    let one = c.uapi_good(A, "Branding/get_application_information", &[("app_key", "email_accounts")]);
    assert_eq!((&one["feature"], &one["url"]), (&json!("popaccts"), &json!("mailboxes")));
    c.uapi_bad(A, "Branding/get_application_information", &[("app_key", "teleport")]);
    let two = c.uapi_good(A, "Branding/get_applications", &[("app_keys", "file_manager,cron_jobs")]);
    assert_eq!(two.as_object().map(|o| o.len()), Some(2));
    // Tools here need no program, script or condition of their own.
    for at in [".deprecated", ".if", ".module", ".onclick", ".target", ".touch"] {
        c.accept("Branding/get_available_applications", &format!("{at}: missing"));
    }
    c.accept("Branding/get_available_applications", ".key: not documented");
    let all = c.uapi_good(A, "Branding/get_available_applications", &[("nvarglist", "preferences|email")]);
    assert_eq!((&all["grouporder"][0], &all["grouporder"][1]), (&json!("preferences"), &json!("email")));
    assert_eq!(all["index"]["change_password"], json!([0, 0]));
}

#[test]
fn several_functions_in_one_call() {
    let (mut c, home) = client();
    let two = [
        ("command", r#"["Locale","get_attributes"]"#),
        ("command", r#"["Fileman","save_file_content",{"dir":"/home/alice","file":"a","content":"x"}]"#),
    ];
    for at in [".metadata.transformed: missing", ".warnings", ".messages", ".errors"] {
        c.accept("Batch/strict", at);
    }
    let done = c.uapi_good(A, "Batch/strict", &two);
    assert_eq!((done.as_array().map(Vec::len), &done[0]["data"]["locale"]), (Some(2), &json!("en")));
    assert!(home.join("a").exists());
    std::fs::remove_file(home.join("a")).unwrap();
    // The first failure ends it, and nothing runs if one of them cannot be read.
    let why = c.uapi_bad(A, "Batch/strict", &[("command", r#"["Locale","fly"]"#), two[1]]);
    assert!(why.contains("Command 1 (Locale/fly)"), "{why}");
    c.uapi_bad(A, "Batch/strict", &[two[1], ("command", "x")]);
    c.uapi_bad(A, "Batch/strict", &[two[1], ("command", r#"["Batch","strict"]"#)]);
    assert!(!home.join("a").exists());
}
