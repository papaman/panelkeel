//! What the administrator's scripts change, seen through the functions of the panel.

use panelkeel_cli::scripts;
use panelkeel_testing::Client;
use serde_json::{Value, json};

fn run(c: &Client, line: &str) -> Result<(), String> {
    let mut words = line.split(' ').map(String::from);
    scripts::run(&words.next().unwrap(), words.collect(), &c.broker)
}

fn good(c: &Client, line: &str) {
    run(c, line).unwrap_or_else(|e| panic!("{line}: {e}"));
}

fn bad(c: &Client, line: &str, why: &str) {
    let e = run(c, line).expect_err(line);
    assert!(e.contains(why), "{line}: {e}");
}

fn client() -> Client {
    let mut c = Client::new();
    for user in ["alice", "bob"] {
        c.good("createacct", &[("username", user), ("domain", &format!("{user}.example"))]);
    }
    c
}

#[test]
fn services() {
    let mut c = client();
    for name in ["httpd", "apache", "exim", "dovecot"] {
        good(&c, &format!("restartsrv_{name} --restart --hard"));
    }
    good(&c, "restartsrv_httpd --check");
    bad(&c, "restartsrv_httpd --stop", "configureservice service=httpd");
    // Not installed in this pretended machine.
    bad(&c, "restartsrv_named", "not installed");
    good(&c, "restartsrv_pdns --notconfigured-ok");
    c.good("configureservice", &[("service", "exim"), ("enabled", "0")]);
    bad(&c, "restartsrv_exim --check", "does not run");
    bad(&c, "restartsrv_exim", "switched off");
    bad(&c, "restartsrv_exim now", "too many");
    // Every name leads to a service that the panel knows.
    for path in scripts::paths().iter().filter(|p| p.contains("restartsrv_")) {
        good(
            &c,
            &format!("{} --check --notconfigured-ok", path.rsplit('/').next().unwrap()).replace("_exim", "_httpd"),
        );
    }
}

#[test]
fn php() {
    let mut c = client();
    c.accept("php_get_vhost_versions", ".phpversion_source[]");
    let versions = |c: &mut Client| -> Vec<(Value, bool)> {
        let all = c.good("php_get_vhost_versions", &[])["data"]["versions"].clone();
        let row = |v: &Value| (v["version"].clone(), v["phpversion_source"][0]["system_default"] == 1);
        all.as_array().unwrap().iter().map(row).collect()
    };
    let (old, new) = (json!("ea-php81"), json!("ea-php83"));
    c.good("php_set_vhost_versions", &[("version", "ea-php81"), ("vhost", "alice.example")]);
    good(&c, "mass_change_php_setting ea-php81 ea-php83 --dryrun");
    assert_eq!(versions(&mut c), [(old.clone(), false), (new.clone(), true)]);
    bad(&c, "mass_change_php_setting ea-php81 ea-php70", "not installed");
    bad(&c, "mass_change_php_setting ea-php81", "two versions");
    good(&c, "mass_change_php_setting ea-php81 ea-php83 --verbose");
    assert_eq!(versions(&mut c), [(new.clone(), false), (new.clone(), true)]);

    // One website keeps its choice, the other one follows.
    good(&c, "rebuild_phpconf --default=ea-php81 --dryrun");
    good(&c, "rebuild_phpconf --default ea-php81");
    assert_eq!(versions(&mut c), [(new, false), (old, true)]);
    good(&c, "rebuild_phpconf --current");
    good(&c, "rebuild_phpconf --available");
    bad(&c, "rebuild_phpconf --default=ea-php70", "not installed");
    bad(&c, "rebuild_phpconf --ea-php81=cgi", "Unknown option");
    bad(&c, "rebuild_phpconf", "exactly one");

    // Writing the files again changes no choice.
    let before = versions(&mut c);
    c.system(|s| s.sites.clear());
    good(&c, "php_fpm_config --rebuild --domain=alice.example");
    c.system(|s| assert!(s.sites.contains_key("alice") && !s.sites.contains_key("bob")));
    good(&c, "rebuildhttpdconf");
    c.system(|s| assert!(s.sites.contains_key("bob")));
    assert_eq!(versions(&mut c), before);
    for line in ["php_fpm_config --check --json", "php_fpm_config --convert_all", "show_php_settings"] {
        good(&c, line);
    }
    bad(&c, "php_fpm_config --rebuild --domain=nobody.example", "no website");
    bad(&c, "php_fpm_config --check --domain=alice.example", "belongs to");
    bad(&c, "php_fpm_config --rebuild --check", "exactly one");
}

#[test]
fn protection() {
    let mut c = client();
    c.good("enable_cpgreylist", &[]);
    c.accept("create_cpgreylist_trusted_host", ".ips_failed");
    c.good("create_cpgreylist_trusted_host", &[("ip", "198.51.100.1"), ("comment", "ours")]);
    good(&c, "manage_greylisting --export");
    let file = std::env::temp_dir().join(format!("panelkeel-greylist-{}", std::process::id()));
    std::fs::write(&file, r#"[{"host_ip":"198.51.100.9","comment":"new"}]"#).unwrap();
    good(&c, &format!("manage_greylisting --import={}", file.display()));
    std::fs::write(&file, "secret").unwrap();
    let why = run(&c, &format!("manage_greylisting --import={}", file.display())).unwrap_err();
    assert!(!why.contains("secret"), "{why}");
    std::fs::write(&file, r#"[{"host_ip":"198.51.100.10"},{}]"#).unwrap();
    bad(&c, &format!("manage_greylisting --import={}", file.display()), "Nothing was changed");
    std::fs::remove_file(&file).unwrap();
    let hosts = c.good("read_cpgreylist_trusted_hosts", &[])["data"]["greylist_trusted_hosts"].clone();
    assert_eq!((hosts.as_array().unwrap().len(), &hosts[1]["comment"]), (2, &json!("new")), "{hosts}");
    good(&c, "manage_greylisting --trust=google");
    bad(&c, "manage_greylisting --trust=nobody", "1 of 1");
    bad(&c, "manage_greylisting --reset", "Unknown option");

    let url = "https://rules.example/meta_Acme.yaml";
    good(&c, &format!("modsec_vendor add {url}"));
    let set = |c: &mut Client| {
        let all = c.good("modsec_get_vendors", &[])["data"]["vendors"].clone();
        all.as_array().unwrap().iter().find(|v| v["vendor_id"] == "Acme").cloned()
    };
    good(&c, "modsec_vendor disable Acme");
    good(&c, "modsec_vendor enable_updates Acme");
    let now = set(&mut c).unwrap();
    assert_eq!((&now["enabled"], &now["update"]), (&json!(0), &json!(1)));
    for line in ["list", "update --auto", "update Acme", "enable Acme", "disable-updates Acme", "enable-configs Acme"] {
        // The same version again is refused by the panel, which the script passes on.
        match run(&c, &format!("modsec_vendor {line}")) {
            Ok(()) => {}
            Err(why) => assert!(line.starts_with("update"), "{line}: {why}"),
        }
    }
    bad(&c, "modsec_vendor update Other", "no set");
    bad(&c, "modsec_vendor explode Acme", "no action");
    bad(&c, "modsec_vendor remove", "one more argument");
    good(&c, "modsec_vendor remove Acme");
    assert!(set(&mut c).is_none());
}

#[test]
fn backups_and_transfers() {
    let c = client();
    good(&c, "backup_restore_manager list");
    good(&c, "backup_restore_manager state");
    good(&c, "backup_restore_manager is_active");
    good(&c, "backup_restore_manager delete_all_finished");
    bad(&c, "backup_restore_manager add user=alice restore_point=2021-01-25", "reason = There is no backup");
    bad(&c, "backup_restore_manager add user=alice", "needs restore_point");
    bad(&c, "backup_restore_manager list user=alice", "no option “user”");
    bad(&c, "backup_restore_manager add delete", "exactly one action");
    bad(&c, "backup --allow-override", "not supported");

    bad(&c, "transfer_accounts_as_root --user=alice", "--host");
    bad(&c, "transfer_accounts_as_root --host=old.example", "--user");
    bad(&c, "transfer_accounts_as_root --host=old.example --user=a --sshkey=k", "not supported");
    let start = "transfer_accounts_as_root --host=old.example --user=a";
    bad(&c, &format!("{start} --session=password=secret"), "standard input");
    bad(&c, &format!("{start} --session=user=other"), "cannot be given");
    bad(&c, &format!("{start} --user=b --enqueue=localuser=c"), "for one account");
    bad(&c, "transfer_account_as_user --host=old.example --user=a --user=b", "one account");
    bad(&c, "view_transfer t123", "");
    good(&c, "cleandns");
}
