//! What settings do, one part after the other. The parts' own tests cover those that they had first.

use super::*;
use crate::{FakeSystem, Panel, now, store::Store};
use panelkeel_proto::mail::{NewPassword, Outgoing, Quota};
use panelkeel_proto::session::Service;
use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, Secret};
use panelkeel_proto::{db, domains, features, files, mail, security, session, stats};

type Test = Panel<FakeSystem>;

fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["alice", "bob"] {
        root(&p, crate::every::create(user)).unwrap();
    }
    p.lock()
        .store
        .update(|s| {
            // As if they had been here for long.
            for a in s.accounts.values_mut() {
                a.created_at = 0;
                (a.limits.parked_domains, a.limits.mailbox_quota_mb, a.limits.quota_mb) = (None, None, None);
            }
            s.mail.domains_since.values_mut().for_each(|t| *t = 0);
        })
        .unwrap();
    (p, dir)
}

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

/// As the account itself.
fn own(p: &Test, user: &str, op: AnyOp) -> Outcome {
    let uid = p.lock().store.state.accounts[user].uid;
    p.handle_local_user(Request { auth: Auth::LocalUser, op }, uid)
}

fn try_set(p: &Test, key: &str, value: &str) -> Outcome {
    root(p, AnyOp::Settings(Op::Set { module: Module::Main, key: key.into(), value: value.into() }))
}

fn set(p: &Test, key: &str, value: &str) {
    try_set(p, key, value).unwrap();
}

fn why(outcome: Outcome) -> String {
    match outcome {
        Err(Failure::Rejected(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn mail_file(p: &Test, name: &str) -> String {
    let path = std::path::Path::new("/etc/panelkeel-mail").join(name);
    p.lock().system.mail.files.get(&path).map(|f| f.text.clone()).unwrap_or_default()
}

fn mailbox(p: &Test, address: &str, quota: Quota) -> Option<u64> {
    let password = NewPassword::Plain(Secret("a-long-Secret-7".into()));
    let (account, address) = ("alice".to_owned(), address.to_owned());
    let op = mail::Op::AddMailbox { account, address: address.clone(), password, quota, welcome: false };
    root(p, AnyOp::Mail(op)).unwrap();
    p.lock().store.state.mail.accounts["alice"].boxes[&address].quota_mb
}

/// The messages since the last look: receiver and text.
fn messages(p: &Test) -> Vec<(String, String)> {
    p.deliver();
    let mut all = vec![];
    p.with_system(|s| all = std::mem::take(&mut s.server.now.lock().unwrap().messages));
    all
}

#[test]
fn what_makes_no_sense_here_is_refused_with_the_reason() {
    let (p, _dir) = panel();
    // What is always so can be read, and “changed” to what it is.
    set(&p, "mailserver", "dovecot");
    let get = |key: &str| root(&p, AnyOp::Settings(Op::Get { module: Module::Main, key: key.into() }));
    assert!(matches!(get("requiressl"), Ok(AnyReply::Settings(Reply::Setting(s))) if s.value == "1"));
    assert!(why(try_set(&p, "requiressl", "0")).contains("always “1”"));
    assert!(why(try_set(&p, "proxysubdomains", "1")).contains("cannot be set on this server"));
    assert!(why(get("maxmem")).contains("cannot be set on this server"));
    assert!(why(try_set(&p, "nonsense", "1")).contains("has no setting"));
    for user in ["alice", "bob"] {
        let op = Op::Set { module: Module::Main, key: "maxemailsperhour".into(), value: "undef".into() };
        assert!(own(&p, user, AnyOp::Settings(op)).is_err());
    }
}

#[test]
fn limits_of_the_server_reach_the_mail_server() {
    let (p, _dir) = panel();
    assert!(!mail_file(&p, "accounts").contains("perhour="));
    set(&p, "maxemailsperhour", "100");
    assert!(mail_file(&p, "accounts").contains(" perhour=100 most=125"));
    set(&p, "email_send_limits_defer_cutoff", "100");
    assert!(mail_file(&p, "accounts").contains(" perhour=100 most=100"));
    // The package can say less, and not more.
    for (package, both) in [(40, "perhour=40 most=40"), (400, "perhour=100 most=100")] {
        p.lock().store.update(|s| s.accounts.get_mut("alice").unwrap().limits.email_per_hour = Some(package)).unwrap();
        p.lock().publish_mail().unwrap();
        let line = mail_file(&p, "accounts").lines().find(|l| l.starts_with("alice:")).unwrap().to_owned();
        assert!(line.contains(both), "{line}");
    }
    assert!(try_set(&p, "email_send_limits_defer_cutoff", "99").is_err());
    set(&p, "maxemailsperhour", "0");
    assert!(!mail_file(&p, "accounts").lines().any(|l| l.starts_with("bob:") && l.contains("perhour")));
}

#[test]
fn new_accounts_and_domains_get_the_chosen_default_address() {
    let (p, _dir) = panel();
    set(&p, "defaultmailaction", "fail");
    root(&p, crate::every::create("carol")).unwrap();
    let op = domains::Op::AddAlias { account: "alice".into(), domain: "later.example".into(), on: None };
    root(&p, AnyOp::Domains(op)).unwrap();
    let accounts = p.lock().store.state.mail.accounts.clone();
    assert!(accounts["carol"].defaults["carol.example"].starts_with(":fail:"));
    assert!(!accounts["alice"].defaults.contains_key("alice.example"), "what was there stays");
    assert!(accounts["alice"].defaults["later.example"].starts_with(":fail:"));
}

#[test]
fn new_mailboxes_get_the_chosen_quota() {
    let (p, _dir) = panel();
    assert_eq!(mailbox(&p, "a@alice.example", Quota::Default), Some(32768));
    set(&p, "email_account_quota_userdefined_default_value", "700");
    assert_eq!(mailbox(&p, "b@alice.example", Quota::Default), Some(700));
    set(&p, "email_account_quota_default_selected", "unlimited");
    assert_eq!(mailbox(&p, "c@alice.example", Quota::Default), None);
    // The package counts first.
    p.lock().store.update(|s| s.accounts.get_mut("alice").unwrap().limits.mailbox_quota_mb = Some(500)).unwrap();
    assert_eq!(mailbox(&p, "d@alice.example", Quota::Default), Some(500));
}

#[test]
fn parts_of_the_mail_server_can_be_switched_off() {
    let (p, _dir) = panel();
    let has = |feature: &str| crate::features::has(&p.lock().store.state, "alice", feature);
    let line = |file: &str| mail_file(&p, file).lines().find(|l| l.starts_with("alice:")).unwrap_or("").to_owned();
    p.lock()
        .store
        .update(|s| {
            let m = s.mail.accounts.get_mut("alice").unwrap();
            m.waiting.insert("alice".into());
            m.lists.insert("news@alice.example".into());
        })
        .unwrap();
    p.lock().publish_mail().unwrap();
    assert!(line("accounts").contains("spam=1") && line("users").contains("spam.sieve"));
    assert!(mail_file(&p, "verify").contains("alice") && mail_file(&p, "lists").contains("news@alice.example"));

    set(&p, "skipspambox", "1");
    assert!(line("accounts").contains("spam=1") && !line("users").contains("spam.sieve"));
    set(&p, "skipspamassassin", "1");
    assert!(line("accounts").contains("spam=0"));
    set(&p, "skipboxtrapper", "1");
    set(&p, "skipmailman", "1");
    assert_eq!((mail_file(&p, "verify"), mail_file(&p, "lists")), Default::default());
    for feature in ["spamassassin", "spambox", "boxtrapper", "lists"] {
        assert!(!has(feature), "{feature}");
    }
    assert!(has("popaccts"));
    // Even for an account whose own settings say otherwise.
    let own_choice =
        features::Op::SetOverrides { user: "alice".into(), settings: [("spamassassin".to_owned(), Some(true))].into() };
    root(&p, AnyOp::Features(own_choice)).unwrap();
    assert!(!has("spamassassin"));
    set(&p, "skipspamassassin", "0");
    assert!(line("accounts").contains("spam=1") && has("spamassassin"), "the account's choice was kept");

    let webmail = || match root(&p, AnyOp::Session(session::Op::HasWebmail)) {
        Ok(AnyReply::Session(session::Reply::HasWebmail(on))) => on,
        other => panic!("{other:?}"),
    };
    assert!(webmail());
    set(&p, "skiproundcube", "1");
    assert!(!webmail());
}

/// A message with this many recipients, sent `ago` seconds ago with this login.
fn sent(id: u32, ago: i64, login: &str, recipients: usize) -> String {
    let to: Vec<String> = (0..recipients).map(|i| format!("r{i}-{id}@far.example")).collect();
    format!(
        "{} 1xgVS3-00000000{id:03}-2ATk <= {login} H=(x) [192.0.2.7]:4711 P=esmtpsa A=plain:{login} S=1 for {}\n",
        time(ago),
        to.join(" ")
    )
}

fn time(ago: i64) -> String {
    chrono::DateTime::from_timestamp(now() - ago, 0).unwrap().format("%Y-%m-%d %H:%M:%S +0000").to_string()
}

fn log(p: &Test, lines: &str) {
    p.with_system(|s| s.delivery.log = lines.into());
}

#[test]
fn who_writes_to_very_many_is_noticed_and_stopped() {
    let (p, _dir) = panel();
    mailbox(&p, "info@alice.example", Quota::Default);
    root(
        &p,
        AnyOp::Settings(Op::Set {
            module: Module::Basic,
            key: "CONTACTEMAIL".into(),
            value: "admin@far.example".into(),
        }),
    )
    .unwrap();
    set(&p, "email_outbound_spam_detect_threshold", "10");
    messages(&p);
    let outgoing = |address: &str| p.lock().store.state.mail.accounts["alice"].boxes[address].outgoing;

    // Ten are not too many, and what is older than an hour does not count.
    log(&p, &(sent(1, 4000, "info@alice.example", 50) + &sent(2, 100, "info@alice.example", 10)));
    p.watch_senders();
    assert!(messages(&p).is_empty());

    log(&p, &sent(3, 100, "info@alice.example", 11));
    p.watch_senders();
    let told = messages(&p);
    assert!(
        told.len() == 1 && told[0].0 == "admin@far.example" && told[0].1.contains("info@alice.example"),
        "{told:?}"
    );
    assert_eq!(outgoing("info@alice.example"), Outgoing::Allowed, "only a message, by default");
    p.watch_senders();
    assert!(messages(&p).is_empty(), "once");

    set(&p, "email_outbound_spam_detect_action", "hold");
    log(&p, &sent(4, -5, "info@alice.example", 11));
    p.watch_senders();
    assert_eq!(outgoing("info@alice.example"), Outgoing::Held);
    // Whom an administrator lets send again is not stopped for the same mail.
    p.lock()
        .change_mail("alice", |m| {
            m.boxes.get_mut("info@alice.example").unwrap().outgoing = Outgoing::Allowed;
            Ok(())
        })
        .unwrap();
    p.with_system(|s| s.delivery.log = s.delivery.log.replace(&time(-5), &time(5)));
    p.watch_senders();
    assert_eq!(outgoing("info@alice.example"), Outgoing::Allowed);

    // The main mailbox and programs stand for the account.
    set(&p, "email_outbound_spam_detect_action", "block");
    log(&p, &sent(5, 100, "bob", 11));
    p.watch_senders();
    assert_eq!(p.lock().store.state.mail.accounts["bob"].outgoing, Outgoing::Refused);

    messages(&p);
    set(&p, "email_outbound_spam_detect_enable", "0");
    log(&p, &sent(6, 100, "alice", 30));
    p.watch_senders();
    assert!(messages(&p).is_empty());
    set(&p, "emailsperdaynotify", "29");
    p.watch_senders();
    assert!(messages(&p)[0].1.contains("30 recipients within a day"));
}

#[test]
fn an_account_pauses_while_too_much_cannot_be_delivered() {
    let (p, _dir) = panel();
    let tried = |ago: i64, bad: usize, good: usize| {
        let mut text = sent(7, ago, "alice", bad + good);
        for i in 0..bad + good {
            let (sign, end) = if i < bad { ("**", ": No such user") } else { ("=>", " C=\"250 ok\"") };
            text += &format!(
                "{} 1xgVS3-00000000007-2ATk {sign} r{i}-7@far.example R=elsewhere T=remote_smtp{end}\n",
                time(ago)
            );
        }
        text
    };
    let paused = || mail_file(&p, "accounts").lines().any(|l| l.starts_with("alice:") && l.contains(" paused=1"));
    log(&p, &tried(100, 6, 4));
    p.watch_senders();
    assert!(!paused(), "off unless somebody chose a share");
    set(&p, "email_send_limits_max_defer_fail_percentage", "61");
    p.watch_senders();
    assert!(!paused());
    set(&p, "email_send_limits_max_defer_fail_percentage", "60");
    set(&p, "email_send_limits_min_defer_fail_to_trigger_protection", "7");
    p.watch_senders();
    assert!(!paused(), "too few");
    set(&p, "email_send_limits_min_defer_fail_to_trigger_protection", "6");
    p.watch_senders();
    assert!(paused());
    // An hour later nothing of it counts.
    log(&p, &tried(3700, 6, 4));
    p.watch_senders();
    assert!(!paused());
    // The share of the package alone is enough.
    set(&p, "email_send_limits_max_defer_fail_percentage", "undef");
    p.lock().store.update(|s| s.accounts.get_mut("alice").unwrap().limits.defer_fail_percentage = Some(50)).unwrap();
    log(&p, &tried(100, 6, 4));
    p.watch_senders();
    assert!(paused());
}

fn enter(p: &Test, ip: &str) -> (Secret, Secret) {
    let auth = Auth::Password {
        user: "alice".into(),
        password: "alice-password".into(),
        service: Service::Customer,
        ip: ip.parse().unwrap(),
    };
    match p.handle(Request { auth, op: AnyOp::Session(session::Op::SignIn) }, false) {
        Ok(AnyReply::Session(session::Reply::Session { id, security_token, .. })) => (id, security_token),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_session_stays_with_its_address() {
    let (p, _dir) = panel();
    let works = |(id, token): &(Secret, Secret), ip: &str| {
        let (id, security_token) = (id.0.clone(), token.0.clone());
        let auth = Auth::Session { id, security_token, service: Service::Customer, ip: ip.parse().unwrap() };
        p.handle(Request { auth, op: AnyOp::Session(session::Op::WhoAmI) }, false).is_ok()
    };
    let (four, six) = (enter(&p, "192.0.2.10"), enter(&p, "2001:db8:1:2::3"));
    assert!(works(&four, "192.0.2.10") && !works(&four, "192.0.2.11"));
    set(&p, "cookieipvalidation", "loose");
    assert!(works(&four, "192.0.2.11") && !works(&four, "192.0.3.10") && !works(&four, "2001:db8:1:2::3"));
    assert!(works(&six, "2001:db8:1:ffff::1") && !works(&six, "2001:db8:2::3"));
    set(&p, "cookieipvalidation", "disabled");
    assert!(works(&four, "203.0.113.9"));
    set(&p, "cookieipvalidation", "strict");
    assert!(!works(&four, "192.0.2.11"));
}

#[test]
fn who_may_open_an_account_can_be_limited() {
    let (p, _dir) = panel();
    p.lock().store.update(|s| s.accounts.get_mut("bob").unwrap().owner = "nina".into()).unwrap();
    let open = |user: &str| {
        let (user, service) = (user.to_owned(), Service::Customer);
        root(&p, AnyOp::Session(session::Op::CreateAddress { user, service, security_token: None })).is_ok()
    };
    assert!(open("alice") && open("bob"));
    set(&p, "account_login_access", "owner");
    assert!(open("alice") && !open("bob"), "root owns only the first");
    set(&p, "account_login_access", "user");
    assert!(!open("alice") && !open("bob"));
}

#[test]
fn the_web_program_learns_its_settings_before_anybody_signs_in() {
    let (p, _dir) = panel();
    let ask = || {
        let auth = Auth::Nobody { ip: "192.0.2.10".parse().unwrap() };
        match p.handle(Request { auth, op: AnyOp::Settings(Op::ForWeb) }, false) {
            Ok(AnyReply::Settings(Reply::ForWeb(w))) => (w.autocomplete, w.after_sign_out, w.upload_mb),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(ask(), (true, String::new(), None));
    set(&p, "allow_login_autocomplete", "0");
    set(&p, "logout_redirect_url", "https://shop.example/bye");
    set(&p, "file_upload_max_bytes", "20");
    assert_eq!(ask(), (false, "https://shop.example/bye".into(), Some(20)));
    for bad in ["javascript:alert(1)", "//evil.example", "https://a.example/\r\nX: y", "shop.example"] {
        assert!(try_set(&p, "logout_redirect_url", bad).is_err(), "{bad}");
    }
}

#[test]
fn domains_follow_the_administrators_choices() {
    let (p, _dir) = panel();
    let sub = |user: &str, name: &str| {
        let (account, name) = (Some(user.to_owned()), name.to_owned());
        AnyOp::Domains(domains::Op::AddSubdomain { account, name, parent: None, docroot: None, canonical: false })
    };
    let alias = |domain: &str| {
        AnyOp::Domains(domains::Op::AddAlias { account: "alice".into(), domain: domain.into(), on: None })
    };
    // Below a domain of another account.
    assert!(root(&p, alias("x.bob.example")).is_err());
    set(&p, "allowwhmparkonothers", "1");
    root(&p, alias("x.bob.example")).unwrap();
    assert!(root(&p, alias("bob.example")).is_err(), "the domain itself stays");
    set(&p, "allowremotedomains", "1");
    set(&p, "allowunregistereddomains", "1");
    assert!(own(&p, "alice", alias("y.bob.example")).is_err(), "that was for administrators");
    set(&p, "allowparkonothers", "1");
    own(&p, "alice", alias("y.bob.example")).unwrap();

    // Well-known names.
    p.with_system(|s| s.common_domains = "# mine\nbig-bank.example\n".into());
    for name in ["gmail.com", "mail.google.com", "big-bank.example"] {
        assert!(why(own(&p, "alice", alias(name))).contains("well-known"), "{name}");
    }
    root(&p, alias("big-bank.example")).unwrap();
    set(&p, "blockcommondomains", "0");
    own(&p, "alice", alias("gmail.com")).unwrap();

    // The server's own name.
    let host = crate::system::System::hostname(&p.lock().system);
    let reseller_may = || crate::domains::reseller_may_choose(&p.lock(), "dora", &format!("dora.{host}")).is_ok();
    assert!(!reseller_may());
    set(&p, "allowresellershostnamedomainsubdomains", "1");
    assert!(reseller_may());
    assert!(own(&p, "alice", sub("alice", &format!("z.{host}"))).is_err(), "customers have a setting of their own");
}

#[test]
fn customers_can_be_kept_from_installing_certificates() {
    let (p, _dir) = panel();
    let has = || crate::features::has(&p.lock().store.state, "alice", "sslinstall");
    assert!(has());
    set(&p, "allowcpsslinstall", "0");
    assert!(!has());
}

#[test]
fn messages_about_limits_follow_the_settings() {
    let (p, _dir) = panel();
    set(&p, "emailusers_diskusage_warn_percent", "50");
    set(&p, "emailusersbandwidthexceed80", "0");
    set(&p, "emailusersbandwidthexceed70", "1");
    root(
        &p,
        AnyOp::Settings(Op::Set {
            module: Module::Basic,
            key: "CONTACTEMAIL".into(),
            value: "admin@far.example".into(),
        }),
    )
    .unwrap();
    let use_disk = |quota: u64| {
        p.lock()
            .store
            .update(|s| {
                let a = s.accounts.get_mut("alice").unwrap();
                a.contact_email = "alice@far.example".into();
                (a.limits.quota_mb, a.limits.bandwidth_mb) = (Some(quota), Some(100));
            })
            .unwrap();
    };
    let watch = |mb: u64| {
        p.lock().watch_limits("alice", "2026-12", mb << 20).unwrap();
        messages(&p).into_iter().map(|(to, _)| to).collect::<Vec<_>>()
    };
    // The tests' system always uses 14 MB.
    use_disk(20);
    assert_eq!(watch(0), ["alice@far.example"], "70 %, above the 50 chosen here");
    use_disk(15);
    assert_eq!(watch(0), ["alice@far.example", "admin@far.example"], "93 %: the administrator hears of it too");
    use_disk(14);
    set(&p, "skipdiskcheck", "1");
    assert!(watch(0).is_empty());
    assert_eq!(watch(71).len(), 1);
    assert!(watch(85).is_empty(), "80 was turned off");
    set(&p, "emailusersbandwidthexceed", "0");
    assert!(watch(100).is_empty());
}

#[test]
fn new_packages_take_the_servers_values() {
    let (p, _dir) = panel();
    let ask = || match root(&p, AnyOp::Settings(Op::ForPackages)) {
        Ok(AnyReply::Settings(Reply::ForPackages { quota, bandwidth, mailbox })) => (quota, bandwidth, mailbox),
        other => panic!("{other:?}"),
    };
    assert_eq!(ask(), (10240, 1_048_576, 1024));
    set(&p, "default_pkg_quota", "500");
    assert_eq!(ask().0, 500);
}

#[test]
fn visitor_logs_follow_the_server_until_an_account_chooses() {
    let (p, _dir) = panel();
    let ask = |user: &str| match own(&p, user, AnyOp::Stats(stats::Op::ArchiveSettings { account: user.into() })) {
        Ok(AnyReply::Stats(stats::Reply::Archive { choice, server_days })) => {
            (choice.on, choice.only_this_month, server_days)
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(ask("alice"), (true, true, 0));
    let choice =
        stats::Op::SetArchive { account: "bob".into(), archive: Some(false), only_this_month: None, days: None };
    own(&p, "bob", AnyOp::Stats(choice)).unwrap();
    set(&p, "default_remove-old-archived-logs", "0");
    set(&p, "web_log_retention_days", "30");
    assert_eq!(ask("alice"), (true, false, 30));
    assert_eq!(ask("bob"), (false, true, 30), "what bob chose, and what held then");
    set(&p, "default_archive-logs", "0");
    assert_eq!(ask("alice"), (false, false, 30));
    assert!(try_set(&p, "web_log_retention_days", "2").is_err());
}

#[test]
fn old_hits_of_the_firewall_are_left_out() {
    let (p, _dir) = panel();
    let count = || match root(&p, AnyOp::Security(security::Op::Waf(security::WafOp::Log))) {
        Ok(AnyReply::Security(security::Reply::Log(all))) => all.len(),
        other => panic!("{other:?}"),
    };
    let all = count();
    assert!(all > 0);
    p.with_system(|s| {
        let today = chrono::Local::now().format("%d/%b/%Y").to_string();
        s.security.waf_log = s.security.waf_log.replace(&today, "01/Jan/2024");
    });
    assert_eq!(count(), 0);
    set(&p, "modsec_keep_hits", "0");
    assert_eq!(count(), all);
}

#[test]
fn new_databases_can_have_a_short_prefix() {
    let (p, _dir) = panel();
    let may = |name: &str| p.lock().new_database_name("alexandria1", name, None).is_ok();
    p.lock()
        .store
        .update(|s| {
            let a = s.accounts["alice"].clone();
            s.accounts.insert("alexandria1".into(), a);
        })
        .unwrap();
    let usual = || match root(&p, AnyOp::Db(db::Op::Restrictions { account: "alexandria1".into() })) {
        Ok(AnyReply::Db(db::Reply::Restrictions { prefix, .. })) => prefix,
        other => panic!("{other:?}"),
    };
    assert!(may("alexandria1_shop") && usual() == "alexandria1_");
    set(&p, "force_short_prefix", "1");
    assert!(may("alexandr_shop") && !may("alexandria1_shop") && usual() == "alexandr_");
}

#[test]
fn the_trash_is_emptied_only_when_asked() {
    let (p, _dir) = panel();
    let home = p.lock().system.files.0.root.join("alice");
    std::fs::create_dir_all(home.join("public_html")).unwrap();
    let throw_away = |name: &str| {
        std::fs::write(home.join(name), "x").unwrap();
        let work = files::Work::Trash { path: name.into() };
        own(&p, "alice", AnyOp::Files(files::Op { account: "alice".into(), work })).unwrap();
    };
    let left = || std::fs::read_dir(home.join(".trash")).map_or(0, |all| all.count());
    throw_away("old.txt");
    let before = left();
    assert!(before > 0);
    p.empty_old_trash();
    set(&p, "empty_trash_days", "3");
    p.empty_old_trash();
    assert_eq!(left(), before, "too young");
    set(&p, "empty_trash_days", "0");
    p.empty_old_trash();
    assert!(left() < before);
}
