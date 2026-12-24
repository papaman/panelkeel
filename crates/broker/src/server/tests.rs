use super::*;
use crate::store::Store;
use panelkeel_proto::{Auth, Request, Secret, resellers};

struct Server {
    panel: Panel<FakeSystem>,
    fake: Fake,
    _dir: tempfile::TempDir,
}

use crate::FakeSystem;

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let system = FakeSystem::default();
        let fake = system.server.clone();
        let s = Self { panel: Panel::new(store, system), fake, _dir: dir };
        s.root(AnyOp::Settings(panelkeel_proto::settings::Op::Set {
            module: Module::Basic,
            key: "CONTACTEMAIL".into(),
            value: "admin@example.net".into(),
        }))
        .unwrap();
        s
    }
    fn root(&self, op: AnyOp) -> Outcome {
        self.panel.handle(Request { auth: Auth::LocalRoot, op }, true)
    }
    fn run(&self, op: Op) -> Result<Reply, String> {
        match self.root(AnyOp::Server(op)) {
            Ok(AnyReply::Server(r)) => Ok(r),
            Ok(_) => panic!("another kind of reply"),
            Err(Failure::Rejected(m)) => Err(m),
            Err(e) => Err(format!("{e:?}")),
        }
    }
    fn change(&self, with: impl FnOnce(&mut FakeMachine)) {
        with(&mut locked(&self.fake.now));
    }
    fn set(&self, key: &Key, value: &str) {
        let (module, key, value) = (key.module, key.name.into(), value.into());
        self.root(AnyOp::Settings(panelkeel_proto::settings::Op::Set { module, key, value })).unwrap();
    }
    /// The subjects of the messages since the last call.
    fn told(&self) -> Vec<String> {
        let all = std::mem::take(&mut locked(&self.fake.now).messages);
        let subject =
            |m: &str| m.lines().find_map(|l| l.strip_prefix("Subject: [server.example.com] ")).unwrap().to_owned();
        all.iter().map(|(_, m)| subject(m)).collect()
    }
    fn round(&self) -> (Vec<String>, Vec<String>) {
        self.panel.check_server();
        let restarted = std::mem::take(&mut locked(&self.fake.now).restarted);
        (restarted, self.told())
    }
    fn unit(&self, id: &str, state: &str) {
        self.change(|m| m.units.iter_mut().find(|u| u.id == id).unwrap().state = state.into());
    }
    fn account(&self, user: &str) {
        let op = AnyOp::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret("correct horse battery".into())),
            contact_email: String::new(),
            package: "default".into(),
        };
        self.root(op).unwrap();
    }
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().unwrap()
}

#[test]
fn a_stopped_service_comes_back_and_is_reported_once() {
    let s = Server::new();
    assert_eq!(s.round(), (vec![], vec![]));
    s.unit("apache2.service", "failed");
    let (restarted, told) = s.round();
    assert_eq!((restarted, told), (vec!["apache2.service".to_owned()], vec!["Web server was restarted".to_owned()]));
    assert_eq!(s.round(), (vec![], vec![]));

    // One that does not come back: tried in every round, told once, and again when it works.
    s.unit("mariadb.service", "failed");
    s.change(|m| m.broken.push("mariadb.service".into()));
    assert_eq!(s.round(), (vec!["mariadb.service".into()], vec!["Database server does not work".into()]));
    assert_eq!(s.round(), (vec!["mariadb.service".into()], vec![]));
    s.unit("mariadb.service", "active");
    assert_eq!(s.round(), (vec![], vec!["Database server works again".into()]));

    // Three names, one program: one restart.
    s.unit("dovecot.service", "inactive");
    let (restarted, told) = s.round();
    assert_eq!((restarted.len(), told.len()), (1, 3));
}

#[test]
fn a_silent_service_is_restarted_after_the_chosen_number_of_checks() {
    let s = Server::new();
    let silent = |s: &Server| s.change(|m| drop(m.probes.insert("httpd".into(), "no answer on port 80".into())));
    silent(&s);
    assert_eq!((s.round().0.len(), s.round().0.len()), (0, 0));
    let Reply::Services(all) = s.run(Op::Services { name: Some("httpd".into()) }).unwrap() else { panic!() };
    assert_eq!((all[0].running, all[0].problem.as_deref()), (true, Some("no answer on port 80")));
    assert_eq!(s.round().0, ["apache2.service"]);
    s.set(&THRESHOLD, "0");
    silent(&s);
    assert!((0..5).all(|_| s.round().0.is_empty()));
}

#[test]
fn nothing_is_restarted_that_should_not_run_or_would_not_start() {
    let s = Server::new();
    s.run(Op::Configure { name: "sshd".into(), enabled: None, monitored: Some(false) }).unwrap();
    s.unit("ssh.service", "failed");
    s.run(Op::Configure { name: "crond".into(), enabled: Some(false), monitored: None }).unwrap();
    assert_eq!(s.round(), (vec![], vec![]));
    // While packages are installed, services stop for good reasons.
    s.unit("apache2.service", "inactive");
    s.change(|m| m.changing = true);
    assert_eq!(s.round(), (vec![], vec![]));
    s.change(|m| m.changing = false);
    s.change(|m| m.bad_configuration = true);
    assert_eq!(s.round(), (vec![], vec!["Web server does not work".into()]));

    s.unit("exim4.service", "active");
    let why = s.run(Op::Restart { name: "exim".into(), later: false }).unwrap_err();
    assert!(why.contains("Syntax error on line 1"), "{why}");
    assert!(locked(&s.fake.now).restarted.is_empty());
}

#[test]
fn what_the_panel_needs_cannot_be_switched_off() {
    let s = Server::new();
    let set = |name: &str, enabled, monitored| s.run(Op::Configure { name: name.into(), enabled, monitored });
    for (name, enabled, monitored) in
        [("cpsrvd", Some(false), None), ("cpsrvd", None, Some(false)), ("apache_php_fpm", Some(false), None)]
    {
        assert!(set(name, enabled, monitored).unwrap_err().contains("needs"));
    }
    assert!(set("pop", Some(false), None).unwrap_err().contains("imap, lmtp"));
    assert!(set("named", Some(true), None).unwrap_err().contains("not installed"));
    assert!(set("../x", Some(true), None).unwrap_err().contains("no service"));
    set("crond", Some(false), None).unwrap();
    assert!(s.run(Op::Restart { name: "crond".into(), later: false }).unwrap_err().contains("switched off"));
    set("crond", Some(true), None).unwrap();
    s.run(Op::Restart { name: "crond".into(), later: false }).unwrap();
}

#[test]
fn messages_follow_what_the_administrator_chose() {
    let s = Server::new();
    s.change(|m| m.disks[0].available = 10_000);
    assert_eq!(s.round().1, ["The disk / is almost full (95 %)"]);
    assert!(s.round().1.is_empty());
    s.change(|m| m.out_of_memory = 2);
    assert_eq!(s.round().1, ["The server ran out of memory"]);
    s.set(&NO_MEMORY, "1");
    s.change(|m| m.out_of_memory = 3);
    assert!(s.round().1.is_empty());

    s.account("quiet");
    assert!(s.told().is_empty());
    let importance = Importance::High;
    s.run(Op::SetImportance { app: "wwwacct".into(), event: None, importance }).unwrap();
    s.account("loud");
    assert_eq!(s.told(), ["Account loud: created for the domain loud.example"]);
    s.root(AnyOp::RemoveAccount { user: "loud".into(), keep_dns: false }).unwrap();
    assert!(s.told().is_empty());
    assert!(s.run(Op::SetImportance { app: "other".into(), event: None, importance }).is_err());

    s.set(&CONTACT, "");
    s.account("later");
    assert!(s.told().is_empty());
    assert!(s.run(Op::TestMessage).is_err());
}

#[test]
fn a_message_cannot_get_other_headers() {
    let m = message("a.b.c", "x@example.net", Importance::High, "one\nBcc: evil@example.net", "text");
    let (head, _) = m.split_once("\n\n").unwrap();
    assert!(!head.lines().any(|l| l.starts_with("Bcc")), "{head}");
    assert!(head.contains("Auto-Submitted: auto-generated") && head.contains("Importance: high"));
    let m = message("a.b.c", "x@example.net", Importance::Low, &"“ü” ".repeat(30), "text");
    let (head, _) = m.split_once("\n\n").unwrap();
    assert!(head.is_ascii() && head.lines().all(|l| l.len() < 78), "{head}");
}

#[test]
fn a_host_name_is_complete_free_and_changed_everywhere_or_nowhere() {
    let s = Server::new();
    s.account("alice");
    let set = |name: &str| s.run(Op::SetHostname { name: name.into() });
    for bad in
        ["example.com", "www.example.com", "1a.example.com", "a-.example.com", "a b.example.com", "whm.example.com", ""]
    {
        assert!(set(bad).is_err(), "{bad}");
    }
    assert!(set(&format!("{}.example.com", "a".repeat(60))).unwrap_err().contains("64"));
    s.root(AnyOp::Domains(panelkeel_proto::domains::Op::AddAlias {
        account: "alice".into(),
        domain: "shop.alice.example".into(),
        on: None,
    }))
    .ok();
    assert!(set("alice.example").is_err());
    s.change(|m| m.fail_hostname = true);
    assert!(set("new.example.net").is_err());
    assert_eq!(s.fake.hostname(), "server.example.com");
    set("new.example.net").unwrap();
    assert_eq!(s.fake.hostname(), "new.example.net");
    assert!(locked(&s.fake.now).restarted.contains(&"exim4.service".to_owned()));
}

#[test]
fn name_servers_that_do_not_answer_are_put_back() {
    let s = Server::new();
    let set = |all: &[&str]| s.run(Op::SetResolvers { servers: all.iter().map(|a| a.parse().unwrap()).collect() });
    for bad in [&["127.0.0.1"][..], &["::1"], &[], &["192.0.2.1", "192.0.2.1"], &["0.0.0.0"]] {
        assert!(set(bad).is_err(), "{bad:?}");
    }
    s.change(|m| m.bad_resolvers = true);
    assert!(set(&["192.0.2.60"]).unwrap_err().contains("192.0.2.60: it does not answer"));
    assert_eq!(locked(&s.fake.now).resolvers, ["192.0.2.53"]);
    s.change(|m| m.bad_resolvers = false);
    set(&["192.0.2.60", "2001:db8::1"]).unwrap();
    assert_eq!(locked(&s.fake.now).resolvers, ["192.0.2.60", "2001:db8::1"]);
}

#[test]
fn addresses_are_added_used_and_removed() {
    let s = Server::new();
    s.account("alice");
    let add = |a: &str, prefix| s.run(Op::AddAddresses { addresses: vec![ip(a)], prefix });
    let remove = |a: &str| s.run(Op::RemoveAddress { address: ip(a), interface: None, only_if_up: false });
    for (bad, prefix) in
        [("127.0.0.5", 24), ("192.0.2.0", 24), ("192.0.2.255", 24), ("224.0.0.1", 24), ("192.0.2.1", 24)]
    {
        assert!(add(bad, prefix).is_err(), "{bad}");
    }
    s.change(|m| m.refuse_addresses = true);
    assert!(add("192.0.2.9", 24).is_err());
    s.change(|m| m.refuse_addresses = false);
    assert!(remove("192.0.2.9").unwrap_err().contains("not an address"));
    add("192.0.2.9", 24).unwrap();
    assert!(remove("192.0.2.1").unwrap_err().contains("not added by the panel"));

    let give = |address: &str| s.run(Op::MoveAccount { account: "alice".into(), address: ip(address) });
    assert!(give("192.0.2.77").is_err());
    let has = |address: &str| {
        serde_json::to_string(&s.panel.lock().store.state.dns.zones["alice.example"]).unwrap().contains(address)
    };
    assert!(has("192.0.2.1") && has("ip4:192.0.2.1"));
    give("192.0.2.9").unwrap();
    assert!(has("A\\t192.0.2.9") && has("ip4:192.0.2.1") && !has("A\\t192.0.2.1"));
    assert!(remove("192.0.2.9").unwrap_err().contains("alice"));

    // Something else took it away: the next round brings it back.
    s.change(|m| m.addresses.retain(|f| f.address != ip("192.0.2.9")));
    s.round();
    give("192.0.2.1").unwrap();

    // A reseller has it as the address for new accounts.
    let of = |op| s.root(AnyOp::Resellers(op)).unwrap();
    of(resellers::Op::Add { user: "alice".into(), own_itself: false });
    let shared = |user: &str| match s.run(Op::SharedAddress { user: user.into() }).unwrap() {
        Reply::SharedAddress(a) => a,
        _ => panic!(),
    };
    assert_eq!((shared("root").as_str(), shared("alice").as_str()), ("192.0.2.1", "~"));
    of(resellers::Op::SetMainAddress { user: "alice".into(), address: "192.0.2.9".into() });
    assert_eq!(shared("alice"), "192.0.2.9");
    assert!(remove("192.0.2.9").unwrap_err().contains("resellers: alice"));
    s.run(Op::SetPublicAddress { local: ip("192.0.2.9"), public: ip("198.51.100.9") }).unwrap();
    assert_eq!(shared("alice"), "198.51.100.9");
    of(resellers::Op::Remove { user: "alice".into() });
    remove("192.0.2.9").unwrap();
    assert!(!locked(&s.fake.now).addresses.iter().any(|f| f.address == ip("192.0.2.9")));
}

#[test]
fn behind_address_translation_accounts_have_the_public_address() {
    let s = Server::new();
    s.change(|m| m.addresses[1].address = ip("10.0.0.5").into());
    s.account("alice");
    let all = |s: &Server| match s.run(Op::Addresses).unwrap() {
        Reply::Addresses(all) => all,
        _ => panic!(),
    };
    let a = &all(&s)[0];
    assert_eq!((a.address, a.public, a.main), (ip("10.0.0.5").into(), ip("192.0.2.1").into(), true));
    assert_eq!(a.accounts, ["alice"]);
    s.run(Op::SetPublicAddress { local: ip("10.0.0.5"), public: ip("198.51.100.7") }).unwrap();
    let a = &all(&s)[0];
    assert_eq!((a.public, a.main, a.accounts.len()), (ip("198.51.100.7").into(), true, 1));
    assert!(
        matches!(s.run(Op::SharedAddress { user: "root".into() }).unwrap(), Reply::SharedAddress(a) if a == "198.51.100.7")
    );
    let zone = s.panel.lock().store.state.dns.zones["alice.example"].text.clone();
    assert!(zone.contains("A\t198.51.100.7") && zone.contains("+ip4:198.51.100.7") && !zone.contains("192.0.2.1"));
    assert!(s.run(Op::SetPublicAddress { local: ip("10.0.0.6"), public: ip("198.51.100.8") }).is_err());
}

#[test]
fn accounts_see_only_how_the_server_is_doing() {
    let s = Server::new();
    s.account("alice");
    let ask = |op| s.panel.handle_local_user(Request { auth: Auth::LocalUser, op: AnyOp::Server(op) }, 1001);
    assert!(matches!(ask(Op::Overview { account: "alice".into() }), Ok(AnyReply::Server(Reply::Overview { .. }))));
    let name = || "crond".to_owned();
    for op in [
        Op::Services { name: None },
        Op::Restart { name: name(), later: false },
        Op::Configure { name: name(), enabled: Some(false), monitored: None },
        Op::MonitorAll,
        Op::Health,
        Op::Disks,
        Op::NeedsReboot,
        Op::Reboot { force: true },
        Op::Identity,
        Op::SetHostname { name: "a.b.example".into() },
        Op::SetTimeZone { zone: "UTC".into() },
        Op::SetResolvers { servers: vec![] },
        Op::Addresses,
        Op::AddAddresses { addresses: vec![], prefix: 24 },
        Op::RemoveAddress { address: ip("192.0.2.1"), interface: None, only_if_up: false },
        Op::SetPublicAddress { local: ip("192.0.2.1"), public: ip("192.0.2.2") },
        Op::MoveAccount { account: "alice".into(), address: ip("192.0.2.1") },
        Op::SharedAddress { user: "root".into() },
        Op::Events,
        Op::SetImportance { app: "chkservd".into(), event: None, importance: Importance::Low },
        Op::TestMessage,
        Op::Log { text: None, problems: false, seconds: 60, last: 10 },
        Op::SetDebugLog { on: true },
    ] {
        let what = format!("{op:?}");
        assert!(matches!(ask(op), Err(Failure::AccessDenied)), "{what}");
    }
}

#[test]
fn a_token_needs_the_privilege_of_each_function() {
    let s = Server::new();
    let token = |acl: &str| {
        let op = AnyOp::CreateToken {
            name: acl.into(),
            acls: [acl.to_owned()].into(),
            expires_at: None,
            allowed_ips: vec![],
        };
        let Ok(AnyReply::Token { token, .. }) = s.root(op) else { panic!() };
        token.0
    };
    let ask = |token: &str, op| {
        let auth = Auth::Token { user: "root".into(), token: token.into(), ip: ip("192.0.2.200").into() };
        s.panel.handle(Request { auth, op: AnyOp::Server(op) }, false)
    };
    let (status, dns) = (token("status"), token("clustering"));
    ask(&status, Op::Services { name: None }).unwrap();
    assert!(matches!(
        ask(&status, Op::Restart { name: "exim".into(), later: false }),
        Err(Failure::MissingPrivilege(_))
    ));
    assert!(matches!(
        ask(&status, Op::Log { text: None, problems: false, seconds: 1, last: 1 }),
        Err(Failure::MissingPrivilege(_))
    ));
    assert!(matches!(ask(&dns, Op::Restart { name: "exim".into(), later: false }), Err(Failure::MissingPrivilege(_))));
    // Allowed, but there is no DNS server in this test.
    assert!(matches!(ask(&dns, Op::Restart { name: "named".into(), later: false }), Err(Failure::Rejected(_))));
}
