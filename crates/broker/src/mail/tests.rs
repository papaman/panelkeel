use super::*;
use crate::{Panel, store::Store};
use panelkeel_proto::{Auth, Op as AnyOp, Reply as AnyReply, Request};

fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for (user, domain) in [("bob", "bob.example"), ("eve", "eve.example")] {
        any(&p, create(user, domain)).unwrap();
    }
    (p, dir)
}

fn create(user: &str, domain: &str) -> AnyOp {
    let (user, domain, package) = (user.into(), domain.into(), "default".into());
    AnyOp::CreateAccount {
        user,
        domain,
        password: Some(Secret("bobs-secret".into())),
        contact_email: String::new(),
        package,
    }
}

fn any(p: &Panel<FakeSystem>, op: AnyOp) -> Result<AnyReply, Failure> {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

/// As the account itself, through the socket for local users.
fn as_user(p: &Panel<FakeSystem>, user: &str, op: Op) -> Result<Reply, Failure> {
    let uid = p.lock().store.state.accounts[user].uid;
    match p.handle_local_user(Request { auth: Auth::LocalUser, op: AnyOp::Mail(op) }, uid)? {
        AnyReply::Mail(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

fn root(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
    match any(p, AnyOp::Mail(op)) {
        Ok(AnyReply::Mail(r)) => Ok(r),
        Err(Failure::Rejected(m)) => Err(m),
        other => panic!("{other:?}"),
    }
}

fn mailbox(account: &str, address: &str) -> Op {
    let (account, address) = (account.into(), address.into());
    let password = NewPassword::Plain(Secret("box-secret".into()));
    Op::AddMailbox { account, address, password, quota: Quota::Mb(250), welcome: false }
}

fn change(address: &str, change: Change) -> Op {
    Op::ChangeMailbox { account: "bob".into(), address: address.into(), change }
}

fn forward(account: &str, address: &str, to: Vec<Target>) -> Op {
    Op::AddForwarders { account: account.into(), address: address.into(), to }
}

fn file(p: &Panel<FakeSystem>, path: &str) -> String {
    p.lock().system.mail.files.get(std::path::Path::new(path)).map(|f| f.text.clone()).unwrap_or_default()
}

fn txt(p: &Panel<FakeSystem>, domain: &str) -> Vec<String> {
    let text = p.lock().store.state.dns.zones[domain].text.clone();
    let zone = Zone::parse(domain, &text).unwrap();
    zone.stored()
        .into_iter()
        .filter(|r| r.record_type == "TXT")
        .map(|r| format!("{} {}", r.name, r.data.concat()))
        .collect()
}

#[test]
fn an_account_has_mail_from_its_first_to_its_last_day() {
    let (p, _d) = panel();
    assert!(file(&p, "/etc/localdomains").contains("bob.example\n"));
    assert!(file(&p, "/etc/valiases/bob.example").contains("*: bob\n"));
    let records = txt(&p, "bob.example");
    assert!(records.contains(&"bob.example. v=spf1 +a +mx +ip4:192.0.2.1 ~all".into()), "{records:?}");
    assert!(records.contains(&"_dmarc.bob.example. v=DMARC1; p=none;".into()), "{records:?}");
    assert!(records.iter().any(|r| r.starts_with("default._domainkey.bob.example. v=DKIM1; k=rsa; p=MIIB")));
    assert!(file(&p, "/etc/panelkeel-mail/dkim/bob.example").contains("PRIVATE KEY"));

    root(&p, mailbox("bob", "info@bob.example")).unwrap();
    assert!(file(&p, "/etc/panelkeel-mail/logins").contains("info@bob.example:$6$"));
    let (user, reason) = ("bob".to_owned(), String::new());
    any(&p, AnyOp::SuspendAccount { user: user.clone(), reason, lock: false, leave_ftp: false }).unwrap();
    assert!(!file(&p, "/etc/panelkeel-mail/logins").contains("bob"));
    assert!(file(&p, "/etc/panelkeel-mail/accounts").contains("suspended=1"));
    assert_eq!(p.lock().system.mail.kicked, ["bob", "info@bob.example"]);
    any(&p, AnyOp::UnsuspendAccount { user: user.clone() }).unwrap();
    assert!(file(&p, "/etc/panelkeel-mail/logins").contains("info@bob.example:$6$"));

    any(&p, AnyOp::RemoveAccount { user, keep_dns: false }).unwrap();
    let left: Vec<_> = p.lock().system.mail.files.iter().map(|(n, f)| format!("{n:?} {}", f.text)).collect();
    // Whole words, because the letters can be in a key.
    assert!(!left.concat().split(|c: char| !c.is_alphanumeric()).any(|word| word == "bob"), "{left:?}");
    let state = p.lock().store.state.mail.clone();
    assert!(!state.accounts.contains_key("bob") && !state.dkim.contains_key("bob.example"));
    any(&p, create("bob", "bob.example")).unwrap();
    assert!(!file(&p, "/etc/panelkeel-mail/logins").contains("info@"), "a new account does not inherit mailboxes");
}

#[test]
fn accounts_cannot_touch_each_other() {
    let (p, _d) = panel();
    root(&p, mailbox("bob", "info@bob.example")).unwrap();
    let before = p.lock().store.state.mail.clone();
    let before = serde_json::to_string(&before).unwrap();
    let (bob, eve) = (|| "bob".to_owned(), || "eve".to_owned());
    let info = || "info@bob.example".to_owned();
    let secret = || Secret("new-secret".into());
    let filter = || Filter {
        name: "x".into(),
        enabled: true,
        rules: vec![Rule { part: "$header_to:".into(), operator: "is".into(), value: "x".into(), and: false }],
        actions: vec![Action::Finish],
    };
    // Bob's account by name: no access. Bob's address in Eve's account: no such thing.
    for account in [bob, eve] {
        let ops = vec![
            mailbox(&account(), "new@bob.example"),
            Op::DeleteMailbox { account: account(), address: info(), keep_files: false },
            Op::ChangeMailbox { account: account(), address: info(), change: Change::Password(secret()) },
            Op::CheckPassword { account: account(), address: info(), password: Secret("box-secret".into()) },
            Op::Held { account: account(), address: info(), delete: true },
            Op::Usage { account: account(), addresses: vec![info()] },
            forward(&account(), "sales@bob.example", vec![Target::Address("eve@eve.example".into())]),
            Op::DeleteForwarder { account: account(), address: info(), to: "x".into() },
            Op::SetDefault { account: account(), domain: "bob.example".into(), to: Target::Discard },
            Op::ForwardDomain { account: account(), domain: "bob.example".into(), to: Some("eve.example".into()) },
            Op::SetRouting { account: account(), domain: "bob.example".into(), routing: Routing::Remote },
            Op::SetResponder { account: account(), address: info(), responder: None },
            Op::SetRedirects {
                account: Some(account()),
                redirects: vec![("bob.example".into(), Some("mx.eve.example".into()))],
            },
            Op::StoreFilter { account: account(), address: Some(info()), replaces: None, filter: filter() },
            Op::OrderFilters { account: account(), address: info(), names: vec![] },
            Op::TryFilters { account: account(), address: Some(info()), message: String::new() },
            Op::Folders { account: account(), address: info() },
            Op::Expunge {
                account: account(),
                address: info(),
                folder: Folder::Name("INBOX".into()),
                query: "all".into(),
            },
            Op::SendSettings { account: account(), address: info(), to: "eve@eve.example".into() },
            Op::CheckDomains { account: Some(account()), domains: vec!["bob.example".into()] },
        ];
        for op in ops {
            let what = format!("{op:?}");
            assert!(as_user(&p, "eve", op).is_err(), "{what}");
        }
    }
    let domains =
        |account: Option<String>, action| Op::Domains { account, domains: vec!["bob.example".into()], action };
    assert!(as_user(&p, "eve", domains(Some(bob()), DomainAction::Keys)).is_err());
    assert!(as_user(&p, "eve", domains(None, DomainAction::Keys)).is_err());
    let Ok(Reply::Keys(keys)) = as_user(&p, "eve", domains(Some(eve()), DomainAction::Keys)) else { panic!() };
    assert_eq!(keys[0].1.0, "");
    let Ok(Reply::Domains(r)) = as_user(&p, "eve", domains(Some(eve()), DomainAction::DisableDkim)) else { panic!() };
    assert!(!r[0].done);
    for op in [
        Op::SetRedirects { account: None, redirects: vec![("eve.example".into(), None)] },
        Op::WriteFiles,
        Op::Queue,
        Op::DefaultDmarc,
        Op::SetDefaultDmarc(None),
        Op::Reapply { account: eve() },
        Op::SetAccountOutgoing { account: eve(), outgoing: Outgoing::Allowed },
        Op::ForwardUser { account: eve(), to: vec![] },
    ] {
        assert!(matches!(as_user(&p, "eve", op), Err(Failure::MissingPrivilege(_))));
    }
    assert_eq!(before, serde_json::to_string(&p.lock().store.state.mail).unwrap());
    assert!(p.lock().system.mail.removed.is_empty() && p.lock().system.mail.sent.is_empty());
}

#[test]
fn refusing_all_mail_excludes_everything_else() {
    let (p, _d) = panel();
    let fail = || vec![Target::Fail("Go away".into())];
    root(&p, mailbox("bob", "info@bob.example")).unwrap();
    assert!(root(&p, forward("bob", "info@bob.example", fail())).is_err());
    root(&p, forward("bob", "info@bob.example", vec![Target::Address("x@else.example".into())])).unwrap();
    root(&p, forward("bob", "no@bob.example", fail())).unwrap();
    assert!(root(&p, forward("bob", "no@bob.example", vec![Target::User("bob".into())])).is_err());
    assert!(root(&p, mailbox("bob", "no@bob.example")).is_err());
    assert!(file(&p, "/etc/valiases/bob.example").contains("no@bob.example: :fail: Go away\n"));
    let to = ":fail: Go away".into();
    root(&p, Op::DeleteForwarder { account: "bob".into(), address: "no@bob.example".into(), to }).unwrap();
    assert!(!file(&p, "/etc/valiases/bob.example").contains("no@"));
    assert!(root(&p, forward("bob", "a@bob.example", vec![Target::User("eve".into())])).is_err());
}

#[test]
fn a_failure_changes_nothing() {
    let (p, d) = panel();
    root(&p, mailbox("bob", "info@bob.example")).unwrap();
    let state = || {
        let text = std::fs::read_to_string(d.path().join("state.json")).unwrap();
        let mut state: serde_json::Value = serde_json::from_str(&text).unwrap();
        // The part for certificates keeps those of removed accounts.
        state.as_object_mut().unwrap().remove("ssl");
        // A number counts as used even if the account did not come about.
        state.as_object_mut().unwrap().remove("last_uid");
        state
    };
    let before = state();
    p.lock().system.mail.fail = true;
    assert!(root(&p, mailbox("bob", "two@bob.example")).is_err());
    assert!(root(&p, change("info@bob.example", Change::SuspendLogin(true))).is_err());
    assert!(any(&p, create("carl", "carl.example")).is_err());
    p.lock().system.mail.fail = false;
    assert!(state() == before);
    assert!(!p.lock().system.users.contains_key("carl"));
}

#[test]
fn passwords_and_quotas() {
    let (p, _d) = panel();
    root(&p, mailbox("bob", "Info@BOB.example")).unwrap();
    let fits = |password: &str| {
        let (account, address, password) = ("bob".into(), "info@bob.example".into(), Secret(password.into()));
        matches!(root(&p, Op::CheckPassword { account, address, password }), Ok(Reply::Fits(true)))
    };
    assert!(fits("box-secret") && !fits("box-secre"));
    root(&p, change("info@bob.example", Change::Password(Secret("another-one".into())))).unwrap();
    assert!(fits("another-one") && !fits("box-secret"));
    assert_eq!(p.lock().system.mail.kicked, ["info@bob.example"]);
    // The default package allows 1024 MB.
    assert!(root(&p, change("info@bob.example", Change::Quota(Quota::Mb(1025)))).is_err());
    root(&p, change("info@bob.example", Change::Quota(Quota::Unlimited))).unwrap();
    assert!(file(&p, "/etc/panelkeel-mail/users").contains("userdb_quota_rule=*:bytes=1073741824"));
    assert!(root(&p, mailbox("bob", "info@bob.example")).is_err(), "twice");
    for bad in
        ["a b@bob.example", "a:b@bob.example", "../x@bob.example", "a\nb@bob.example", "@bob.example", "bob.example"]
    {
        assert!(root(&p, mailbox("bob", bad)).is_err(), "{bad:?}");
    }
    let hash = NewPassword::Hash(Secret("$6$x\neve:$6$y".into()));
    let (account, address) = ("bob".into(), "h@bob.example".into());
    assert!(
        root(&p, Op::AddMailbox { account, address, password: hash, quota: Quota::Default, welcome: false }).is_err()
    );
}

#[test]
fn held_mail_goes_on_only_when_nothing_holds_it() {
    let (p, _d) = panel();
    root(&p, mailbox("bob", "info@bob.example")).unwrap();
    let held = |id: &str, account: &str, sign_in: Option<&str>| Queued {
        id: id.into(),
        frozen: true,
        sender: String::new(),
        recipients: vec![],
        size: 1,
        time: 1,
        account: Some(account.into()),
        sign_in: sign_in.map(Into::into),
        held: true,
    };
    let sign_in = Some("info@bob.example");
    p.lock().system.mail.queue = vec![held("1", "bob", sign_in), held("2", "bob", None), held("3", "eve", None)];
    let count = |address: &str, delete| {
        let Ok(Reply::Count(n)) = root(&p, Op::Held { account: "bob".into(), address: address.into(), delete }) else {
            panic!()
        };
        n
    };
    assert_eq!((count("info@bob.example", false), count("bob", false)), (1, 1));
    root(&p, change("info@bob.example", Change::Outgoing(Outgoing::Held))).unwrap();
    let account = |outgoing| Op::SetAccountOutgoing { account: "bob".into(), outgoing };
    root(&p, account(Outgoing::Held)).unwrap();
    root(&p, account(Outgoing::Allowed)).unwrap();
    let frozen = || p.lock().system.mail.queue.iter().filter(|q| q.frozen).map(|q| q.id.clone()).collect::<Vec<_>>();
    assert_eq!(frozen(), ["1", "3"]);
    root(&p, change("info@bob.example", Change::Outgoing(Outgoing::Allowed))).unwrap();
    assert_eq!(frozen(), ["3"]);
    assert_eq!(count("info@bob.example", true), 0);
}

#[test]
fn routing_follows_the_zone() {
    let (p, _d) = panel();
    let detected = || {
        let Ok(Reply::Overview(o)) = root(&p, Op::Overview { account: "bob".into() }) else { panic!() };
        o.domains[0].detected
    };
    let set = |records: &[(&str, &str)]| {
        let (old, line) = {
            let zone = Zone::parse("bob.example", &p.lock().store.state.dns.zones["bob.example"].text).unwrap();
            (zone.serial(), zone.stored().into_iter().filter(|r| r.record_type == "MX").map(|r| r.line_index).collect())
        };
        let mx = |(n, to): &(&str, &str)| panelkeel_proto::dns::Record {
            line_index: None,
            dname: "bob.example.".into(),
            ttl: 300,
            record_type: "MX".into(),
            data: vec![n.to_string(), to.to_string()],
        };
        let add = records.iter().map(mx).collect();
        let (zone, serial) = ("bob.example".into(), Some(old as u64));
        any(
            &p,
            AnyOp::Dns(panelkeel_proto::dns::Op::EditZone {
                account: None,
                zone,
                serial,
                add,
                edit: vec![],
                remove: line,
            }),
        )
        .unwrap();
    };
    assert_eq!(detected(), Routing::Local);
    set(&[("0", "mx.elsewhere.example.")]);
    assert_eq!(detected(), Routing::Remote);
    assert!(!file(&p, "/etc/localdomains").contains("bob.example"), "a DNS change is enough");
    set(&[("0", "mx.elsewhere.example."), ("10", "bob.example.")]);
    assert_eq!(detected(), Routing::Secondary);
    assert!(file(&p, "/etc/secondarymx").contains("bob.example"));
    set(&[("5", "server.example.com."), ("10", "mx.elsewhere.example.")]);
    assert_eq!(detected(), Routing::Local);
    set(&[("0", "missing.bob.example.")]);
    assert_eq!(detected(), Routing::Local);
    let routing = |routing| Op::SetRouting { account: "bob".into(), domain: "bob.example".into(), routing };
    root(&p, routing(Routing::Remote)).unwrap();
    assert_eq!(detected(), Routing::Remote);
}

#[test]
fn a_domains_mail_can_go_to_another_server() {
    let (p, _d) = panel();
    let set = |account: Option<&str>, all: &[(&str, Option<&str>)]| {
        let redirects = all.iter().map(|(d, to)| (d.to_string(), to.map(Into::into))).collect();
        match root(&p, Op::SetRedirects { account: account.map(Into::into), redirects }) {
            Ok(Reply::Redirected(before)) => Ok(before.into_iter().map(|(_, to)| to).collect::<Vec<_>>()),
            Err(why) => Err(why),
            other => panic!("{other:?}"),
        }
    };
    let bob = |to| set(Some("bob"), &[("bob.example", to)]);
    let is = |all: &str, servers: &str| {
        assert_eq!((&*file(&p, "/etc/manualmx"), &*file(&p, "/etc/panelkeel-mail/redirects")), (all, servers));
    };
    assert_eq!(bob(Some("MX.else.example.")), Ok(vec![None]));
    is("bob.example: mx.else.example\n", "");
    for bad in [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "::ffff:192.168.1.1",
        "169.254.169.254",
        "fd00::1",
        "0.0.0.0",
        "a b",
        "x::25",
        "a.example;b.example",
        "$x",
        "",
    ] {
        assert!(bob(Some(bad)).is_err(), "{bad}");
    }
    assert_eq!(bob(Some("2001:DB8::25")), Ok(vec![Some("mx.else.example".into())]));
    // All or none, and each domain once.
    assert!(set(Some("bob"), &[("bob.example", None), ("eve.example", None)]).is_err());
    assert!(set(None, &[("a.example", Some("mx.else.example")), ("A.example", None)]).is_err());
    is("bob.example: 2001:db8::25\n", "");
    // The administrator's choice ends the owner's, and may be a machine inside.
    let former = Some("2001:db8::25".to_owned());
    assert_eq!(
        set(None, &[("bob.example", Some("10.0.0.5")), ("far.example", Some("mx.far.example"))]),
        Ok(vec![former, None])
    );
    is("bob.example: 10.0.0.5\nfar.example: mx.far.example\n", "bob.example\nfar.example\n");
    assert!(bob(Some("mx.else.example")).is_err() && bob(None).is_err());
    assert!(set(None, &[("server.example.com", Some("mx.else.example"))]).is_err());
    assert_eq!(set(None, &[("bob.example", None)]), Ok(vec![Some("10.0.0.5".into())]));
    assert_eq!(bob(Some("mx.else.example")), Ok(vec![None]));

    // It ends with the account. Without mail here it would do nothing.
    root(&p, Op::SetRouting { account: "eve".into(), domain: "eve.example".into(), routing: Routing::Remote }).unwrap();
    assert!(set(Some("eve"), &[("eve.example", Some("mx.else.example"))]).is_err());
    any(&p, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    is("far.example: mx.far.example\n", "far.example\n");
}

#[test]
fn records_are_changed_one_kind_at_a_time() {
    let (p, _d) = panel();
    let run = |action| {
        let domains = vec!["bob.example".into(), "none.example".into()];
        let Ok(Reply::Domains(r)) = root(&p, Op::Domains { account: None, domains, action }) else { panic!() };
        assert!(!r[1].done);
        r[0].done
    };
    assert!(run(DomainAction::Spf(vec!["v=spf1 ip4:192.0.2.1 -all".into(), "v=spf1 -all".into()])));
    assert!(txt(&p, "bob.example").contains(&"bob.example. v=spf1 ip4:192.0.2.1 -all".into()));
    assert_eq!(txt(&p, "bob.example").len(), 3, "replaced");
    assert!(run(DomainAction::RemoveSpf) && run(DomainAction::RemoveDmarc));
    assert_eq!(txt(&p, "bob.example").len(), 1);
    assert!(run(DomainAction::DisableDkim));
    assert!(txt(&p, "bob.example").is_empty() && file(&p, "/etc/panelkeel-mail/dkim/bob.example").is_empty());
    assert!(run(DomainAction::EnableDkim));
    assert!(!file(&p, "/etc/panelkeel-mail/dkim/bob.example").is_empty());
    assert!(!run(DomainAction::Spf(vec!["v=spf1\n".into(), String::new()])) || txt(&p, "bob.example").len() == 2);
    // A key whose record is not published must not sign.
    let key = crate::certificates::generate_key(panelkeel_proto::ssl::KeyKind::Rsa2048).unwrap().text;
    assert!(run(DomainAction::InstallKeys(vec![Secret(key.clone()), Secret(key)])));
    assert!(file(&p, "/etc/panelkeel-mail/dkim/bob.example").is_empty());
    let bad =
        root(&p, Op::Domains { account: None, domains: vec!["bob.example".into()], action: DomainAction::Spf(vec![]) });
    assert!(bad.is_err());
}

#[test]
fn spf_is_judged_as_far_as_the_zone_tells() {
    let (p, _d) = panel();
    let judge = |record: &str| {
        let domains = vec!["bob.example".to_owned()];
        let action = DomainAction::Spf(vec![record.into()]);
        root(&p, Op::Domains { account: None, domains: domains.clone(), action }).unwrap();
        let Ok(Reply::Checks(c)) = root(&p, Op::CheckDomains { account: None, domains }) else { panic!() };
        c[0].spf[0].result.clone()
    };
    for (record, result) in [
        ("v=spf1 +a +mx +ip4:192.0.2.1 ~all", "PASS"),
        ("v=spf1 ip4:192.0.2.0/24 -all", "PASS"),
        ("v=spf1 ip4:198.51.100.1 -all", "FAIL"),
        ("v=spf1 ip4:198.51.100.1 ~all", "SOFTFAIL"),
        ("v=spf1 ip4:198.51.100.1", "NEUTRAL"),
        ("v=spf1 include:other.example -all", "TEMPERROR"),
        ("v=spf1 include:other.example ip4:192.0.2.1 -all", "PASS"),
        ("v=spf1 ip4:nonsense -all", "PERMERROR"),
        ("v=spf1 nonsense -all", "PERMERROR"),
        ("v=spf1 -ip4:192.0.2.1 +all", "FAIL"),
    ] {
        assert_eq!(judge(record), result, "{record}");
    }
}

#[test]
fn without_a_mail_server_nothing_is_promised() {
    let (p, _d) = panel();
    p.lock().system.mail.host = None;
    assert!(root(&p, mailbox("bob", "info@bob.example")).unwrap_err().contains("No mail server"));
    assert!(root(&p, Op::Overview { account: "bob".into() }).is_ok());
    any(&p, create("carl", "carl.example")).unwrap();
    any(&p, AnyOp::RemoveAccount { user: "carl".into(), keep_dns: false }).unwrap();
}

#[test]
fn mail_follows_the_accounts_domains() {
    use panelkeel_proto::domains::Op as Dom;
    let (p, _dir) = panel();
    let user = || "bob".to_owned();
    let domains = |op| any(&p, AnyOp::Domains(op)).map(|_| ());
    {
        let mut inner = p.lock();
        let limits = &mut inner.store.state.accounts.get_mut("bob").unwrap().limits;
        (limits.parked_domains, limits.subdomains) = (None, None);
    }
    domains(Dom::AddAlias { account: user(), domain: "second.example".into(), on: None }).unwrap();
    let texts = txt(&p, "second.example");
    for kind in
        ["second.example. v=spf1", "default._domainkey.second.example. v=DKIM1", "_dmarc.second.example. v=DMARC1"]
    {
        assert_eq!(texts.iter().filter(|t| t.starts_with(kind)).count(), 1, "{kind}: {texts:?}");
    }
    assert!(!file(&p, "/etc/panelkeel-mail/dkim/second.example").is_empty());

    let sub = "news.second.example";
    let new = Dom::AddSubdomain { account: None, name: sub.into(), parent: None, docroot: None, canonical: false };
    domains(new).unwrap();
    let wild = Dom::AddSubdomain {
        account: None,
        name: "*.bob.example".into(),
        parent: None,
        docroot: None,
        canonical: false,
    };
    domains(wild).unwrap();
    assert_eq!(
        file(&p, "/etc/userdomains"),
        "bob.example: bob\nsecond.example: bob\nnews.second.example: bob\neve.example: eve\n"
    );
    // The records of a subdomain are in the zone above it.
    let on = |action| Op::Domains { account: Some(user()), domains: vec![sub.into()], action };
    as_user(&p, "bob", on(DomainAction::EnableDkim)).unwrap();
    assert!(txt(&p, "second.example").iter().any(|t| t.starts_with("default._domainkey.news.second.example. v=DKIM1")));

    as_user(&p, "bob", mailbox("bob", "info@second.example")).unwrap();
    as_user(&p, "bob", mailbox("bob", "info@bob.example")).unwrap();
    as_user(&p, "bob", forward("bob", "x@second.example", vec![Target::Discard])).unwrap();
    assert!(as_user(&p, "eve", mailbox("eve", "info@second.example")).is_err());
    p.lock().system.mail.kicked.clear();
    let remove =
        |domain: &str| Dom::Remove { account: Some(user()), domain: domain.into(), kind: None, subdomain: None };
    domains(remove(sub)).unwrap();
    let AnyReply::Domains(panelkeel_proto::domains::Reply::Changed(done)) =
        any(&p, AnyOp::Domains(remove("second.example"))).unwrap()
    else {
        panic!()
    };
    assert!(done.notes.iter().any(|n| n.contains("info@second.example")), "{:?}", done.notes);
    assert_eq!(p.lock().system.mail.kicked, ["info@second.example"]);
    let inner = p.lock();
    assert!(
        inner.system.mail.files.iter().all(|(path, f)| {
            !path.to_string_lossy().contains("second.example") && !f.text.contains("second.example")
        })
    );
    // Nothing waits for the next owner of the domain.
    assert!(!serde_json::to_string(&inner.store.state).unwrap().contains("second.example"));
    assert_eq!(inner.store.state.mail.accounts["bob"].boxes.len(), 1);
}

#[test]
fn archives_follow_the_domains() {
    let (p, _dir) = panel();
    let file = |p: &Panel<FakeSystem>| p.lock().system.mail.files[&Path::new(files::DIR).join("archives")].text.clone();
    let set = |user: &str, domains: Option<Vec<&str>>, days| Op::SetArchives {
        account: user.into(),
        domains: domains.map(|all| all.into_iter().map(Into::into).collect()),
        keep: [(Stream::Incoming, days), (Stream::Lists, Some(0))].into(),
    };
    as_user(&p, "bob", set("bob", Some(vec!["bob.example"]), Some(30))).unwrap();
    assert_eq!(file(&p), "bob.example: incoming=1 mailman=1\n");
    // Nobody else's domain, and then none at all.
    for domains in [vec!["eve.example"], vec!["bob.example", "eve.example"], vec!["../x"]] {
        assert!(as_user(&p, "bob", set("bob", Some(domains), Some(1))).is_err());
    }
    assert!(as_user(&p, "eve", set("bob", Some(vec!["bob.example"]), None)).is_err());
    let users = p.lock().system.mail.files[&Path::new(files::DIR).join("users")].text.clone();
    let shown: Vec<_> = users.lines().filter(|l| l.contains("namespace/archive")).collect();
    assert!(shown.len() == 2 && shown.iter().all(|l| l.starts_with("bob")), "{shown:?}");

    p.clean_archives();
    let first = (chrono::Utc::now().date_naive() - chrono::Days::new(30)).format("%Y-%m-%d").to_string();
    // What is kept forever is not looked at.
    let cleaned = p.lock().system.mail.cleaned.lock().unwrap().clone();
    assert_eq!(cleaned, [format!("bob bob.example incoming {first}")]);

    let off = settings(&p, "emailarchive", "0");
    assert!(off.is_ok() && file(&p).is_empty(), "nothing is kept when the server's setting is off");
    assert!(as_user(&p, "bob", Op::Archives { account: "bob".into() }).is_err());
}

fn settings(p: &Panel<FakeSystem>, key: &str, value: &str) -> Result<AnyReply, Failure> {
    let module = panelkeel_proto::settings::Module::Main;
    let op = panelkeel_proto::settings::Op::Set { module, key: key.into(), value: value.into() };
    any(p, AnyOp::Settings(op))
}
