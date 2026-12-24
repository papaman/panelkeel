use super::*;
use crate::mail::System as _;
use crate::{Panel, store::Store};
use panelkeel_proto::{Auth, Limits, Op as AnyOp, Reply as AnyReply, Request, Secret, domains, mail, settings};

fn panel() -> (Panel<crate::FakeSystem>, Fake, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let system = crate::FakeSystem::default();
    let program = system.lists.clone();
    let p = Panel::new(store, system);
    for user in ["bob", "eve"] {
        any(
            &p,
            AnyOp::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: None,
                contact_email: String::new(),
                package: "default".into(),
            },
        )
        .unwrap();
    }
    (p, program, dir)
}

fn any(p: &Panel<crate::FakeSystem>, op: AnyOp) -> Result<AnyReply, String> {
    match p.handle(Request { auth: Auth::LocalRoot, op }, true) {
        Ok(r) => Ok(r),
        Err(Failure::Rejected(m)) => Err(m),
        Err(e) => panic!("{e:?}"),
    }
}

fn run(p: &Panel<crate::FakeSystem>, op: Op) -> Result<Reply, String> {
    match any(p, AnyOp::Lists(op))? {
        AnyReply::Lists(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

fn new(account: &str, list: &str) -> Op {
    Op::Create { account: account.into(), list: list.into(), settings: Change::default() }
}

fn delete(account: &str, list: &str) -> Op {
    Op::Delete { account: account.into(), list: list.into() }
}

fn file(p: &Panel<crate::FakeSystem>, name: &str) -> String {
    let path = format!("/etc/panelkeel-mail/{name}");
    p.lock().system.mail.files.get(std::path::Path::new(&path)).map(|f| f.text.clone()).unwrap_or_default()
}

fn known(f: &Fake) -> Vec<String> {
    f.0.lock().unwrap().lists.keys().cloned().collect()
}

#[test]
fn the_program_runs_only_while_there_is_a_list() {
    let (p, f, _dir) = panel();
    let running = || f.0.lock().unwrap().running;
    assert!(!running());
    run(&p, new("bob", "News@Bob.example")).unwrap();
    assert!(running());
    assert_eq!(file(&p, "lists"), "news@bob.example: 1\n");
    let owners = run(
        &p,
        Op::Members {
            account: "bob".into(),
            list: "news@bob.example".into(),
            role: Role::Owner,
            search: String::new(),
            page: 1,
            count: 10,
        },
    );
    let Ok(Reply::Members { total: 1, members }) = owners else { panic!("{owners:?}") };
    assert!(members[0].address.starts_with("bob@"));

    run(&p, new("eve", "news@eve.example")).unwrap();
    run(&p, delete("bob", "news@bob.example")).unwrap();
    assert!(running());
    run(&p, delete("eve", "news@eve.example")).unwrap();
    assert!(!running());
    assert_eq!((file(&p, "lists"), known(&f)), (String::new(), vec![]));
}

#[test]
fn a_list_shares_no_address_with_anything_else() {
    let (p, _f, _dir) = panel();
    let mail = |op| any(&p, AnyOp::Mail(op));
    let forward = |address: &str| mail::Op::AddForwarders {
        account: "bob".into(),
        address: address.into(),
        to: vec![mail::Target::Fail("no".into())],
    };
    let mailbox = |address: &str| mail::Op::AddMailbox {
        account: "bob".into(),
        address: address.into(),
        password: mail::NewPassword::Plain(Secret("box-secret".into())),
        quota: mail::Quota::Default,
        welcome: false,
    };
    mail(forward("news-owner@bob.example")).unwrap();
    assert!(run(&p, new("bob", "news@bob.example")).unwrap_err().contains("news-owner@bob.example"));
    mail(mailbox("team@bob.example")).unwrap();
    assert!(run(&p, new("bob", "team@bob.example")).is_err());

    run(&p, new("bob", "club@bob.example")).unwrap();
    for address in ["club@bob.example", "Club-Request@bob.example", "club-bounces@bob.example"] {
        assert!(mail(forward(address)).unwrap_err().contains("mailing list"), "{address}");
        assert!(mail(mailbox(address)).unwrap_err().contains("mailing list"), "{address}");
    }
    mail(mailbox("club-news@bob.example")).unwrap();

    for (account, name) in [
        ("bob", "club@bob.example"),
        ("bob", "x-owner@bob.example"),
        ("bob", "x@eve.example"),
        ("bob", "a b@bob.example"),
        ("bob", "a:b@bob.example"),
        ("bob", "../x@bob.example"),
        ("bob", "x"),
        ("eve", "club@bob.example"),
    ] {
        assert!(run(&p, new(account, name)).is_err(), "{account} {name}");
    }
}

#[test]
fn nobody_reaches_the_list_of_another_account() {
    let (p, f, _dir) = panel();
    run(&p, new("bob", "news@bob.example")).unwrap();
    run(&p, new("eve", "news@eve.example")).unwrap();
    for op in crate::every::every_operation("eve", "bob.example") {
        let AnyOp::Lists(op) = op else { continue };
        if matches!(op, Op::Names { .. } | Op::List { .. }) {
            continue;
        }
        let text = format!("{op:?}");
        assert!(run(&p, op).is_err(), "{text}");
    }
    assert_eq!(known(&f), ["news@bob.example", "news@eve.example"]);
    let Reply::Names(names) = run(&p, Op::Names { account: "eve".into() }).unwrap() else { panic!() };
    assert_eq!(names, ["news@eve.example"]);
}

#[test]
fn lists_go_with_their_account_and_domain() {
    let (p, f, _dir) = panel();
    let limits = Limits { parked_domains: Some(1), ..Default::default() };
    any(&p, AnyOp::AddPackage { name: "free".into(), limits }).unwrap();
    any(&p, AnyOp::ChangePackage { user: "bob".into(), package: "free".into() }).unwrap();
    let add = domains::Op::AddAlias { account: "bob".into(), domain: "bob.test".into(), on: None };
    any(&p, AnyOp::Domains(add)).unwrap();
    for (account, list) in [("bob", "a@bob.example"), ("bob", "b@bob.test"), ("eve", "a@eve.example")] {
        run(&p, new(account, list)).unwrap();
    }
    let remove =
        domains::Op::Remove { account: Some("bob".into()), domain: "bob.test".into(), kind: None, subdomain: None };
    any(&p, AnyOp::Domains(remove)).unwrap();
    assert_eq!(file(&p, "lists"), "a@bob.example: 1\na@eve.example: 1\n");

    // The program fails at first, and nothing is forgotten.
    f.0.lock().unwrap().fail = true;
    p.tend_lists();
    assert_eq!(known(&f).len(), 3);
    f.0.lock().unwrap().fail = false;
    p.tend_lists();
    assert_eq!(known(&f).len(), 3, "not again at once");
    p.lock().lists.retry_at = 0;
    p.tend_lists();
    assert_eq!(known(&f), ["a@bob.example", "a@eve.example"]);

    any(&p, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    any(&p, AnyOp::RemoveAccount { user: "eve".into(), keep_dns: false }).unwrap();
    assert_eq!(file(&p, "lists"), "");
    p.tend_lists();
    assert!(known(&f).is_empty() && !f.0.lock().unwrap().running);
    assert!(p.lock().store.state.mail.lists_left.is_empty());
}

#[test]
fn a_list_that_could_not_be_made_leaves_nothing() {
    let (p, f, _dir) = panel();
    f.0.lock().unwrap().fail = true;
    run(&p, new("bob", "news@bob.example")).unwrap_err();
    assert_eq!(file(&p, "lists"), "");
    f.0.lock().unwrap().fail = false;
    run(&p, new("bob", "news@bob.example")).unwrap();
    // It is gone in the program, for example after a restore.
    f.0.lock().unwrap().lists.clear();
    let Reply::Lists(lists) = run(&p, Op::List { account: "bob".into() }).unwrap() else { panic!() };
    assert!(lists[0].settings.is_none());
    run(&p, delete("bob", "news@bob.example")).unwrap();

    f.0.lock().unwrap().missing = true;
    assert!(run(&p, new("bob", "news@bob.example")).unwrap_err().contains("not installed"));
    run(&p, Op::List { account: "bob".into() }).unwrap();
}

#[test]
fn members() {
    let (p, _f, _dir) = panel();
    for list in ["news@bob.example", "team@bob.example"] {
        run(&p, new("bob", list)).unwrap();
    }
    let list = || ("bob".to_owned(), "news@bob.example".to_owned());
    let add = |role, addresses: &[&str], how| {
        let (account, list) = list();
        let addresses = addresses.iter().map(|a| (*a).to_owned()).collect();
        run(&p, Op::AddMembers { account, list, role, addresses, how })
    };
    let Ok(Reply::Refused(refused)) = add(
        Role::Member,
        &["ann@a.example", "ann@a.example", "no address", "Team@bob.example", "news-owner@bob.example", "x@b.example"],
        Joining::Silent,
    ) else {
        panic!()
    };
    let refused: Vec<_> = refused.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(refused, ["ann@a.example", "no address", "Team@bob.example", "news-owner@bob.example"]);
    assert!(add(Role::Member, &["a@a.example"; 101], Joining::Silent).is_err());
    assert!(add(Role::Owner, &["a@a.example"], Joining::Invite).is_err());

    let remove = |role, address: &str| {
        let (account, list) = list();
        run(&p, Op::RemoveMember { account, list, role, address: address.into() })
    };
    remove(Role::Member, "ann@a.example").unwrap();
    remove(Role::Member, "ann@a.example").unwrap_err();
    let host = p.lock().system.mail_host().unwrap();
    assert!(remove(Role::Owner, &format!("bob@{host}")).unwrap_err().contains("owner"));
    add(Role::Owner, &["ann@a.example"], Joining::Silent).unwrap();
    remove(Role::Owner, &format!("bob@{host}")).unwrap();
}

#[test]
fn settings_are_checked() {
    let (p, f, _dir) = panel();
    run(&p, new("bob", "news@bob.example")).unwrap();
    let change = |settings| run(&p, Op::Change { account: "bob".into(), list: "news@bob.example".into(), settings });
    let text = |t: &str| Some(t.to_owned());
    for bad in [
        Change { title: text(" "), ..Change::default() },
        Change { title: text("a\r\nBcc: x@y.example"), ..Change::default() },
        Change { description: text(&"x".repeat(251)), ..Change::default() },
        Change { largest_post: Some(0), ..Change::default() },
        Change { largest_post: Some(1 << 20), ..Change::default() },
        Change { password: Some(Secret("x".into())), ..Change::default() },
    ] {
        change(bad).unwrap_err();
    }
    change(Change { subject_prefix: text(" [News]"), ..Change::default() }).unwrap();
    assert_eq!(f.0.lock().unwrap().lists["news@bob.example"].settings.subject_prefix, "[News] ");
}

#[test]
fn limits_and_counting() {
    let (p, _f, _dir) = panel();
    let limits = Limits { mailing_lists: Some(1), ..Default::default() };
    any(&p, AnyOp::AddPackage { name: "one".into(), limits }).unwrap();
    any(&p, AnyOp::ChangePackage { user: "bob".into(), package: "one".into() }).unwrap();
    run(&p, new("bob", "a@bob.example")).unwrap();
    assert!(run(&p, new("bob", "b@bob.example")).unwrap_err().contains("limit"));

    assert!(!file(&p, "accounts").contains("lists=count"));
    let count = settings::Op::Set { module: settings::Module::Main, key: COUNT.name.into(), value: "1".into() };
    any(&p, AnyOp::Settings(count)).unwrap();
    assert!(file(&p, "accounts").contains("lists=count"));
}
