use super::*;
use crate::store::Store;
use panelkeel_proto::protection::{Action, Greylist, GreylistChange, HardeningChange, MailDomain, PortRule};
use panelkeel_proto::{Auth, Request, Secret};
use std::collections::BTreeMap;

fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["alice", "bob"] {
        let create = AnyOp::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret(format!("{user}-password"))),
            contact_email: String::new(),
            package: "default".into(),
        };
        p.handle(Request { auth: Auth::LocalRoot, op: create }, true).unwrap();
    }
    (p, dir)
}

fn told(outcome: Outcome) -> Result<Reply, String> {
    match outcome {
        Ok(AnyReply::Protection(reply)) => Ok(reply),
        Err(Failure::Rejected(why)) => Err(why),
        other => Err(format!("{other:?}")),
    }
}

fn ask(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
    told(p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Protection(op) }, true))
}

fn change(p: &Panel<FakeSystem>, change: GreylistChange) -> Result<Greylist, String> {
    match ask(p, Op::SetGreylist(change))? {
        Reply::Greylist(g) => Ok(*g),
        other => Err(format!("{other:?}")),
    }
}

fn on(p: &Panel<FakeSystem>) {
    change(p, GreylistChange { enabled: Some(true), ..Default::default() }).unwrap();
}

/// What Exim reads.
fn list(p: &Panel<FakeSystem>) -> String {
    let inner = p.lock();
    let mut files = inner.system.mail.files.iter();
    files.find(|(path, _)| path.ends_with("greylist")).map(|(_, f)| f.text.clone()).unwrap()
}

#[test]
fn exim_learns_whose_mail_waits() {
    let (p, _dir) = panel();
    assert_eq!(list(&p), "", "off until the administrator turns it on");
    on(&p);
    assert_eq!(list(&p), "alice.example: spf\nbob.example: spf\n");
    let off = Op::SetGreylistDomains { account: "alice".into(), domains: None, on: false };
    let Reply::MailDomains { server: true, domains } = ask(&p, off).unwrap() else { panic!() };
    assert_eq!(domains, [MailDomain { domain: "alice.example".into(), main: true, on: false }]);
    change(&p, GreylistChange { spf: Some(false), ..Default::default() }).unwrap();
    assert_eq!(list(&p), "bob.example: all\n");
    let other =
        Op::SetGreylistDomains { account: "alice".into(), domains: Some(vec!["bob.example".into()]), on: false };
    assert!(ask(&p, other).unwrap_err().contains("not a domain of this account"));
    p.handle(
        Request { auth: Auth::LocalRoot, op: AnyOp::RemoveAccount { user: "alice".into(), keep_dns: false } },
        true,
    )
    .unwrap();
    assert!(!serde_json::to_string(&p.lock().store.state.protection).unwrap().contains("alice"));
}

#[test]
fn times_make_sense_or_nothing_changes() {
    let (p, _dir) = panel();
    for bad in [
        GreylistChange { initial: Some(0), ..Default::default() },
        GreylistChange { initial: Some(241), ..Default::default() },
        GreylistChange { must_try: Some(5), ..Default::default() },
        GreylistChange { remember: Some(43_201), ..Default::default() },
    ] {
        assert!(change(&p, bad).is_err());
    }
    let new = change(&p, GreylistChange { initial: Some(10), ..Default::default() }).unwrap();
    assert_eq!((new.times.initial, new.times.must_try, new.enabled), (10, 240, false));
    p.lock().system.protection.fail = true;
    assert!(change(&p, GreylistChange { initial: Some(20), ..Default::default() }).is_err());
    p.lock().system.protection.fail = false;
    assert_eq!(change(&p, GreylistChange::default()).unwrap().times.initial, 10);
}

#[test]
fn trusted_servers_reach_the_program() {
    let (p, _dir) = panel();
    let host = |t: &str| (t.to_owned(), "note".to_owned());
    let all = vec![host("198.51.100.7"), host("192.0.2.0/24"), host("192.0.2.0-255"), host("example.com")];
    let Reply::Hosts { done, failed } = ask(&p, Op::TrustHosts { hosts: all }).unwrap() else { panic!() };
    assert_eq!((done.len(), done[1].id, done[1].host.as_str()), (2, 2, "192.0.2.0-192.0.2.255"));
    assert_eq!(failed.len(), 2);
    let sent = || p.lock().system.protection.greylist.clone().unwrap().trusted;
    assert_eq!(sent().len(), 2);
    let Reply::Greylist(now) = ask(&p, Op::Greylist).unwrap() else { panic!() };
    assert_eq!(now.neighbours, BTreeMap::from([("192.0.2.0-192.0.2.255".into(), true)]));
    let gone = Op::DistrustHosts { hosts: vec!["192.0.2.1/24".into(), "10.0.0.1".into()] };
    let Reply::Hosts { done, failed } = ask(&p, gone).unwrap() else { panic!() };
    assert_eq!((done.len(), failed.len(), sent().len()), (1, 1, 1));
}

#[test]
fn large_providers_are_looked_up_and_trusted() {
    let (p, _dir) = panel();
    p.follow_others();
    assert!(p.lock().store.state.protection.greylist.settings().trusted.is_empty(), "nothing is asked while it is off");
    on(&p);
    p.follow_others();
    let sent = || p.lock().system.protection.greylist.clone().unwrap().trusted.len();
    assert_eq!(sent(), 1);
    let distrust = |key: &str| Op::SetProviders {
        trust: [(key.to_owned(), false)].into(),
        update: BTreeMap::new(),
        trust_new: Some(false),
    };
    let Reply::Greylist(now) = ask(&p, distrust("google")).unwrap() else { panic!() };
    let google = now.providers.iter().find(|p| p.key == "google").unwrap();
    assert!(!google.trusted && google.hosts.len() == 1 && !now.trust_new);
    assert!(now.providers.iter().any(|p| p.trusted), "the new default is for later ones");
    assert_eq!(sent(), 0);
    assert!(ask(&p, distrust("nobody")).is_err());
}

#[test]
fn a_customer_decides_only_about_own_domains() {
    let (p, _dir) = panel();
    let auth = || Auth::Password {
        user: "bob".into(),
        password: "bob-password".into(),
        service: panelkeel_proto::session::Service::Customer,
        ip: [127, 0, 0, 1].into(),
    };
    let bob = |op: Op| told(p.handle(Request { auth: auth(), op: AnyOp::Protection(op) }, false));
    bob(Op::SetGreylistDomains { account: "bob".into(), domains: None, on: false }).unwrap();
    assert!(bob(Op::SetGreylistDomains { account: "alice".into(), domains: None, on: false }).is_err());
    assert!(bob(Op::GreylistEntries).is_err());
    assert!(bob(Op::Greylist).is_err());
}

#[test]
fn root_signs_in_only_from_chosen_networks() {
    use panelkeel_proto::session::{self as s, Service};
    let (p, _dir) = panel();
    p.with_system(|s| s.session.root_password = Some("root-password".into()));
    let from = |ip: &str, user: &str, service| {
        let password = format!("{user}-password");
        let auth = Auth::Password { user: user.into(), password, service, ip: ip.parse().unwrap() };
        p.handle(Request { auth, op: AnyOp::Session(s::Op::SignIn) }, false).is_ok()
    };
    assert!(from("203.0.113.9", "root", Service::Admin));
    ask(&p, Op::RestrictRoot { from: vec!["198.51.100.0/24".into(), "2001:db8::/32".into()] }).unwrap();
    assert!(!from("203.0.113.9", "root", Service::Admin));
    assert!(from("198.51.100.9", "root", Service::Admin) && from("::ffff:198.51.100.9", "root", Service::Admin));
    assert!(from("2001:db8:1::1", "root", Service::Admin));
    assert!(from("203.0.113.9", "alice", Service::Customer), "only root");
    // Someone who came over the network cannot lock themselves out.
    let auth = Auth::Password {
        user: "root".into(),
        password: "root-password".into(),
        service: Service::Admin,
        ip: [198, 51, 100, 9].into(),
    };
    let ask_from = |op| told(p.handle(Request { auth: auth.clone(), op: AnyOp::Protection(op) }, false));
    assert!(ask_from(Op::RestrictRoot { from: vec!["203.0.113.0/24".into()] }).is_err());
    let rule = |action, from: Option<&str>| PortRule {
        port: 2087,
        protocol: "tcp".into(),
        from: from.map(|f| f.parse().unwrap()),
        action,
        comment: String::new(),
    };
    let set = |rules, force| ask_from(Op::SetPortRules { rules, force });
    assert!(set(vec![rule(Action::Drop, None)], false).unwrap_err().contains("2087"));
    set(vec![rule(Action::Accept, Some("198.51.100.0/24")), rule(Action::Drop, None)], false).unwrap();
    set(vec![rule(Action::Reject, None)], true).unwrap();
    ask(&p, Op::AllowRoot).unwrap();
    assert!(from("203.0.113.9", "root", Service::Admin));
}

#[test]
fn a_setting_that_fails_is_undone() {
    let (p, _dir) = panel();
    let harden = |change, force| ask(&p, Op::Harden { change, force });
    let ssh = || HardeningChange { ssh_passwords: Some(false), ..Default::default() };
    assert!(harden(ssh(), false).is_err(), "there is no SSH server");
    p.with_system(|s| s.protection.found = hardening::Found { ssh: true, ssh_passwords: true, ..Default::default() });
    assert!(harden(ssh(), false).unwrap_err().contains("key"));
    harden(ssh(), true).unwrap();
    let users = HardeningChange { compiler_users: Some(["bob".into()].into()), ..Default::default() };
    harden(users, false).unwrap();
    let change = || HardeningChange { compilers: Some(false), shell_limits: Some(true), ..Default::default() };
    p.with_system(|s| s.protection.fail = true);
    assert!(harden(change(), false).is_err());
    p.with_system(|s| s.protection.fail = false);
    let Ok(Reply::Hardening(h)) = ask(&p, Op::Hardening) else { panic!() };
    assert!(h.compilers && !h.shell_limits);
    harden(change(), false).unwrap();
    let closed = hardening::Step::Compilers(Some(["bob".to_owned()].into()));
    p.with_system(|s| assert!(s.protection.steps.contains(&closed)));
    let gone = AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false };
    p.handle(Request { auth: Auth::LocalRoot, op: gone }, true).unwrap();
    let Ok(Reply::Hardening(h)) = ask(&p, Op::Hardening) else { panic!() };
    assert!(h.compiler_users.is_empty(), "a later account with this name starts without it");
}

#[test]
fn a_hosting_account_never_becomes_an_administrator() {
    let (p, _dir) = panel();
    let found = |root_key| hardening::Found {
        ssh: true,
        group: Some("sudo".into()),
        administrators: vec!["admin".into()],
        root_key,
        ..Default::default()
    };
    p.with_system(|s| s.protection.found = found(false));
    let set = |user: &str, on, force| ask(&p, Op::SetAdministrator { user: user.into(), on, force });
    assert!(set("alice", true, true).unwrap_err().contains("hosting account"));
    assert!(set("-a", true, true).is_err());
    assert!(set("admin", false, false).unwrap_err().contains("last"));
    p.with_system(|s| s.protection.found = found(true));
    set("admin", false, false).unwrap();
}
