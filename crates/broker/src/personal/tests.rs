use super::*;
use crate::every::create;
use crate::store::Store;
use panelkeel_proto::session::{Op as Session, Service};
use panelkeel_proto::{Auth, Op as Any, Outcome, Reply as AnyReply, Request, Secret};

fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["alice", "bob"] {
        root(&p, create(user)).unwrap();
    }
    (p, dir)
}

fn root(p: &Panel<FakeSystem>, op: Any) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn personal(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, Failure> {
    match root(p, Any::Personal(op))? {
        AnyReply::Personal(reply) => Ok(reply),
        other => panic!("{other:?}"),
    }
}

fn alice() -> String {
    "alice".into()
}

fn set(p: &Panel<FakeSystem>, password: &str, old: &[&str], new: &[&str]) -> Result<Reply, Failure> {
    let all = |t: &[&str]| t.iter().map(ToString::to_string).collect();
    personal(p, Op::SetContacts { account: alice(), password: Secret(password.into()), old: all(old), new: all(new) })
}

fn contacts(p: &Panel<FakeSystem>) -> Vec<String> {
    match personal(p, Op::Contacts { account: alice() }) {
        Ok(Reply::Contacts(all)) => all,
        other => panic!("{other:?}"),
    }
}

fn choose(p: &Panel<FakeSystem>, name: &str, on: bool) {
    personal(p, Op::SetNotices { account: alice(), changes: [(name.to_owned(), on)].into() }).unwrap();
}

/// The messages since the last look: receiver and text.
fn messages(p: &Panel<FakeSystem>) -> Vec<(String, String)> {
    let mut all = vec![];
    p.with_system(|s| all = std::mem::take(&mut s.server.now.lock().unwrap().messages));
    all
}

fn sign_in(p: &Panel<FakeSystem>, ip: &str) {
    let auth = Auth::Password {
        user: alice(),
        password: "alice-password".into(),
        service: Service::Customer,
        ip: ip.parse().unwrap(),
    };
    p.handle(Request { auth, op: Any::Session(Session::SignIn) }, false).unwrap();
}

#[test]
fn contacts_change_with_the_password_and_the_old_ones_hear_of_it() {
    let (p, _dir) = panel();
    set(&p, "alice-password", &[], &["one@alice.example", "two@alice.example"]).unwrap();
    assert_eq!(contacts(&p), ["one@alice.example", "two@alice.example"]);
    messages(&p);
    let old = ["two@alice.example", "one@alice.example"];
    assert!(set(&p, "wrong", &old, &["thief@mallory.example"]).is_err());
    assert!(set(&p, "alice-password", &["one@alice.example"], &["thief@mallory.example"]).is_err());
    assert!(set(&p, "alice-password", &old, &["no address"]).is_err());
    assert!(set(&p, "alice-password", &old, &["a@x.example", "b@x.example", "c@x.example"]).is_err());
    assert!(messages(&p).is_empty());
    set(&p, "alice-password", &old, &["three@alice.example"]).unwrap();
    let to: Vec<String> = messages(&p).into_iter().map(|(to, _)| to).collect();
    assert_eq!(to, ["one@alice.example", "three@alice.example", "two@alice.example"]);
    assert_eq!(contacts(&p), ["three@alice.example"]);
}

#[test]
fn a_new_network_is_reported_once() {
    let (p, _dir) = panel();
    set(&p, "alice-password", &[], &["one@alice.example"]).unwrap();
    messages(&p);
    sign_in(&p, "203.0.113.5");
    assert!(messages(&p).is_empty(), "off until the customer wants it");
    choose(&p, LOGIN, true);
    sign_in(&p, "203.0.113.200");
    assert!(messages(&p).is_empty(), "the same network");
    sign_in(&p, "2001:db8:1:2::5");
    let all = messages(&p);
    assert_eq!(all.len(), 1);
    assert!(all[0].1.contains("2001:db8:1:2::5"));
    sign_in(&p, "2001:db8:1:2:ffff::");
    assert!(messages(&p).is_empty());
    choose(&p, KNOWN_NETWORK, true);
    sign_in(&p, "203.0.113.5");
    assert_eq!(messages(&p).len(), 1);
    let last = personal(&p, Op::LastSignIn { account: alice() });
    assert!(matches!(last, Ok(Reply::Address(Some(ip))) if ip.to_string() == "203.0.113.5"));
}

#[test]
fn who_turns_a_message_off_is_reported() {
    let (p, _dir) = panel();
    set(&p, "alice-password", &[], &["one@alice.example"]).unwrap();
    messages(&p);
    let password = || {
        root(&p, Any::SetPassword { user: alice(), password: Secret("a new password".into()) }).unwrap();
        messages(&p).len()
    };
    assert_eq!(password(), 1);
    choose(&p, PASSWORD, false);
    assert_eq!(messages(&p).len(), 1);
    assert_eq!(password(), 0);
    choose(&p, PASSWORD, false);
    assert_eq!(messages(&p).len(), 0, "nothing changed");
    let unknown = [("notify_ssl_expiry".to_owned(), true)].into();
    assert!(personal(&p, Op::SetNotices { account: alice(), changes: unknown }).is_err());
}

#[test]
fn a_limit_that_comes_near_is_reported_once_for_each_step() {
    let (p, _dir) = panel();
    set(&p, "alice-password", &[], &["one@alice.example"]).unwrap();
    {
        let mut inner = p.lock();
        let mut limits = inner.account("alice").unwrap().limits.clone();
        // The tests' system always uses 14 MB.
        (limits.quota_mb, limits.bandwidth_mb) = (Some(15), Some(100));
        inner.change_limits("alice", limits, |_| ()).unwrap();
    }
    messages(&p);
    let watch = |month: &str, mb: u64| {
        p.lock().watch_limits("alice", month, mb << 20).unwrap();
        p.deliver();
        messages(&p).into_iter().map(|(_, text)| text).collect::<Vec<_>>().join("")
    };
    let first = watch("2026-12", 10);
    assert!(first.contains("90 % of the disk space") || first.contains("disk space"), "{first}");
    assert_eq!(watch("2026-12", 10), "");
    assert!(watch("2026-12", 85).contains("85 MB"));
    assert_eq!(watch("2026-12", 86), "");
    assert!(watch("2026-12", 100).contains("stop until"));
    assert_eq!(watch("2027-01", 0), "");
    assert!(watch("2027-01", 85).contains("85 MB"), "a new month begins from nothing");
}

#[test]
fn without_the_kernels_count_there_is_no_message_about_the_disk() {
    let (p, _dir) = panel();
    p.with_system(|s| s.quota.problem = Some("no".into()));
    let Ok(Reply::Notices { all, problem }) = personal(&p, Op::Notices { account: alice() }) else { panic!() };
    assert!(all.iter().all(|n| n.name != DISK));
    assert!(problem.unwrap().contains("no contact address"));
    let changes = [(DISK.to_owned(), true)].into();
    assert!(personal(&p, Op::SetNotices { account: alice(), changes }).is_err());
}

#[test]
fn news_come_from_those_above_the_account() {
    let (p, _dir) = panel();
    p.with_system(|s| {
        for name in ["global-news", "global-resold", "root/news", "bob/news"] {
            s.personal.news.insert(name.into(), name.into());
        }
    });
    let news = |kind| match personal(&p, Op::News { account: alice(), kind }) {
        Ok(Reply::News(text)) => text,
        other => panic!("{other:?}"),
    };
    assert_eq!(news(NewsKind::Everyone).as_deref(), Some("global-news"));
    assert_eq!(news(NewsKind::OfResellers), None);
    assert_eq!(news(NewsKind::Owner).as_deref(), Some("root/news"));
    p.lock().store.state.accounts.get_mut("alice").unwrap().owner = "bob".into();
    assert_eq!(news(NewsKind::OfResellers).as_deref(), Some("global-resold"));
    assert_eq!(news(NewsKind::Owner).as_deref(), Some("bob/news"));
}

#[test]
fn everything_goes_with_the_account() {
    let (p, _dir) = panel();
    let id = |renew| match personal(&p, Op::CacheId { account: alice(), renew }) {
        Ok(Reply::CacheId(id)) => id,
        other => panic!("{other:?}"),
    };
    let first = id(false);
    assert_eq!(id(false), first);
    assert_ne!(id(true), first);
    assert!(personal(&p, Op::SetLanguage { account: alice(), language: "xx".into() }).is_err());
    personal(&p, Op::SetLanguage { account: alice(), language: "en".into() }).unwrap();
    root(&p, Any::RemoveAccount { user: alice(), keep_dns: false }).unwrap();
    assert!(p.lock().store.state.personal.accounts.is_empty());
}
