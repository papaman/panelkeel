use super::*;
use crate::every::{create, integration_link};
use crate::{FakeSystem, store::Store};
use panelkeel_proto::plugins::{Op as Plugins, Reply as Menu};
use panelkeel_proto::session::{self, Service};
use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, resellers::Op as Reseller};
use std::sync::{Arc, Mutex};

type Test = Panel<FakeSystem>;
/// What was sent, and whether only public addresses count.
type Asked = Arc<Mutex<Vec<(Vec<String>, bool)>>>;

fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["bob", "dora", "rita"] {
        root(&p, create(user)).unwrap();
    }
    (p, dir)
}

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn told(outcome: Outcome) -> Result<Reply, Failure> {
    match outcome? {
        AnyReply::Integration(reply) => Ok(reply),
        other => panic!("{other:?}"),
    }
}

fn set(p: &Test, link: Link) -> Result<Reply, Failure> {
    let link = Box::new(link);
    told(root(p, AnyOp::Integration(Op::SetLink { user: "bob".into(), app: "billing".into(), link })))
}

fn session(p: &Test, user: &str, service: Service) -> Auth {
    let ip = "192.0.2.10".parse().unwrap();
    let auth = Auth::Password { user: user.into(), password: format!("{user}-password"), service, ip };
    match p.handle(Request { auth, op: AnyOp::Session(session::Op::SignIn) }, false).unwrap() {
        AnyReply::Session(session::Reply::Session { id, security_token, .. }) => {
            Auth::Session { id: id.0, security_token: security_token.0, service, ip }
        }
        other => panic!("{other:?}"),
    }
}

fn ask(p: &Test, auth: &Auth, op: Op) -> Result<Reply, Failure> {
    told(p.handle(Request { auth: auth.clone(), op: AnyOp::Integration(op) }, false))
}

fn open(p: &Test, auth: &Auth, context: Option<&str>, attempt: u32) -> Result<Reply, Failure> {
    ask(p, auth, Op::Open { app: "billing".into(), context: context.map(Into::into), attempt })
}

/// The other program answers this.
fn says(p: &Test, status: u16, text: &str) -> Asked {
    let asked = Asked::default();
    let (log, text) = (asked.clone(), text.to_owned());
    p.with_system(|s| {
        s.server.now.lock().unwrap().web = Some(Box::new(move |web| {
            let form = web.form.iter().flatten().map(|(n, v)| format!("{n}={}", v.0)).collect();
            log.lock().unwrap().push((form, web.only.is_some()));
            if status == 0 { Err("nothing answers".into()) } else { Ok((status, Secret(text.clone()))) }
        }));
    });
    asked
}

fn menu(p: &Test, auth: &Auth) -> Vec<Entry> {
    match p.handle(Request { auth: auth.clone(), op: AnyOp::Plugins(Plugins::Menu) }, false).unwrap() {
        AnyReply::Plugins(Menu::Menu(all)) => all,
        other => panic!("{other:?}"),
    }
}

fn with_sign_in(url: Option<&str>) -> Link {
    let sign_in_url = Some("https://billing.example/sign-in".into());
    Link { sign_in_url, url: url.map(Into::into), ..integration_link() }
}

fn goes(reply: Result<Reply, Failure>, to: &str) {
    assert!(matches!(&reply, Ok(Reply::Go(url)) if url == to), "{reply:?}");
}

#[test]
fn the_other_program_signs_the_customer_in() {
    let (p, _dir) = panel();
    let bob = session(&p, "bob", Service::Customer);
    set(&p, with_sign_in(Some("https://billing.example/?a=1"))).unwrap();
    let asked = says(&p, 200, r#"{"redirect_url":"https://billing.example/in?once=5"}"#);
    goes(open(&p, &bob, Some("invoice 5"), 1), "https://billing.example/in?once=5");
    let (form, only_public) = asked.lock().unwrap()[0].clone();
    assert_eq!(form, ["app=billing", "token=billing-token", "user=bob", "subscriber_unique_id=7", "context=invoice 5"]);
    assert!(only_public, "only public addresses: a reseller wrote this one");
    // It asks for patience, a few times.
    says(&p, 200, r#"{"retry":7}"#);
    assert!(matches!(open(&p, &bob, None, 1), Ok(Reply::Wait(7))));
    says(&p, 200, r#"{"retry":1e99}"#);
    assert!(matches!(open(&p, &bob, None, 2), Ok(Reply::Wait(LONGEST_WAIT))));
    // Then, and whenever it fails, the page without a sign-in opens.
    goes(open(&p, &bob, Some("a&b"), MOST_TRIES), "https://billing.example/?a=1&context=a%26b");
    for (status, text) in [
        (0, ""),
        (500, r#"{"redirect_url":"https://billing.example/in"}"#),
        (200, "<html>"),
        (200, "{}"),
        (200, r#"{"redirect_url":"javascript:alert(1)"}"#),
        (200, r#"{"redirect_url":"https://a.example\r\nSet-Cookie: x"}"#),
    ] {
        says(&p, status, text);
        goes(open(&p, &bob, None, 1), "https://billing.example/?a=1");
    }
    set(&p, with_sign_in(None)).unwrap();
    assert!(matches!(open(&p, &bob, None, 1), Err(Failure::Rejected(why)) if why.contains("Your bills")));
    assert!(matches!(open(&p, &bob, Some("a\nb"), 1), Err(Failure::Rejected(_))));
}

#[test]
fn only_the_owner_opens_a_link() {
    let (p, _dir) = panel();
    set(&p, integration_link()).unwrap();
    let dora = session(&p, "dora", Service::Customer);
    assert!(matches!(open(&p, &dora, None, 1), Err(Failure::Rejected(_))));
    assert!(menu(&p, &dora).is_empty());
    let ip = "192.0.2.10".parse().unwrap();
    let service = Service::Customer;
    let password = Auth::Password { user: "bob".into(), password: "bob-password".into(), service, ip };
    assert!(matches!(open(&p, &password, None, 1), Err(Failure::AccessDenied)));
    assert!(told(root(&p, AnyOp::Integration(Op::Open { app: "billing".into(), context: None, attempt: 1 }))).is_err());
    // Customers neither read nor write links. The token is nobody's to read.
    let bob = session(&p, "bob", Service::Customer);
    let (user, app) = (|| "bob".to_owned(), || "billing".to_owned());
    for op in [
        Op::Link { user: user(), app: app() },
        Op::Links { user: user() },
        Op::SetToken { user: user(), app: app(), token: Secret("x".into()) },
        Op::SetLink { user: user(), app: app(), link: Box::new(integration_link()) },
        Op::Applications,
    ] {
        assert!(ask(&p, &bob, op).is_err());
    }
    let shown = told(root(&p, AnyOp::Integration(Op::Link { user: user(), app: app() }))).unwrap();
    assert!(matches!(shown, Reply::Link(l) if l.token.0.is_empty()));
}

#[test]
fn the_menu_has_links_in_their_groups() {
    let (p, _dir) = panel();
    let bob = session(&p, "bob", Service::Customer);
    let on = |op| told(root(&p, AnyOp::Integration(op)));
    let place = |p: &Test| menu(p, &bob).first().map(|e| (e.group.clone(), e.group_name.clone()));
    let grouped = |group: &str| Link { group: Some(group.into()), ..integration_link() };
    assert!(set(&p, grouped("money")).is_err());
    let group = || Group { label: "Money".into(), order: 1 };
    assert!(on(Op::SetGroup { user: "bob".into(), id: "email".into(), group: group() }).is_err());
    on(Op::SetGroup { user: "bob".into(), id: "money".into(), group: group() }).unwrap();
    set(&p, grouped("money")).unwrap();
    assert_eq!(place(&p), Some(("money".into(), Some("Money".into()))));
    let address = menu(&p, &bob)[0].address.clone();
    assert!(address.ends_with("/integration/index.html?app=billing"), "{address}");
    on(Op::RemoveGroup { user: "bob".into(), id: "money".into() }).unwrap();
    assert_eq!(place(&p), Some(("preferences".into(), None)));
    set(&p, grouped("files")).unwrap();
    assert_eq!(place(&p), Some(("files".into(), None)));
    set(&p, Link { hidden: true, ..integration_link() }).unwrap();
    assert_eq!(place(&p), None);
    // A new account with an old name has nothing of it.
    root(&p, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    root(&p, create("bob")).unwrap();
    assert!(matches!(on(Op::Links { user: "bob".into() }), Ok(Reply::Names(all)) if all.is_empty()));
}

#[test]
fn bad_links_are_refused() {
    let (p, _dir) = panel();
    let link = integration_link;
    for bad in [
        Link { url: None, ..link() },
        Link { url: Some("javascript:alert(1)".into()), ..link() },
        Link { url: Some("https://a.example/ x".into()), ..link() },
        Link { sign_in_url: Some("file:///etc/passwd".into()), ..link() },
        Link { sign_in_url: Some("https://a.example/\"\nurl=b".into()), ..link() },
        Link { label: "a\nb".into(), ..link() },
        Link { token: Secret(String::new()), ..link() },
        Link { picture: Some("PHN2Zz4=".into()), ..link() },
    ] {
        assert!(set(&p, bad.clone()).is_err(), "{bad:?}");
    }
    for app in ["", "a/b", "a-b", "../x"] {
        let op = Op::SetLink { user: "bob".into(), app: app.into(), link: Box::new(link()) };
        assert!(told(root(&p, AnyOp::Integration(op))).is_err(), "{app}");
    }
}

#[test]
fn resellers_reach_only_their_customers() {
    let (p, _dir) = panel();
    root(&p, AnyOp::Resellers(Reseller::Add { user: "rita".into(), own_itself: false })).unwrap();
    let acls = ["cpanel-integration".to_owned(), "connected-applications".into()].into();
    root(&p, AnyOp::Resellers(Reseller::SetPrivileges { user: "rita".into(), acls })).unwrap();
    root(&p, AnyOp::Resellers(Reseller::SetOwner { user: "bob".into(), owner: "rita".into() })).unwrap();
    let rita = session(&p, "rita", Service::Admin);
    let link = |user: &str| Op::SetLink { user: user.into(), app: "x".into(), link: Box::new(integration_link()) };
    ask(&p, &rita, link("bob")).unwrap();
    assert!(ask(&p, &rita, link("dora")).is_err());
    assert!(ask(&p, &rita, Op::Links { user: "dora".into() }).is_err());
    // What applications of the administrator keep here is not for resellers.
    let save = |text: &str| Op::SaveApplication { name: "shop".into(), data: Secret(text.into()) };
    told(root(&p, AnyOp::Integration(save(r#"{"private_key":"roots"}"#)))).unwrap();
    assert!(ask(&p, &rita, Op::Application { name: "shop".into() }).is_err());
    ask(&p, &rita, save("{}")).unwrap();
    let kept = told(root(&p, AnyOp::Integration(Op::Application { name: "shop".into() }))).unwrap();
    assert!(matches!(kept, Reply::Application(data) if data.0.contains("roots")));
}
