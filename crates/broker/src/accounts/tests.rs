//! What an account that must change its password can still do, what resellers may give, and whose look customers see.

use super::*;
use crate::{Panel, store::Store};
use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_proto::{Auth, Outcome, Reply as AnyReply, Request, Secret, resellers as proto, session as sessions};

type Test = Panel<FakeSystem>;

const PASSWORD: &str = "a-long-password";

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn own(p: &Test, op: Op) -> Reply {
    match root(p, AnyOp::Accounts(op)).unwrap() {
        AnyReply::AccountPart(r) => r,
        other => panic!("{other:?}"),
    }
}

/// "rita" is a reseller, "bob" is its customer and "dora" is root's.
fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for (user, owner, reseller) in [("rita", "root", true), ("bob", "rita", false), ("dora", "root", false)] {
        let op = proto::Op::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret(PASSWORD.into())),
            contact_email: String::new(),
            package: "default".into(),
            owner: Some(owner.into()),
            reseller,
            feature_list: None,
            more: Box::default(),
        };
        root(&p, AnyOp::Resellers(op)).unwrap();
    }
    let acls = ACLS.iter().filter(|a| !["all", resellers::ACL].contains(a)).map(|a| (*a).to_owned()).collect();
    root(&p, AnyOp::Resellers(proto::Op::SetPrivileges { user: "rita".into(), acls })).unwrap();
    (p, dir)
}

fn says(answer: Outcome, text: &str) -> bool {
    matches!(answer, Err(Failure::Rejected(why)) if why.contains(text))
}

/// A session of `user`, which knows its password.
fn enter(p: &Test, user: &str, password: &str, service: sessions::Service) -> impl Fn(AnyOp) -> Outcome {
    let ip = "192.0.2.10".parse().unwrap();
    let auth = Auth::Password { user: user.into(), password: password.into(), service, ip };
    let answer = p.handle(Request { auth, op: AnyOp::Session(sessions::Op::SignIn) }, false);
    let Ok(AnyReply::Session(sessions::Reply::Session { id, security_token, .. })) = answer else {
        panic!("{answer:?}")
    };
    move |op| {
        let auth = Auth::Session { id: id.0.clone(), security_token: security_token.0.clone(), service, ip };
        p.handle(Request { auth, op }, false)
    }
}

/// What comes before every function of an account, so refusing it would refuse them all.
fn begins(user: &str) -> AnyOp {
    let (module, function) = ("Ftp".into(), "list_ftp".into());
    let f = panelkeel_proto::hooks::Function { account: user.into(), older: false, module, function, args: vec![] };
    AnyOp::Hooks(panelkeel_proto::hooks::Op::Before(f))
}

#[test]
fn a_forced_change_comes_before_everything_else() {
    let (p, _dir) = panel();
    let read = || AnyOp::Quota(panelkeel_proto::quota::Op::Usage { account: "bob".into() });
    let before = enter(&p, "bob", PASSWORD, sessions::Service::Customer);
    before(read()).unwrap();
    own(&p, Op::SetMustChange { account: "bob".into(), must: true });
    let after = enter(&p, "bob", PASSWORD, sessions::Service::Customer);
    for session in [&before as &dyn Fn(AnyOp) -> Outcome, &after] {
        assert!(says(session(read()), "new password"));
        session(begins("bob")).unwrap();
        let shown = session(AnyOp::Accounts(Op::BrandFor { account: "bob".into() }));
        let Ok(AnyReply::AccountPart(Reply::Shown(shown))) = shown else { panic!("{shown:?}") };
        assert!(shown.must_change);
    }
    // The password alone, without a session, is not a way around it.
    let auth = Auth::Password {
        user: "bob".into(),
        password: PASSWORD.into(),
        service: sessions::Service::Customer,
        ip: "192.0.2.10".parse().unwrap(),
    };
    assert!(p.handle(Request { auth, op: read() }, false).is_err());

    let change = |new: &str| {
        let (old, new) = (Secret(PASSWORD.into()), Secret(new.into()));
        AnyOp::Session(sessions::Op::ChangePassword { user: "bob".into(), old, new })
    };
    // Even if the customer cannot do it otherwise.
    let off = panelkeel_proto::features::Op::SetOverrides {
        user: "bob".into(),
        settings: [("password".to_owned(), Some(false))].into(),
    };
    root(&p, AnyOp::Features(off)).unwrap();
    assert!(after(change(PASSWORD)).is_err(), "the old password is not a new one");
    after(change("another-long-password")).unwrap();
    let again = enter(&p, "bob", "another-long-password", sessions::Service::Customer);
    again(read()).unwrap();
    // An administrator's new password is a change as well.
    own(&p, Op::SetMustChange { account: "bob".into(), must: true });
    root(&p, AnyOp::SetPassword { user: "bob".into(), password: Secret(PASSWORD.into()) }).unwrap();
    let Reply::Names(left) = own(&p, Op::MustChange) else { panic!() };
    assert!(left.is_empty());
}

#[test]
fn resellers_give_enhancements_within_their_limits() {
    let (p, _dir) = panel();
    for (name, id) in [("Fast", "fast"), ("Faster", "fast"), ("Safe", "safe")] {
        own(&p, Op::AddEnhancement { name: name.into(), id: id.into() });
    }
    own(&p, Op::SetEnhancementLimit { reseller: "rita".into(), id: "fast".into(), most: Some(0) });
    let rita = enter(&p, "rita", PASSWORD, sessions::Service::Admin);
    let give =
        |account: &str, name: &str| rita(AnyOp::Accounts(Op::Assign { account: account.into(), name: name.into() }));
    give("bob", "Safe").unwrap();
    assert!(says(give("bob", "Fast"), "at most 0"));
    assert!(give("dora", "Safe").is_err(), "not its account");
    own(&p, Op::SetEnhancementLimit { reseller: "rita".into(), id: "fast".into(), most: Some(1) });
    give("bob", "Fast").unwrap();
    give("bob", "Faster").unwrap();
    own(&p, Op::RemoveEnhancement { name: "Fast".into() });
    let Reply::Enhancements(now) = own(&p, Op::EnhancementsOf { account: "bob".into() }) else { panic!() };
    assert_eq!(now.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["Faster", "Safe"]);
}

fn look(color: &str) -> Op {
    let mut brand = Brand::default();
    brand.brand.colors.primary = color.into();
    Op::SetBrand { application: Application::Cpanel, theme: "jupiter".into(), brand: Box::new(brand) }
}

#[test]
fn customers_see_the_look_of_the_one_they_belong_to() {
    let (p, _dir) = panel();
    let color = |user: &str| {
        let Reply::Shown(shown) = own(&p, Op::BrandFor { account: user.into() }) else { panic!() };
        shown.brand.brand.colors.primary
    };
    own(&p, look("#111111"));
    assert_eq!((color("bob"), color("dora")), ("#111111".into(), "#111111".into()));
    let rita = enter(&p, "rita", PASSWORD, sessions::Service::Admin);
    rita(AnyOp::Accounts(look("#222222"))).unwrap();
    assert_eq!((color("bob"), color("dora")), ("#222222".into(), "#111111".into()));
    let news = |customers: &str, resellers: &str| {
        AnyOp::Accounts(Op::SetNews(News { customers: customers.into(), resellers: resellers.into() }))
    };
    assert!(rita(news("", "to all resellers")).is_err());
    rita(news("to mine", "")).unwrap();
    for (user, expected) in [("bob", "to mine"), ("dora", "")] {
        let Reply::Shown(shown) = own(&p, Op::BrandFor { account: user.into() }) else { panic!() };
        assert_eq!(shown.news, expected);
    }
    assert_eq!(p.lock().system.accounts.news["rita"], "to mine");
    // Nobody asks for somebody else's.
    let bob = enter(&p, "bob", PASSWORD, sessions::Service::Customer);
    assert!(bob(AnyOp::Accounts(Op::BrandFor { account: "dora".into() })).is_err());
    assert!(bob(AnyOp::Accounts(look("#333333"))).is_err());
}

#[test]
fn a_look_has_only_what_a_browser_can_show_safely() {
    let (p, _dir) = panel();
    let set = |change: &dyn Fn(&mut Brand)| {
        let mut brand = Brand::default();
        change(&mut brand);
        let op = Op::SetBrand { application: Application::Cpanel, theme: "jupiter".into(), brand: Box::new(brand) };
        root(&p, AnyOp::Accounts(op)).is_ok()
    };
    let logo = |text: &str| {
        let picture = STANDARD.encode(text);
        set(&|b| b.brand.logo.for_dark_background = picture.clone())
    };
    assert!(logo("<svg xmlns=\"http://www.w3.org/2000/svg\"/>"));
    assert!(logo("<?xml version=\"1.0\"?>\n<!-- made by hand -->\n<svg ></svg>"));
    for wrong in ["<html></html>", "<svgx>", "GIF89a", "<!-- <svg >", ""] {
        assert_eq!(logo(wrong), wrong.is_empty(), "{wrong}");
    }
    assert!(!set(&|b| b.brand.favicon = "not base64!".into()));
    assert!(!set(&|b| b.brand.favicon = "A".repeat(140_000)));
    for color in ["red", "#fff", "#12345g", "#123456;}"] {
        assert!(!set(&|b| b.brand.colors.link = color.into()), "{color}");
    }
    for url in ["javascript:alert(1)", "https://", "https://x.example/\"onclick", "//x.example"] {
        assert!(!set(&|b| b.help.url = url.into()), "{url}");
    }
}

#[test]
fn nobody_fills_the_state_with_preferences() {
    let (p, _dir) = panel();
    let rita = enter(&p, "rita", PASSWORD, sessions::Service::Admin);
    let save = |store: &str, value: String| {
        let values = [("x".to_owned(), Value::String(value))].into();
        rita(AnyOp::Accounts(Op::Save { store: store.into(), values }))
    };
    save("look", "small".into()).unwrap();
    assert!(save("look", "x".repeat(MOST_SAVED)).is_err());
    assert!(save("../look\n", "small".into()).is_err());
    let Reply::Saved(all) = own(&p, Op::Saved { store: "look".into() }) else { panic!() };
    assert!(all.is_empty(), "each user has its own");
}

#[test]
fn an_account_moves_with_everything_that_names_its_home() {
    let (p, _dir) = panel();
    let to = |user: &str, root: &str| Op::Move { account: user.into(), root: root.into() };
    for wrong in ["/home", "/etc", "/home2/x", "/home9"] {
        assert!(root(&p, AnyOp::Accounts(to("bob", wrong))).is_err(), "{wrong}");
    }
    let rita = enter(&p, "rita", PASSWORD, sessions::Service::Admin);
    let before = p.lock().store.state.accounts["bob"].suspension.is_some();
    let Reply::Moved { home, .. } = own(&p, to("bob", "/home2")) else { panic!() };
    assert_eq!(home, "/home2/bob");
    let inner = p.lock();
    let a = &inner.store.state.accounts["bob"];
    assert_eq!((a.home.as_str(), a.suspension.is_some()), ("/home2/bob", before));
    assert!(!serde_json::to_string(&inner.store.state).unwrap().contains("/home/bob"));
    drop(inner);
    assert!(rita(AnyOp::Accounts(to("dora", "/home2"))).is_err());
}

#[test]
fn a_demo_account_shows_everything_and_changes_nothing() {
    use panelkeel_proto::{files, ftp, quota, resellers};
    let (p, _dir) = panel();
    own(&p, Op::SetDemo { account: "bob".into(), demo: true });
    let bob = enter(&p, "bob", PASSWORD, sessions::Service::Customer);
    bob(AnyOp::Quota(quota::Op::Usage { account: "bob".into() })).unwrap();
    bob(AnyOp::Ftp(ftp::Op::List { account: "bob".into() })).unwrap();
    bob(begins("bob")).unwrap();
    let change = |old: &str| {
        let (old, new) = (Secret(old.into()), Secret("another-password".into()));
        AnyOp::Session(sessions::Op::ChangePassword { user: "bob".into(), old, new })
    };
    let token = sessions::Op::CreateToken { user: "bob".into(), name: "x".into(), expires_at: None, read_only: false };
    let delete = files::Op { account: "bob".into(), work: files::Work::Trash { path: "public_html".into() } };
    for op in [change(PASSWORD), AnyOp::Session(token), AnyOp::Files(delete)] {
        assert!(says(bob(op), "demo account"));
    }
    // A reseller could do anything with the password that everybody knows.
    let setup = resellers::Op::Add { user: "bob".into(), own_itself: false };
    assert!(root(&p, AnyOp::Resellers(setup)).is_err());
    assert!(says(root(&p, AnyOp::Accounts(Op::SetDemo { account: "rita".into(), demo: true })), "reseller"));
    own(&p, Op::SetDemo { account: "bob".into(), demo: false });
    bob(change(PASSWORD)).unwrap();
}

/// The text of a log that arrives through the pipe.
fn log(p: &Test, auth: Auth, account: &str, what: Log) -> Result<String, Failure> {
    let request = Request { auth, op: AnyOp::Accounts(Op::Log { account: account.into(), what }) };
    let (answer, file) = p.handle_with_file(request, true);
    answer?;
    let mut text = String::new();
    io::Read::read_to_string(&mut flate2::read::GzDecoder::new(file.unwrap()), &mut text).unwrap();
    Ok(text)
}

#[test]
fn a_log_holds_only_lines_of_its_account() {
    let (p, _dir) = panel();
    let line = |login: &str, file: &str| format!("192.0.2.9 - {login} [x] \"PUT /{file}\" 200 5\n");
    {
        let mut inner = p.lock();
        inner.system.stats.logs.insert("bob.example".into(), "plain\n".into());
        inner.system.stats.logs.insert("bob.example-ssl_log".into(), "secure\n".into());
        inner.system.stats.logs.insert("dora.example".into(), "hers\n".into());
        // A name of a file cannot make the line somebody else's.
        inner.system.accounts.ftp_log = line("dora", "a - bob b")
            + &line("bob", "proc/12/fd/0/mine")
            + &line("bobby", "c")
            + &line("bob", "run/panelkeel/ftp-folders/ab12/folder/too");
    }
    let visits = |domain: &str| Log::Visits { domain: domain.into() };
    assert_eq!(log(&p, Auth::LocalRoot, "bob", visits("bob.example")).unwrap(), "plain\nsecure\n");
    assert_eq!(log(&p, Auth::LocalRoot, "bob", Log::Ftp).unwrap(), line("bob", "mine") + &line("bob", "too"));
    assert!(log(&p, Auth::LocalRoot, "bob", visits("dora.example")).is_err());
    let ip = "192.0.2.10".parse().unwrap();
    let bob =
        || Auth::Password { user: "bob".into(), password: PASSWORD.into(), service: sessions::Service::Customer, ip };
    assert!(log(&p, bob(), "bob", Log::Ftp).is_ok() && log(&p, bob(), "dora", Log::Ftp).is_err());
}

#[test]
fn a_letter_reaches_whom_it_is_for() {
    let (p, _dir) = panel();
    p.lock()
        .store
        .update(|s| {
            for (user, a) in &mut s.accounts {
                a.contact_email = if user == "dora" { String::new() } else { format!("{user}@mail.example") };
            }
        })
        .unwrap();
    let letter = Letter {
        sender_name: "J\u{f6}rg \"X\"".into(),
        sender: "a@b.example".into(),
        subject: "Work tonight".into(),
        text: "Hello\n.\nBye".into(),
    };
    let write = |to, send| match own(&p, Op::WriteTo { to, letter: Box::new(letter.clone()), send }) {
        Reply::Readers(all) => all.into_iter().map(|r| (r.user, r.sent)).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    let row = |user: &str, sent| (user.to_owned(), sent);
    assert_eq!(write(Readers::Own, false), [row("dora", false), row("rita", false)]);
    assert_eq!(write(Readers::Resellers, false), [row("rita", false)]);
    let sent = || p.lock().system.server.now.lock().unwrap().messages.clone();
    assert!(sent().is_empty(), "nothing is sent before it is asked for");
    assert_eq!(write(Readers::All, true), [row("bob", true), row("dora", false), row("rita", true)]);
    let first = sent()[0].clone();
    assert!(first.0 == "bob@mail.example" && first.1.contains("\nSubject: Work tonight\n"), "{first:?}");
    assert!(first.1.starts_with("From: =?UTF-8?Q?J=C3=B6rg") && first.1.contains("<a@b.example>\nTo: bob@"));
    for bad in [
        Letter { subject: "x\nBcc: eve@evil.example".into(), ..letter.clone() },
        Letter { sender: "a@b.example>\nBcc: x".into(), ..letter.clone() },
        Letter { sender_name: "x\r\ny".into(), ..letter.clone() },
    ] {
        let op = Op::WriteTo { to: Readers::All, letter: Box::new(bad), send: true };
        assert!(root(&p, AnyOp::Accounts(op)).is_err());
    }
}

#[test]
fn each_owner_has_pages_of_its_own() {
    let (p, _dir) = panel();
    let page = |owner: &str, name: &str| p.lock().system.accounts.notices.get(&(owner.into(), name.into())).cloned();
    let text = Some("Call us. [% data.protocol %]".to_owned());
    let rita = enter(&p, "rita", PASSWORD, sessions::Service::Admin);
    let set = |notice, text| AnyOp::Accounts(Op::SetNotice { notice, text });
    rita(set(Notice::Suspended, text.clone())).unwrap();
    assert_eq!(page("rita", "suspended-https.html").unwrap(), "Call us. https");
    assert!(says(rita(set(Notice::Default, text)), "Only root"));
    let suspend =
        |user: &str| AnyOp::SuspendAccount { user: user.into(), reason: "x".into(), lock: false, leave_ftp: false };
    root(&p, suspend("dora")).unwrap();
    assert!(page("root", "suspended-http.html").unwrap().contains("suspended"));
    // The contact is on the page as soon as it is set.
    own(&p, Op::SetPublicContact { name: Some("Us & Co".into()), url: None });
    assert!(page("root", "suspended-http.html").unwrap().contains("Us &amp; Co"));
    rita(set(Notice::Suspended, None)).unwrap();
    assert!(page("rita", "suspended-http.html").unwrap().contains("This account is suspended."));
}

#[test]
fn a_new_password_of_root_works_at_once() {
    let (p, _dir) = panel();
    p.lock().system.session.root_password = Some("the-old-password".into());
    let session = enter(&p, "root", "the-old-password", sessions::Service::Admin);
    let other = enter(&p, "root", "the-old-password", sessions::Service::Admin);
    let set = |password: &str| AnyOp::Accounts(Op::SetRootPassword { password: Secret(password.into()) });
    assert!(session(set("a\nb")).is_err());
    session(set("the-new-password")).unwrap();
    assert!(session(AnyOp::ListPackages).is_err() && other(AnyOp::ListPackages).is_err(), "every session ends");
    let session = enter(&p, "root", "the-new-password", sessions::Service::Admin);

    // A password for the panel alone stays what it is, and so do its sessions.
    let (user, password) = ("root".into(), Secret("only-for-the-panel".into()));
    session(AnyOp::SetPassword { user, password }).unwrap();
    let reply = session(set("another-for-the-server"));
    assert!(matches!(reply, Ok(AnyReply::AccountPart(Reply::RootPassword { opens_panel: false }))));
    session(AnyOp::ListPackages).unwrap();
    drop(enter(&p, "root", "only-for-the-panel", sessions::Service::Admin));
}
