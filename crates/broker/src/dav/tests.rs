use super::*;
use crate::{FakeSystem, store::Store};
use panelkeel_proto::calendars::{Kind, Properties, Reply as CalendarReply, Share};
use panelkeel_proto::{Auth, mail, webdisk as disk};

const PASSWORD: &str = "a-long-password";
const FIRST: &str = "first@bob.example";
const SECOND: &str = "second@bob.example";

type Test = Panel<FakeSystem>;

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn pw(text: &str) -> Secret {
    Secret(text.into())
}

fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["bob", "dora"] {
        root(&p, crate::every::create(user)).unwrap();
        for name in ["first", "second"] {
            let op = mail::Op::AddMailbox {
                account: user.into(),
                address: format!("{name}@{user}.example"),
                password: mail::NewPassword::Plain(pw(PASSWORD)),
                quota: mail::Quota::Default,
                welcome: false,
            };
            root(&p, AnyOp::Mail(op)).unwrap();
        }
    }
    (p, dir)
}

fn add(p: &Test, name: &str, dir: &str, read_only: bool, digest: bool) -> Outcome {
    let (account, login) = ("bob".into(), format!("{name}@bob.example"));
    let password = mail::NewPassword::Plain(pw(PASSWORD));
    let op = disk::Op::Add { account, login, password, dir: dir.into(), read_only, private: false, digest };
    root(p, AnyOp::WebDisk(op))
}

fn with(p: &Test, user: &str, proof: Proof, service: DavService, op: AnyOp) -> Outcome {
    let ip = "192.0.2.7".parse().unwrap();
    p.handle(Request { auth: Auth::Dav { user: user.into(), proof, service, ip }, op }, false)
}

fn on_disk(p: &Test, user: &str, password: &str, act: Act) -> Outcome {
    with(p, user, Proof::Password(pw(password)), DavService::Disk, AnyOp::Dav { of: None, act })
}

fn look(path: &str) -> Act {
    Act::Look { path: path.into(), children: true }
}

fn why(answer: Outcome) -> Option<Why> {
    match answer.unwrap() {
        AnyReply::Files(FilesReply::Dav(Reply::Refused(why))) => Some(why),
        _ => None,
    }
}

#[test]
fn a_login_opens_its_folder_and_no_other_part_of_the_panel() {
    let (p, _d) = panel();
    add(&p, "disk", "public_html/shared", false, false).unwrap();
    add(&p, "reader", "public_html/shared", true, false).unwrap();
    let make = |path: &str| Act::MakeDir { path: path.into() };
    assert_eq!(why(on_disk(&p, "disk@bob.example", PASSWORD, make("new"))), None);
    let home = p.lock().system.files.0.home("bob", "/home/bob").root;
    assert!(home.join("public_html/shared/new").is_dir());
    assert_eq!(why(on_disk(&p, "reader@bob.example", PASSWORD, look("new"))), None);
    assert_eq!(why(on_disk(&p, "reader@bob.example", PASSWORD, make("newer"))), Some(Why::ReadOnly));
    assert_eq!(why(on_disk(&p, "disk@bob.example", PASSWORD, look("../.."))), Some(Why::Forbidden));
    assert_eq!(why(on_disk(&p, "bob", "bob-password", look("public_html/shared/new"))), None);
    for (user, password) in [
        ("disk@bob.example", "bob-password"),
        ("bob", PASSWORD),
        ("nobody@bob.example", PASSWORD),
        // A mailbox is no web disk.
        (FIRST, PASSWORD),
        ("root", ""),
        ("", ""),
    ] {
        p.lock().live = Default::default();
        assert!(on_disk(&p, user, password, look("")).is_err(), "{user}");
    }
    p.lock().live = Default::default();
    for op in crate::every::every_operation("bob", "bob.example") {
        let name = crate::every::name(&op);
        if !["Dav", "Calendars(Mine"].contains(&name.as_str()) {
            let answer = with(&p, "bob", Proof::Password(pw("bob-password")), DavService::Disk, op);
            assert!(matches!(answer, Err(Failure::AccessDenied)), "{name}: {answer:?}");
        }
    }
    // Neither can a mailbox say whose files it wants, nor anybody else choose a folder.
    let foreign = AnyOp::Dav { of: Some("bob".into()), act: look("") };
    assert!(with(&p, "disk@bob.example", Proof::Password(pw(PASSWORD)), DavService::Disk, foreign).is_err());
    let op =
        disk::Op::Dir { account: "bob".into(), login: "disk@bob.example".into(), dir: "../dora".into(), private: None };
    root(&p, AnyOp::WebDisk(op)).unwrap();
    let logins = root(&p, AnyOp::WebDisk(disk::Op::List { account: "bob".into() })).unwrap();
    assert!(format!("{logins:?}").contains("dir: \"dora\""), "a folder of bob's, not dora's: {logins:?}");

    let features = AnyOp::Features(panelkeel_proto::features::Op::SetOverrides {
        user: "bob".into(),
        settings: [("webdisk".to_owned(), Some(false))].into(),
    });
    root(&p, features).unwrap();
    assert!(on_disk(&p, "disk@bob.example", PASSWORD, look("")).is_err(), "without the feature");
}

#[test]
fn a_right_password_is_remembered_until_it_changes() {
    let (p, _d) = panel();
    add(&p, "disk", "shared", false, false).unwrap();
    let ask = |password: &str| on_disk(&p, "disk@bob.example", password, look("")).is_ok();
    assert!(ask(PASSWORD) && ask(PASSWORD));
    assert_eq!(p.lock().live.dav.good.len(), 1);
    let op = disk::Op::Password {
        account: "bob".into(),
        login: "disk@bob.example".into(),
        password: pw("another-long-password"),
        digest: None,
    };
    root(&p, AnyOp::WebDisk(op)).unwrap();
    assert!(!ask(PASSWORD) && ask("another-long-password"));
    for n in 0..6 {
        assert!(!ask(&format!("guess {n}")));
    }
    assert!(!ask("another-long-password"), "too many attempts, also for what is remembered");
}

#[test]
fn everybody_may_know_the_password_of_a_demo_account() {
    let (p, _d) = panel();
    add(&p, "disk", "shared", false, false).unwrap();
    let demo = |demo| {
        let op = panelkeel_proto::accounts::Op::SetDemo { account: "bob".into(), demo };
        root(&p, AnyOp::Accounts(op)).unwrap();
        let calendars = |user, password: &str| {
            let op = AnyOp::Dav { of: None, act: look("") };
            with(&p, user, Proof::Password(pw(password)), DavService::Calendars, op).is_ok()
        };
        let disk = |user, password| on_disk(&p, user, password, look("")).is_ok();
        [
            disk("bob", "bob-password"),
            disk("disk@bob.example", PASSWORD),
            calendars("bob", "bob-password"),
            calendars(FIRST, PASSWORD),
        ]
    };
    assert_eq!(demo(false), [true; 4]);
    assert_eq!(demo(true), [false; 4]);
}

#[test]
fn a_digest_is_good_for_its_login_and_its_password() {
    let (p, _d) = panel();
    add(&p, "old", "shared", false, true).unwrap();
    add(&p, "new", "shared", false, false).unwrap();
    let proof = |user: &str, password: &str| {
        let question = "nonce:00000001:theirs:auth:0123".to_owned();
        let answer = md5(&format!("{}:{question}", disk::digest(user, password).0));
        Proof::Digest { question, answer }
    };
    let look = || AnyOp::Dav { of: None, act: look("") };
    let ask = |user: &str, password: &str| with(&p, user, proof(user, password), DavService::Disk, look()).is_ok();
    assert!(ask("old@bob.example", PASSWORD));
    assert!(!ask("new@bob.example", PASSWORD), "nobody switched it on");
    assert!(!ask("old@bob.example", "wrong") && !ask("bob", "bob-password"));
    let own = |password: &str| {
        let (account, login) = ("bob".into(), "bob".into());
        root(&p, AnyOp::WebDisk(disk::Op::Digest { account, login, password: Some(pw(password)), on: true }))
    };
    assert!(own("wrong").is_err());
    own("bob-password").unwrap();
    assert!(ask("bob", "bob-password"));
    root(&p, AnyOp::SetPassword { user: "bob".into(), password: pw("another-long-password") }).unwrap();
    assert!(!ask("bob", "bob-password") && !ask("bob", "another-long-password"), "the digest was of the old one");
    let calendars = with(&p, FIRST, proof(FIRST, PASSWORD), DavService::Calendars, look());
    assert!(calendars.is_err());
}

#[test]
fn calendars_are_shared_only_as_their_owner_says() {
    let (p, _d) = panel();
    let ask = |user: &str, of: Option<&str>, act: Act| {
        let op = AnyOp::Dav { of: of.map(Into::into), act };
        with(&p, user, Proof::Password(pw(PASSWORD)), DavService::Calendars, op)
    };
    let names = |user: &str, of: &str| match ask(user, Some(of), Act::Collections).unwrap() {
        AnyReply::Files(FilesReply::Dav(Reply::Collections(all))) => {
            all.into_iter().map(|c| c.path).collect::<Vec<_>>()
        }
        other => panic!("{other:?}"),
    };
    let new = |path: &str| Act::Collection {
        path: path.into(),
        new: true,
        properties: Properties {
            kind: Kind::Calendar,
            name: "Work".into(),
            description: String::new(),
            color: String::new(),
            others: Default::default(),
        },
    };
    assert_eq!(names(FIRST, FIRST), ["addressbook", "calendar"]);
    assert_eq!(why(ask(FIRST, None, new("work"))), None);
    let home = p.lock().system.files.0.home("bob", "/home/bob").root;
    std::fs::write(home.join(format!(".caldav/{FIRST}/work/x.ics")), "x").unwrap();
    let read = |c: &str| Act::ReadAll { path: c.into(), names: None };
    let delete = |path: &str| Act::Delete { path: path.into(), when: Default::default() };
    // Not even that it exists.
    assert_eq!(why(ask(SECOND, Some(FIRST), read("work"))), Some(Why::Missing));
    assert_eq!(why(ask(SECOND, Some("ghost@bob.example"), read("work"))), Some(Why::Missing));
    assert!(names(SECOND, FIRST).is_empty());

    let share = |collection: Option<&str>, to: &str, read_only: bool, replace: bool| {
        let share = Share { from: FIRST.into(), collection: collection.map(Into::into), to: to.into(), read_only };
        root(&p, AnyOp::Calendars(CalendarOp::Share { account: "bob".into(), share, replace }))
    };
    assert!(share(Some("work"), "first@dora.example", true, false).is_err());
    assert!(share(Some("work"), SECOND, true, true).is_err(), "nothing to change yet");
    share(Some("work"), SECOND, true, false).unwrap();
    assert_eq!(names(SECOND, FIRST), ["work"]);
    assert_eq!(why(ask(SECOND, Some(FIRST), read("work"))), None);
    assert_eq!(why(ask(SECOND, Some(FIRST), read("calendar"))), Some(Why::Missing));
    assert_eq!(why(ask(SECOND, Some(FIRST), delete("work/x.ics"))), Some(Why::ReadOnly));
    share(Some("work"), SECOND, false, true).unwrap();
    assert_eq!(why(ask(SECOND, Some(FIRST), delete("work/x.ics"))), None);
    assert_eq!(why(ask(SECOND, Some(FIRST), delete("work"))), Some(Why::Forbidden), "the owner's");
    let away = Act::Move { from: "work/x.ics".into(), to: "calendar/x.ics".into(), overwrite: true };
    assert_eq!(why(ask(SECOND, Some(FIRST), away)), Some(Why::Missing));
    assert_eq!(why(ask("first@dora.example", Some(FIRST), read("work"))), Some(Why::Missing));

    // Nobody loses the first two, or sees our own files.
    for path in ["calendar", "addressbook", "", ".properties.json", "work/.properties.json", "a/b/c"] {
        assert_eq!(why(ask(FIRST, None, delete(path))), Some(Why::Forbidden), "{path}");
    }
    // A new calendar with the old name is not shared.
    assert_eq!(why(ask(FIRST, None, delete("work"))), None);
    assert_eq!(why(ask(FIRST, None, new("work"))), None);
    assert_eq!(why(ask(SECOND, Some(FIRST), read("work"))), Some(Why::Missing));

    root(&p, AnyOp::Calendars(CalendarOp::SetCommon { account: "bob".into(), on: true })).unwrap();
    let own = |act| {
        let op = AnyOp::Dav { of: None, act };
        with(&p, "bob", Proof::Password(pw("bob-password")), DavService::Calendars, op)
    };
    own(Act::Collections).unwrap();
    assert_eq!(names(SECOND, "bob"), ["addressbook"]);
    assert_eq!(why(ask(SECOND, Some("bob"), delete("addressbook/x"))), Some(Why::ReadOnly));
    share(None, SECOND, true, false).unwrap();
    let mine =
        with(&p, SECOND, Proof::Password(pw(PASSWORD)), DavService::Calendars, AnyOp::Calendars(CalendarOp::Mine));
    let Ok(AnyReply::Calendars(CalendarReply::Mine { shares, common: true, .. })) = mine else { panic!("{mine:?}") };
    assert_eq!(shares.len(), 1);
    root(&p, AnyOp::Mail(mail::Op::DeleteMailbox { account: "bob".into(), address: FIRST.into(), keep_files: true }))
        .unwrap();
    assert!(p.lock().store.state.calendars.clone().is_unshared("bob"));
}
