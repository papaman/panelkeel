//! The owner of a mailbox against the other mailboxes of the account, the account itself, and other accounts.

use crate::every::{create, every_operation, name};
use crate::session::Fake;
use crate::{FakeSystem, Panel, now, store::Store};
use panelkeel_proto::lists::Op as Lists;
use panelkeel_proto::mail::{
    Action, Change, Filter, NewPassword, Op as Mail, Overview, Quota, Rule, SpamChange, Target,
};
use panelkeel_proto::mailbox::{Me, Notices, Op as Own, Reply as Answer};
use panelkeel_proto::session::{self, Op as Session, Service};
use panelkeel_proto::{Auth, Failure, Op, Outcome, Reply, Request, Secret, calendars, delivery, mail, protection};

const HERE: &str = "192.0.2.10";
const ANN: &str = "ann@alice.example";
/// The one that the list of every operation names.
const BOX: &str = "box@alice.example";

type Test = Panel<FakeSystem>;

fn root(p: &Test, op: Op) -> Reply {
    p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap()
}

fn ask(p: &Test, auth: Auth, op: Op) -> Outcome {
    p.handle(Request { auth, op }, false)
}

fn password(login: &str) -> Auth {
    let password = if login.contains('@') { format!("{login}-password") } else { "alice-password".into() };
    Auth::Password { user: login.into(), password, service: Service::Mail, ip: HERE.parse().unwrap() }
}

fn session_of(answer: Outcome) -> impl Fn() -> Auth {
    let Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) = answer else { panic!("{answer:?}") };
    move || Auth::Session {
        id: id.0.clone(),
        security_token: security_token.0.clone(),
        service: Service::Mail,
        ip: HERE.parse().unwrap(),
    }
}

fn enter(p: &Test, login: &str) -> impl Fn() -> Auth + use<> {
    session_of(ask(p, password(login), Op::Session(Session::SignIn)))
}

fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let session = Fake { root_password: Some("root-password".into()) };
    let p = Panel::new(store, FakeSystem { session, ..Default::default() });
    for user in ["alice", "bob"] {
        root(&p, create(user));
    }
    let bobs = format!("ann@{}", p.lock().store.state.accounts["bob"].domain);
    for (account, address) in [("alice", ANN), ("alice", BOX), ("bob", &*bobs)] {
        root(
            &p,
            Op::Mail(Mail::AddMailbox {
                account: account.into(),
                address: address.into(),
                password: NewPassword::Plain(Secret(format!("{address}-password"))),
                quota: Quota::Default,
                welcome: false,
            }),
        );
    }
    (p, dir)
}

fn alices(op: impl Fn(String) -> Mail) -> Op {
    Op::Mail(op("alice".into()))
}

fn overview(p: &Test, auth: Auth) -> Overview {
    match ask(p, auth, alices(|account| Mail::Overview { account })) {
        Ok(Reply::Mail(mail::Reply::Overview(o))) => *o,
        other => panic!("{other:?}"),
    }
}

fn me(p: &Test, auth: Auth) -> Me {
    match ask(p, auth, Op::Mailbox(Own::Me)) {
        Ok(Reply::Mailbox(Answer::Me(me))) => *me,
        other => panic!("{other:?}"),
    }
}

fn why(outcome: Outcome) -> String {
    match outcome {
        Err(Failure::Rejected(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn not_in_webmail(outcome: &Outcome) -> bool {
    matches!(outcome, Err(Failure::Rejected(why)) if why.starts_with("This is not possible in webmail."))
}

fn state(p: &Test) -> serde_json::Value {
    let mut all = serde_json::to_value(&p.lock().store.state).unwrap();
    // The caller's own.
    all["mail"]["accounts"]["alice"]["owners"][ANN].take();
    all
}

fn filter(action: Action) -> Filter {
    let rule = Rule { part: "$header_subject:".into(), operator: "contains".into(), value: "x".into(), and: false };
    Filter { name: "mine".into(), enabled: true, rules: vec![rule], actions: vec![action] }
}

fn store_filter(address: Option<&str>, action: Action) -> Op {
    alices(|account| Mail::StoreFilter {
        account,
        address: address.map(Into::into),
        replaces: None,
        filter: filter(action.clone()),
    })
}

/// The operations of the whole panel that a mailbox can use at all, by what they name. A new operation
/// must be added here by hand, after a look at what it tells and changes.
const OPEN: &[&str] = &[
    "Calendars(Users",
    "Delivery(Search",
    "External(Connect",
    "Features(OfAccount",
    "Hooks(Before",
    "Lists(AddMembers",
    "Lists(Change",
    "Lists(DecideMember",
    "Lists(DecidePost",
    "Lists(List",
    "Lists(Members",
    "Lists(Names",
    "Lists(RemoveMember",
    "Lists(SetMember",
    "Lists(Waiting",
    "Mail(Overview",
    "Mailbox(ChangePassword",
    "Mailbox(Me",
    "Mailbox(NewFactor",
    "Mailbox(OpenInbox",
    "Mailbox(RemoveFactor",
    "Mailbox(SetContacts",
    "Mailbox(SetFactor",
    "Privileges",
    "Protection(WaitingBoxes",
    "Security(Strength(Measure",
    "Security(Strength(Read",
    "ServerInfo",
    "Session(HasWebmail",
    "Session(Webmail",
    "Session(WhoAmI",
];

#[test]
fn a_mailbox_reaches_only_itself() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    for account in ["alice", "bob"] {
        let domain = p.lock().store.state.accounts[account].domain.clone();
        let mut open = std::collections::BTreeSet::new();
        let before = state(&p);
        for op in every_operation(account, &domain) {
            let (name, text) = (name(&op), format!("{op:?}"));
            // The third answers only for a question that was asked.
            if ["SignIn", "SignOut", "Hooks(After"].iter().any(|t| text.contains(t)) {
                continue;
            }
            let outcome = ask(&p, ann(), op);
            let over = matches!(outcome, Err(Failure::AccessDenied));
            assert!(!over || account == "bob", "{text} looks like the end of the session");
            if not_in_webmail(&outcome) {
                continue;
            }
            if let Ok(reply) = &outcome {
                let said = format!("{reply:?}");
                // It names those of the same domain, with whom a calendar can be shared.
                assert!(name == "Calendars(Users" || !said.contains(BOX) && !said.contains("bob"), "{text}: {said}");
            }
            open.insert(name);
        }
        let mut open: Vec<_> = open.into_iter().collect();
        open.sort();
        if account == "alice" {
            assert_eq!(open, OPEN);
        }
        assert_eq!(before, state(&p), "nothing changed but the own settings");
    }
}

#[test]
fn what_an_owner_manages() {
    let (p, _dir) = panel();
    let forward = |address: &str, to: Target| {
        let (address, to) = (address.to_owned(), vec![to]);
        alices(move |account| Mail::AddForwarders { account, address: address.clone(), to: to.clone() })
    };
    let away = || Target::Address("ann@far.example".into());
    root(&p, forward(BOX, Target::Address("secret@far.example".into())));
    root(&p, store_filter(Some(BOX), Action::Finish));
    root(&p, store_filter(None, Action::Finish));
    root(&p, alices(|account| Mail::SetDefault { account, domain: "alice.example".into(), to: away() }));
    let words = vec!["friend@far.example".into()];
    let preference = SpamChange::Preference { name: "whitelist_from".into(), values: words };
    root(&p, Op::Mail(Mail::SetSpam { account: "alice".into(), change: preference }));

    let ann = enter(&p, ANN);
    let good = |op: Op| ask(&p, ann(), op).unwrap();
    let bad = |op: Op| assert!(not_in_webmail(&ask(&p, ann(), op)));
    good(forward("Ann@Alice.example", away()));
    bad(forward(BOX, away()));
    bad(forward(ANN, Target::Pipe("/home/alice/x".into())));
    bad(forward(ANN, Target::Discard));
    bad(forward(ANN, Target::User("alice".into())));

    good(store_filter(Some(ANN), Action::Save("mail/alice.example/ann/.Work".into())));
    bad(store_filter(None, Action::Finish));
    bad(store_filter(Some(BOX), Action::Finish));
    bad(store_filter(Some(ANN), Action::Pipe("/home/alice/x".into())));
    bad(store_filter(Some(ANN), Action::Deliver("alice".into())));
    for elsewhere in
        ["mail/alice.example/box/.Work", "mail", "mail/alice.example/ann2", "mail/alice.example", "mail/.Work"]
    {
        let refused = why(ask(&p, ann(), store_filter(Some(ANN), Action::Save(elsewhere.into()))));
        assert_eq!(refused, "Choose a folder of this mailbox.", "{elsewhere}");
    }
    assert!(ask(&p, ann(), store_filter(Some(ANN), Action::Save("mail/alice.example/ann/../box".into()))).is_err());

    let spam = |address: Option<&str>| {
        let address = address.map(str::to_owned);
        alices(move |account| Mail::SetSpam {
            account,
            change: SpamChange::DeleteFrom { address: address.clone(), score: Some(80) },
        })
    };
    good(spam(Some(ANN)));
    bad(spam(Some(BOX)));
    bad(spam(None));
    let folders = |address: &str| {
        let address = address.to_owned();
        alices(move |account| Mail::ChangeMailbox {
            account,
            address: address.clone(),
            change: Change::AutoCreate(true),
        })
    };
    good(folders(ANN));
    bad(folders(BOX));
    bad(alices(|account| Mail::ChangeMailbox {
        account,
        address: ANN.into(),
        change: Change::Quota(Quota::Unlimited),
    }));
    // The password only with the old one.
    let new = || Secret("a-much-longer-password".into());
    bad(alices(|account| Mail::ChangeMailbox { account, address: ANN.into(), change: Change::Password(new()) }));

    let seen = overview(&p, ann());
    let text = format!("{seen:?}");
    for hidden in [BOX, "secret@far.example", "friend@far.example"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    assert_eq!(seen.mailboxes.len(), 1);
    assert!(seen.mailboxes[0].auto_create && seen.mailboxes[0].delete_spam_from == Some(80));
    assert_eq!(seen.forwarders, [(ANN.into(), "ann@far.example".into())]);
    assert_eq!((seen.filters.len(), seen.mailbox_filters.len()), (0, 1));
    assert_eq!(seen.domains.len(), 1);
    assert_eq!(seen.domains[0].default, "", "where unknown addresses go is the account's business");
    // The account sees all of it.
    assert_eq!(
        overview(
            &p,
            Auth::Password {
                user: "alice".into(),
                password: "alice-password".into(),
                service: Service::Customer,
                ip: HERE.parse().unwrap(),
            }
        )
        .mailboxes
        .len(),
        2
    );

    let facts = me(&p, ann());
    assert_eq!((&*facts.login, &*facts.address, &*facts.folder), (ANN, ANN, "mail/alice.example/ann"));
    assert!(facts.auto_create && !facts.open_inbox);
    good(Op::Mailbox(Own::OpenInbox(true)));
    assert!(me(&p, ann()).open_inbox);
}

#[test]
fn the_features_of_the_account_count() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    let answer = || alices(|account| Mail::DeleteForwarder { account, address: ANN.into(), to: "x@y.example".into() });
    assert_eq!(why(ask(&p, ann(), answer())), "This forwarder does not exist.");
    let write = panelkeel_proto::features::Write::Any;
    let settings = [("forwarders".to_owned(), false)].into();
    root(&p, Op::Features(panelkeel_proto::features::Op::WriteList { name: "default".into(), settings, write }));
    assert!(why(ask(&p, ann(), answer())).starts_with("The account does not have this feature"));
}

#[test]
fn the_main_mailbox_is_not_a_way_into_the_account() {
    let (p, _dir) = panel();
    let main = enter(&p, "alice");
    let facts = me(&p, main());
    assert_eq!((&*facts.login, &*facts.address, &*facts.folder), ("alice", "alice@alice.example", "mail"));
    assert!(overview(&p, main()).mailboxes.is_empty());
    for op in [
        store_filter(None, Action::Finish),
        store_filter(Some("alice"), Action::Finish),
        Op::Mail(Mail::SetSpam {
            account: "alice".into(),
            change: SpamChange::DeleteFrom { address: Some("alice".into()), score: Some(50) },
        }),
        Op::Mailbox(Own::ChangePassword {
            old: Secret("alice-password".into()),
            new: Secret("a-longer-one-99".into()),
        }),
        Op::Mailbox(Own::NewFactor),
        Op::Mailbox(Own::SetContacts {
            password: Secret("alice-password".into()),
            addresses: vec![],
            notices: Notices::default(),
        }),
        Op::Delivery(delivery::Op::Trace { account: Some("alice".into()), address: ANN.into() }),
        Op::Session(Session::Account { user: "alice".into() }),
    ] {
        assert!(not_in_webmail(&ask(&p, main(), op)));
    }
    let folders = |address: &str| {
        let address = address.to_owned();
        alices(move |account| Mail::Folders { account, address: address.clone() })
    };
    ask(&p, main(), folders("alice")).unwrap();
    assert!(not_in_webmail(&ask(&p, main(), folders(ANN))));
}

#[test]
fn password_and_contacts_need_the_password() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    let contacts = |password: &str, all: &[&str], sign_in: bool| {
        Op::Mailbox(Own::SetContacts {
            password: Secret(password.into()),
            addresses: all.iter().map(ToString::to_string).collect(),
            notices: Notices { sign_in, known_network: false },
        })
    };
    let right = format!("{ANN}-password");
    assert!(why(ask(&p, ann(), contacts("wrong", &["ann@far.example"], true))).contains("is not right"));
    assert!(why(ask(&p, ann(), contacts(&right, &[ANN], true))).contains("another address"));
    assert!(why(ask(&p, ann(), contacts(&right, &[], true))).contains("need a contact address"));
    assert!(ask(&p, ann(), contacts(&right, &["a@b.example", "c@d.example", "e@f.example"], true)).is_err());
    assert!(ask(&p, ann(), contacts(&right, &["a@b.example\nBcc: x@y.example"], true)).is_err());
    ask(&p, ann(), contacts(&right, &["ann@far.example"], true)).unwrap();
    let sent = || {
        let mut all = vec![];
        p.with_system(|s| all = std::mem::take(&mut s.server.now.lock().unwrap().messages));
        all.into_iter().map(|(to, text): (String, String)| (to, text)).collect::<Vec<_>>()
    };
    let first = sent();
    assert!(first.len() == 1 && first[0].0 == "ann@far.example" && first[0].1.contains("contact addresses"));
    let _ = enter(&p, ANN);
    assert!(sent().is_empty(), "the network is known");
    ask(&p, ann(), contacts(&right, &["new@far.example"], false)).unwrap();
    let told: Vec<_> = sent().into_iter().map(|(to, _)| to).collect();
    assert_eq!(told, ["ann@far.example", "new@far.example", "ann@far.example"], "also who had the messages before");
    ask(&p, ann(), contacts(&right, &["ann@far.example"], true)).unwrap();
    let facts = me(&p, ann());
    assert_eq!(facts.contacts, ["ann@far.example"]);
    assert!(facts.notices.sign_in);

    let change =
        |old: &str, new: &str| Op::Mailbox(Own::ChangePassword { old: Secret(old.into()), new: Secret(new.into()) });
    assert!(why(ask(&p, ann(), change("wrong", "a-much-longer-password"))).contains("is not right"));
    ask(&p, ann(), change(&right, "a-much-longer-password")).unwrap();
    assert!(matches!(ask(&p, ann(), Op::Mailbox(Own::Me)), Err(Failure::AccessDenied)), "every session ends");
    assert!(ask(&p, password(ANN), Op::Session(Session::SignIn)).is_err());
    // Nothing else changed.
    let _ = enter(&p, BOX);
}

#[test]
fn a_second_factor_of_a_mailbox() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    let Ok(Reply::Mailbox(Answer::Factor { secret, address })) = ask(&p, ann(), Op::Mailbox(Own::NewFactor)) else {
        panic!()
    };
    assert!(address.0.contains("ann@alice.example?secret="), "{}", address.0);
    let code = |ago: i64| crate::security::twofactor::code_at(&secret.0, now() + ago);
    let set = |password: &str, code: String| {
        Op::Mailbox(Own::SetFactor { password: Secret(password.into()), secret: Secret(secret.0.clone()), code })
    };
    let right = format!("{ANN}-password");
    assert!(ask(&p, ann(), set("wrong", code(0))).is_err());
    assert!(why(ask(&p, ann(), set(&right, "000".into()))).contains("code is not right"));
    ask(&p, ann(), set(&right, code(-30))).unwrap();
    assert!(me(&p, ann()).two_factor.is_some());
    assert!(ask(&p, ann(), set(&right, code(0))).is_err(), "not replaced by another one");

    // The password alone does nothing any more.
    let sign_in = || ask(&p, password(ANN), Op::Session(Session::SignIn));
    let Ok(Reply::Session(session::Reply::NeedsCode { ticket })) = sign_in() else { panic!() };
    assert!(why(ask(&p, password(ANN), Op::Mailbox(Own::Me))).contains("two-factor"));
    let with =
        |code: String, service| Auth::Code { ticket: ticket.0.clone(), code, service, ip: HERE.parse().unwrap() };
    assert!(ask(&p, with(code(-30), Service::Mail), Op::Session(Session::SignIn)).is_err(), "a code works once");
    let _ = session_of(ask(&p, with(code(0), Service::Mail), Op::Session(Session::SignIn)));
    // Others go on without.
    let _ = enter(&p, BOX);

    let remove = |code: String| Op::Mailbox(Own::RemoveFactor { code });
    assert!(ask(&p, ann(), remove("000000".into())).is_err());
    ask(&p, ann(), remove(code(30))).unwrap();
    let _ = enter(&p, ANN);

    // Whoever lost the app asks the account.
    p.lock().live.two_factor.forget_mailbox(ANN);
    ask(&p, ann(), set(&right, code(0))).unwrap();
    let alice = || Auth::Password {
        user: "alice".into(),
        password: "alice-password".into(),
        service: Service::Customer,
        ip: HERE.parse().unwrap(),
    };
    let Ok(Reply::Mailbox(Answer::Factors(all))) =
        ask(&p, alice(), Op::Mailbox(Own::Factors { account: "alice".into() }))
    else {
        panic!()
    };
    assert_eq!(all, [ANN]);
    assert!(ask(&p, alice(), Op::Mailbox(Own::Me)).is_err(), "an account is no mailbox");
    let forget = || Op::Mailbox(Own::ForgetFactor { account: "alice".into(), address: ANN.into() });
    assert!(not_in_webmail(&ask(&p, ann(), forget())));
    ask(&p, alice(), forget()).unwrap();
    let _ = enter(&p, ANN);
}

#[test]
fn a_new_mailbox_inherits_nothing() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    ask(&p, ann(), Op::Mailbox(Own::OpenInbox(true))).unwrap();
    root(&p, alices(|account| Mail::DeleteMailbox { account, address: ANN.into(), keep_files: true }));
    assert!(p.lock().store.state.mail.accounts["alice"].owners.is_empty());
    assert!(matches!(ask(&p, ann(), Op::Mailbox(Own::Me)), Err(Failure::AccessDenied)));
}

#[test]
fn only_lists_that_were_handed_over() {
    let (p, _dir) = panel();
    let news = || "news@alice.example".to_owned();
    let other = || "other@alice.example".to_owned();
    for list in [news(), other()] {
        root(&p, Op::Lists(Lists::Create { account: "alice".into(), list, settings: Default::default() }));
    }
    let delegate = |list: String, add: &[&str], remove: &[&str]| {
        let own = |all: &[&str]| all.iter().map(ToString::to_string).collect();
        Op::Lists(Lists::ChangeDelegates { account: "alice".into(), list, add: own(add), remove: own(remove) })
    };
    let ann = enter(&p, ANN);
    let waiting = |list: String| Op::Lists(Lists::Waiting { account: "alice".into(), list });
    let names = || match ask(&p, ann(), Op::Lists(Lists::Names { account: "alice".into() })) {
        Ok(Reply::Lists(panelkeel_proto::lists::Reply::Names(n))) => n,
        other => panic!("{other:?}"),
    };
    assert!(names().is_empty() && ask(&p, ann(), waiting(news())).is_err());
    assert!(not_in_webmail(&ask(&p, ann(), delegate(news(), &[ANN], &[]))));
    root(&p, delegate(news(), &[ANN, BOX], &[]));
    let bad = Request { auth: Auth::LocalRoot, op: delegate(news(), &["ann@bob.example"], &[]) };
    assert!(p.handle(bad, true).is_err());
    assert_eq!((names(), me(&p, ann()).lists), (vec![news()], vec![news()]));
    ask(&p, ann(), waiting(news())).unwrap();
    assert_eq!(why(ask(&p, ann(), waiting(other()))), "There is no mailing list “other@alice.example”.");
    let delete = Lists::Delete { account: "alice".into(), list: news() };
    assert!(not_in_webmail(&ask(&p, ann(), Op::Lists(delete))));
    root(&p, delegate(news(), &[], &[ANN]));
    assert!(names().is_empty() && ask(&p, ann(), waiting(news())).is_err());
}

#[test]
fn calendars_are_shared_within_the_domain() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    let share = |from: &str, to: &str| {
        let share = calendars::Share { from: from.into(), collection: None, to: to.into(), read_only: true };
        Op::Calendars(calendars::Op::Share { account: "alice".into(), share, replace: false })
    };
    ask(&p, ann(), share(ANN, BOX)).unwrap();
    assert!(not_in_webmail(&ask(&p, ann(), share(BOX, ANN))), "nobody helps themselves");
    assert!(not_in_webmail(&ask(&p, ann(), share(ANN, "alice"))));
    root(&p, share(BOX, "alice"));
    let Ok(Reply::Calendars(calendars::Reply::Users { users, shares, .. })) =
        ask(&p, ann(), Op::Calendars(calendars::Op::Users { account: "alice".into() }))
    else {
        panic!()
    };
    assert_eq!(users.iter().map(|u| &*u.login).collect::<Vec<_>>(), [ANN, BOX]);
    assert_eq!(shares.len(), 1);
}

#[test]
fn waiting_mail_is_the_owners() {
    let (p, _dir) = panel();
    let ann = enter(&p, ANN);
    let set = |address: &str| {
        Op::Protection(protection::Op::SetWaiting { account: "alice".into(), address: address.into(), on: true })
    };
    ask(&p, ann(), set(ANN)).unwrap();
    assert!(not_in_webmail(&ask(&p, ann(), set(BOX))));
    let boxes = Op::Protection(protection::Op::WaitingBoxes { account: "alice".into() });
    let Ok(Reply::Protection(protection::Reply::WaitingBoxes(all))) = ask(&p, ann(), boxes) else { panic!() };
    assert_eq!(all, [(ANN.to_owned(), true)]);
}
