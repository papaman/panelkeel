use super::*;
use crate::every::{every_operation, name};
use crate::session::Fake;
use crate::{FakeSystem, Panel, store::Store};
use panelkeel_proto::session::{self as sign_in, Service as Door};
use panelkeel_proto::{Auth, DavService, Op as AnyOp, Outcome, Proof, Reply as AnyReply, Request, files::dav};
use std::net::IpAddr;

const HERE: &str = "192.0.2.10";
const PASSWORD: &str = "a-long-password";
const MEMBER: &str = "tina@bob.example";

type Test = Panel<FakeSystem>;

fn here() -> IpAddr {
    HERE.parse().unwrap()
}

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn people(p: &Test, op: Op) -> Result<Reply, Failure> {
    match root(p, AnyOp::People(op))? {
        AnyReply::People(reply) => Ok(reply),
        other => panic!("{other:?}"),
    }
}

fn a() -> String {
    "bob".into()
}

fn pw(text: &str) -> Secret {
    Secret(text.into())
}

fn change(roles: &[Role]) -> Change {
    Change {
        contact: Some("tina@elsewhere.example".into()),
        roles: Some(roles.iter().copied().collect()),
        password: Some(pw(PASSWORD)),
        ..Default::default()
    }
}

fn member_with(p: &Test, name: &str, change: Change) -> Result<Reply, Failure> {
    people(p, Op::AddMember { account: a(), name: name.into(), invite: false, change: Box::new(change) })
}

fn edit(p: &Test, change: Change) -> Result<Reply, Failure> {
    people(p, Op::ChangeMember { account: a(), name: "tina".into(), change: Box::new(change) })
}

/// Two accounts with something to steal.
fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let session = Fake { root_password: Some("root-password".into()) };
    let p = Panel::new(store, FakeSystem { session, ..Default::default() });
    for user in ["bob", "dora"] {
        root(&p, crate::every::create(user)).unwrap();
        let add = MailOp::AddMailbox {
            account: user.into(),
            address: format!("box@{user}.example"),
            password: NewPassword::Plain(pw(PASSWORD)),
            quota: Quota::Default,
            welcome: false,
        };
        root(&p, AnyOp::Mail(add)).unwrap();
        let add = disk_ops::Op::Add {
            account: user.into(),
            login: format!("disk@{user}.example"),
            password: NewPassword::Plain(pw(PASSWORD)),
            dir: "shared".into(),
            read_only: false,
            private: false,
            digest: false,
        };
        root(&p, AnyOp::WebDisk(add)).unwrap();
    }
    (p, dir)
}

fn password(user: &str, password: &str) -> Auth {
    Auth::Password { user: user.into(), password: password.into(), service: Door::Customer, ip: here() }
}

fn ask(p: &Test, auth: Auth, op: AnyOp) -> Outcome {
    p.handle(Request { auth, op }, false)
}

fn enter(p: &Test, user: &str, with: &str) -> Result<impl Fn() -> Auth + use<>, Failure> {
    match ask(p, password(user, with), AnyOp::Session(sign_in::Op::SignIn))? {
        AnyReply::Session(sign_in::Reply::Session { id, security_token, .. }) => Ok(move || Auth::Session {
            id: id.0.clone(),
            security_token: security_token.0.clone(),
            service: Door::Customer,
            ip: here(),
        }),
        other => panic!("{other:?}"),
    }
}

fn dav(p: &Test, user: &str, with: &str, service: DavService, op: AnyOp) -> Outcome {
    let auth = Auth::Dav { user: user.into(), proof: Proof::Password(pw(with)), service, ip: here() };
    ask(p, auth, op)
}

fn look() -> AnyOp {
    AnyOp::Dav { of: None, act: dav::Act::Look { path: String::new(), children: true } }
}

fn state(p: &Test) -> String {
    serde_json::to_string(&p.lock().store.state).unwrap()
}

/// The operations on `victim` that the member's roles do not stop.
fn reached(p: &Test, auth: &dyn Fn() -> Auth, victim: &str) -> BTreeSet<String> {
    let saved = p.lock().store.state.clone();
    let mut open = BTreeSet::new();
    for op in every_operation(victim, &format!("{victim}.example")) {
        if matches!(&op, AnyOp::Session(sign_in::Op::SignIn | sign_in::Op::SignOut)) {
            continue;
        }
        let name = name(&op);
        let before = state(p);
        let answer = ask(p, auth(), op);
        match &answer {
            Err(Failure::AccessDenied | Failure::MissingPrivilege(_)) => assert_eq!(state(p), before, "{name}"),
            Err(Failure::Rejected(why)) if why.contains("does not open this") => {
                assert_eq!(state(p), before, "{name}")
            }
            _ => drop(open.insert(name)),
        }
        p.lock().store.state = saved.clone();
    }
    open
}

#[test]
fn a_team_user_reaches_what_their_roles_open_and_nothing_else() {
    let sets: [&[Role]; 5] = [&[], &[Role::Database], &[Role::Email], &[Role::Web], &[Role::Admin]];
    std::thread::scope(|all| {
        for roles in sets {
            all.spawn(move || {
                let (p, _d) = panel();
                member_with(&p, "tina", change(roles)).unwrap();
                let tina = enter(&p, MEMBER, PASSWORD).unwrap();
                let open = reached(&p, &tina, "bob");
                let file = format!(
                    "{}/src/people/open/{}.txt",
                    env!("CARGO_MANIFEST_DIR"),
                    roles.first().map_or("none", |r| r.name())
                );
                let text = open.iter().map(|n| format!("{n}\n")).collect::<String>();
                if std::env::var_os("PANELKEEL_WRITE").is_some() {
                    std::fs::write(&file, &text).unwrap();
                }
                assert_eq!(text, std::fs::read_to_string(&file).unwrap(), "read the difference with care: {roles:?}");
                for name in reached(&p, &tina, "dora") {
                    assert!(open.contains(&name), "{roles:?} reaches {name} of somebody else");
                }
            });
        }
    });
}

fn no(answer: Outcome) -> bool {
    matches!(answer, Err(Failure::AccessDenied))
}

#[test]
fn a_member_signs_in_with_their_own_password_and_keeps_to_themselves() {
    let (p, _d) = panel();
    member_with(&p, "tina", change(&[Role::Admin])).unwrap();
    member_with(&p, "udo", change(&[Role::Admin])).unwrap();
    assert!(enter(&p, MEMBER, "bob-password").is_err());
    assert!(enter(&p, "tina", PASSWORD).is_err());
    assert!(enter(&p, "bob", PASSWORD).is_err());
    let door = |service| Auth::Password { user: MEMBER.into(), password: PASSWORD.into(), service, ip: here() };
    for service in [Door::Admin, Door::Mail] {
        assert!(no(ask(&p, door(service), AnyOp::Session(sign_in::Op::SignIn))), "{service:?}");
    }
    let (tina, bob) = (enter(&p, "Tina@Bob.example", PASSWORD).unwrap(), enter(&p, "bob", "bob-password").unwrap());
    let who = |auth: Auth| format!("{:?}", ask(&p, auth, AnyOp::People(Op::Me)));
    assert!(who(tina()).contains(MEMBER) && who(bob()).contains("Me(None)"));

    // Tokens: each member has their own, and the owner sees all.
    let token = |auth: Auth, name: &str| {
        let op = sign_in::Op::CreateToken { user: a(), name: name.into(), expires_at: None, read_only: false };
        match ask(&p, auth, AnyOp::Session(op)).unwrap() {
            AnyReply::Session(sign_in::Reply::Token { token, .. }) => token.0,
            other => panic!("{other:?}"),
        }
    };
    let (own, owners) = (token(tina(), "tinas"), token(bob(), "bobs"));
    let list = |auth: Auth| format!("{:?}", ask(&p, auth, AnyOp::Session(sign_in::Op::ListTokens { user: a() })));
    assert!(list(tina()).contains("tinas") && !list(tina()).contains("bobs"));
    assert!(list(bob()).contains("tinas") && list(bob()).contains("bobs"));
    let revoke = |auth: Auth, name: &str| {
        ask(&p, auth, AnyOp::Session(sign_in::Op::RevokeToken { user: a(), name: name.into() })).unwrap()
    };
    revoke(tina(), "bobs");
    assert!(list(bob()).contains("bobs"), "revoked somebody else's token");
    let with = |user: &str, token: &str| Auth::AccountToken { user: user.into(), token: token.into(), ip: here() };
    let team = || AnyOp::People(Op::Team { account: a() });
    assert!(ask(&p, with("bob", &owners), team()).is_ok());
    for user in ["bob", MEMBER] {
        assert!(who(with(user, &own)).contains(MEMBER), "a token is as good as its owner");
        assert!(ask(&p, with(user, &own), team()).is_err());
    }
    assert!(no(ask(&p, with("udo@bob.example", &own), AnyOp::People(Op::Me))));
    assert!(no(ask(&p, with(MEMBER, &owners), AnyOp::People(Op::Me))));

    // Their password is theirs, and nobody's session survives a new one.
    let new = |auth: Auth, old: &str| {
        let op = sign_in::Op::ChangePassword { user: a(), old: pw(old), new: pw("another-long-password") };
        ask(&p, auth, AnyOp::Session(op))
    };
    assert!(new(tina(), "bob-password").is_err());
    new(tina(), PASSWORD).unwrap();
    assert!(no(ask(&p, tina(), AnyOp::People(Op::Me))));
    assert!(ask(&p, bob(), AnyOp::People(Op::Me)).is_ok());
    assert!(enter(&p, MEMBER, PASSWORD).is_err() && enter(&p, MEMBER, "another-long-password").is_ok());
    assert!(enter(&p, "bob", "bob-password").is_ok());

    // Fewer roles count at once, also for a token. So does the end.
    edit(&p, Change { roles: Some([Role::Email].into()), ..Default::default() }).unwrap();
    let cron = || AnyOp::Cron(panelkeel_proto::cron::Op { account: a(), work: panelkeel_proto::cron::Work::List });
    assert!(ask(&p, with("bob", &own), cron()).is_err());
    people(&p, Op::RemoveMember { account: a(), name: "tina".into() }).unwrap();
    assert!(no(ask(&p, with("bob", &own), AnyOp::People(Op::Me))));
    assert!(!list(bob()).contains("tinas"));
}

#[test]
fn what_is_true_for_the_whole_account_is_true_for_members() {
    use panelkeel_proto::accounts;
    let (p, _d) = panel();
    member_with(&p, "tina", change(&[Role::Admin])).unwrap();
    let tina = enter(&p, MEMBER, PASSWORD).unwrap();
    let list = || AnyOp::Cron(panelkeel_proto::cron::Op { account: a(), work: panelkeel_proto::cron::Work::List });
    // The owner must choose a new password. That one is not hers.
    root(&p, AnyOp::Accounts(accounts::Op::SetMustChange { account: a(), must: true })).unwrap();
    assert!(ask(&p, enter(&p, "bob", "bob-password").unwrap()(), list()).is_err());
    ask(&p, tina(), list()).unwrap();
    let shown = ask(&p, tina(), AnyOp::Accounts(accounts::Op::BrandFor { account: a() })).unwrap();
    let AnyReply::AccountPart(accounts::Reply::Shown(shown)) = shown else { panic!("{shown:?}") };
    assert!(!shown.must_change);
    let op = sign_in::Op::ChangePassword { user: a(), old: pw(PASSWORD), new: pw("another-long-password") };
    ask(&p, tina(), AnyOp::Session(op)).unwrap();
    assert!(p.lock().store.state.account_part.must_change.contains("bob"));

    root(&p, AnyOp::Accounts(accounts::Op::SetDemo { account: a(), demo: true })).unwrap();
    let tina = enter(&p, MEMBER, "another-long-password").unwrap();
    ask(&p, tina(), list()).unwrap();
    let op = sign_in::Op::CreateToken { user: a(), name: "t".into(), expires_at: None, read_only: false };
    let answer = ask(&p, tina(), AnyOp::Session(op));
    assert!(matches!(&answer, Err(Failure::Rejected(why)) if why.contains("demo account")), "{answer:?}");
}

#[test]
fn a_suspended_or_expired_member_is_out_everywhere() {
    let (p, _d) = panel();
    let services = Services { email: Some(true), webdisk: Some(true), ftp: Some(true), ..Default::default() };
    member_with(&p, "tina", Change { services, ..change(&[Role::Email]) }).unwrap();
    let disk = || dav(&p, MEMBER, PASSWORD, DavService::Disk, look());
    let calendars = || dav(&p, MEMBER, PASSWORD, DavService::Calendars, look());
    assert!(disk().is_ok() && calendars().is_ok());
    let tina = enter(&p, MEMBER, PASSWORD).unwrap();
    let suspend = |reason: Option<&str>| {
        people(&p, Op::SuspendMember { account: a(), name: "tina".into(), reason: reason.map(Into::into) })
    };
    suspend(Some("holidays")).unwrap();
    assert!(no(ask(&p, tina(), AnyOp::People(Op::Me))));
    assert!(enter(&p, MEMBER, PASSWORD).is_err());
    assert!(no(disk()) && no(calendars()));
    assert!(is_blocked(&p.lock().store.state, MEMBER, Service::Ftp));
    let new = Change { password: Some(pw("another-long-password")), ..Default::default() };
    assert!(edit(&p, new).is_err(), "documented: no new password while suspended");
    suspend(None).unwrap();
    assert!(disk().is_ok() && calendars().is_ok() && enter(&p, MEMBER, PASSWORD).is_ok());

    assert!(edit(&p, Change { expires: Some(Expiry::At(now() - 1)), ..Default::default() }).is_err());
    edit(&p, Change { expires: Some(Expiry::At(now() + 100)), ..Default::default() }).unwrap();
    p.end_expired_users();
    assert!(enter(&p, MEMBER, PASSWORD).is_ok(), "not yet");
    p.lock()
        .save(|s| person_mut(s, "bob", MEMBER).unwrap().team.as_mut().unwrap().expires_at = Some(now() - 1))
        .unwrap();
    // Before anything notices the date.
    assert!(enter(&p, MEMBER, PASSWORD).is_err() && no(disk()));
    p.end_expired_users();
    assert!(no(calendars()));
    suspend(None).unwrap();
    assert!(disk().is_ok() && calendars().is_ok() && enter(&p, MEMBER, PASSWORD).is_ok());
}

#[test]
fn one_password_for_every_service_and_nothing_left_behind() {
    let (p, _d) = panel();
    let add = |login: &str, services: Services| {
        people(
            &p,
            Op::AddUser {
                account: a(),
                login: login.into(),
                password: pw(PASSWORD),
                real_name: "Ann".into(),
                alternate_email: String::new(),
                invite: false,
                welcome: false,
                services: Box::new(services),
            },
        )
    };
    let all = || Services { email: Some(true), ftp: Some(true), webdisk: Some(true), ..Default::default() };
    add("ann@bob.example", all()).unwrap();
    assert!(enter(&p, "ann@bob.example", PASSWORD).is_err(), "a subaccount does not open the panel");
    assert!(add("ann@bob.example", all()).is_err());
    // The mailbox belongs to somebody already, so nothing is made, not even the rest.
    let before = state(&p);
    assert!(add("box@bob.example", Services { webdisk: Some(true), ..all() }).is_err());
    assert_eq!(state(&p), before);
    for bad in ["ann@dora.example", "a b@bob.example", "@bob.example", "ann"] {
        assert!(add(bad, Services::default()).is_err(), "{bad}");
    }
    let edit = |password: Option<&str>, services: Services| {
        people(
            &p,
            Op::ChangeUser {
                account: a(),
                login: "ann@bob.example".into(),
                password: password.map(pw),
                real_name: None,
                alternate_email: None,
                services: Box::new(services),
            },
        )
    };
    edit(Some("another-long-password"), Services { webdisk_digest: Some(true), ..Default::default() }).unwrap();
    let hashes = |p: &Test| {
        let s = &p.lock().store.state;
        Service::ALL.map(|x| hash_of(s, "bob", "ann@bob.example", x).map(|h| h.0.clone()))
    };
    let [mail, ftp, disk] = hashes(&p);
    assert!(mail.is_some() && mail == ftp && ftp == disk);
    assert!(webdisk::stored(&p.lock().store.state, "bob", "ann@bob.example").unwrap().digest.is_some());

    // Logins of services on their own can join, and a deleted one does not come back by its name.
    let link = |login: &str, services: &[Service]| {
        people(&p, Op::Link { account: a(), login: login.into(), services: services.iter().copied().collect() })
    };
    assert!(link("box@bob.example", &[Service::Ftp]).is_err() && link("box@dora.example", &[Service::Email]).is_err());
    link("box@bob.example", &[Service::Email]).unwrap();
    let delete = disk_ops::Op::Delete { account: a(), login: "ann@bob.example".into(), destroy: false };
    root(&p, AnyOp::WebDisk(delete)).unwrap();
    let Reply::Users(users) = people(&p, Op::Users { account: a() }).unwrap() else { panic!() };
    let user = |login: &str| users.iter().find(|u| u.login == login).unwrap();
    assert!(user("ann@bob.example").linked.webdisk.is_none() && user("ann@bob.example").linked.ftp.is_some());
    assert!(user("box@bob.example").own.is_some() && user("disk@bob.example").own.is_none());
    assert!(user("disk@bob.example").free.webdisk.is_some());

    people(&p, Op::RemoveUser { account: a(), login: "ann@bob.example".into() }).unwrap();
    assert_eq!(hashes(&p), [None, None, None]);
    root(&p, AnyOp::RemoveAccount { user: a(), keep_dns: false }).unwrap();
    assert!(!state(&p).contains("bob.example"), "something is left of the account");
}

#[test]
fn links_work_once_and_only_for_their_user() {
    let (p, _d) = panel();
    let invite = |name: &str| {
        let change = Change { password: None, ..change(&[Role::Web]) };
        people(&p, Op::AddMember { account: a(), name: name.into(), invite: true, change: Box::new(change) })
    };
    assert!(matches!(invite("tina"), Ok(Reply::Done)));
    let code = |p: &Test| {
        let mail = p.lock().system.mail.sent.last().unwrap().clone();
        assert!(mail.contains("tina@elsewhere.example") && mail.contains(MEMBER), "{mail}");
        mail.split("&code=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned()
    };
    let first = code(&p);
    assert!(!state(&p).contains(&first), "the state file would open the account");
    let nobody = || Auth::Nobody { ip: here() };
    let go = |login: &str, code: &str, new: &str| {
        ask(&p, nobody(), AnyOp::People(Op::UseLink { login: login.into(), code: pw(code), password: pw(new) }))
    };
    assert!(enter(&p, MEMBER, "").is_err());
    assert!(go(MEMBER, "wrong", PASSWORD).is_err() && go("bob", &first, PASSWORD).is_err());
    assert!(go(MEMBER, &first, "x").is_err(), "a password that is too short");
    go(MEMBER, &first, PASSWORD).unwrap();
    assert!(enter(&p, MEMBER, PASSWORD).is_ok());
    assert!(go(MEMBER, &first, "another-long-password").is_err(), "twice");
    // Nobody without a link gets further than this.
    for op in every_operation("bob", "bob.example") {
        let name = name(&op);
        // The web disk asks which encryption to use before anybody signs in, the sign-in page has buttons, and the
        // web program asks how to sign in.
        let of_link = name.starts_with("People(") && name.contains("Link");
        let before = ["WebDisk(Encryption", "External(Buttons", "Settings(ForWeb"];
        if !of_link && !before.contains(&name.as_str()) {
            assert!(ask(&p, nobody(), op).is_err(), "{name}");
        }
    }
    // A link waits no longer than it says, and not for somebody who is suspended.
    people(&p, Op::SendLink { account: a(), login: MEMBER.into() }).unwrap();
    let second = code(&p);
    p.lock().save(|s| person_mut(s, "bob", MEMBER).unwrap().link.as_mut().unwrap().until = now() - 1).unwrap();
    assert!(go(MEMBER, &second, PASSWORD).is_err());
    p.lock().system.mail.host = None;
    assert!(matches!(invite("udo"), Ok(Reply::NotSent(_))));
}

#[test]
fn the_package_counts_members_with_a_role_and_programs_change_nobody() {
    let (p, _d) = panel();
    for n in 0..7 {
        member_with(&p, &format!("m{n}"), change(&[Role::Web])).unwrap();
    }
    assert!(member_with(&p, "tina", change(&[Role::Web])).is_err());
    member_with(&p, "tina", change(&[])).unwrap();
    assert!(edit(&p, Change { add_roles: [Role::Web].into(), ..Default::default() }).is_err());
    people(&p, Op::RemoveMember { account: a(), name: "m0".into() }).unwrap();
    edit(&p, Change { add_roles: [Role::Web].into(), ..Default::default() }).unwrap();
    assert!(edit(&p, Change { notes: Some("x".repeat(101)), ..Default::default() }).is_err());

    let uid = p.lock().account("bob").unwrap().uid;
    let local = |op| p.handle_local_user(Request { auth: Auth::LocalUser, op }, uid);
    local(AnyOp::People(Op::Team { account: a() })).unwrap();
    assert!(local(AnyOp::People(Op::RemoveMember { account: a(), name: "tina".into() })).is_err());
    let op = sign_in::Op::CreateToken { user: a(), name: "t".into(), expires_at: None, read_only: false };
    let Ok(AnyReply::Session(sign_in::Reply::Token { token, .. })) = local(AnyOp::Session(op)) else { panic!() };
    let auth = Auth::AccountToken { user: a(), token: token.0, ip: here() };
    let remove = AnyOp::People(Op::RemoveMember { account: a(), name: "tina".into() });
    assert!(ask(&p, auth, remove).is_err(), "nor with a token that a program made");
}

#[test]
fn the_history_names_who_did_it() {
    let (p, _d) = panel();
    member_with(&p, "tina", change(&[Role::Email])).unwrap();
    let tina = enter(&p, MEMBER, PASSWORD).unwrap();
    let begin = || {
        AnyOp::Hooks(panelkeel_proto::hooks::Op::Before(panelkeel_proto::hooks::Function {
            account: a(),
            module: "Email".into(),
            function: "list_pops".into(),
            args: Default::default(),
            older: false,
        }))
    };
    let history = || match people(&p, Op::History { account: a() }).unwrap() {
        Reply::History { on, events } => (on, events),
        other => panic!("{other:?}"),
    };
    ask(&p, tina(), begin()).unwrap();
    assert_eq!(history(), (false, vec![]), "documented: off at first");
    let on = panelkeel_proto::settings::Op::Set {
        module: panelkeel_proto::settings::Module::Main,
        key: "enable_api_log".into(),
        value: "1".into(),
    };
    root(&p, AnyOp::Settings(on)).unwrap();
    ask(&p, tina(), begin()).unwrap();
    let (true, events) = history() else { panic!() };
    assert_eq!((events.len(), events[0].login.as_str(), events[0].call.as_str()), (1, MEMBER, "Email::list_pops"));
}
