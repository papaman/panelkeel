use super::token::tests::Signer;
use super::*;
use crate::session::Fake;
use crate::{FakeSystem, store::Store};
use panelkeel_proto::mail::{NewPassword, Op as MailOp, Quota};
use panelkeel_proto::people::{Change as Person, Op as People, Role};
use panelkeel_proto::personal::Op as Personal;
use panelkeel_proto::protection::Op as Protection;
use panelkeel_proto::security::{Op as Security, Reply as Secured, TwoFactorOp};
use panelkeel_proto::session::{self as sessions, Service::*};
use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, resellers::Op as Reseller};
use serde_json::{Value, json};
use std::sync::Mutex;

type Test = Panel<FakeSystem>;
const ACME: &str = "https://id.example/acme";
const PASSWORD: &str = "a-long-password";

/// A provider that says whatever the test wants.
struct Acme {
    signer: Signer,
    /// What differs from an honest token. Null leaves a field out.
    change: Value,
    subject: &'static str,
    nonce: String,
    down: bool,
    page: Option<String>,
    /// The addresses that were asked, and what was sent.
    asked: Vec<(String, String)>,
}

fn answer(acme: &mut Acme, web: &Web) -> Result<(u16, Secret), String> {
    let form: Vec<_> = web.form.iter().flatten().map(|(n, v)| format!("{n}={}", v.0)).collect();
    acme.asked.push((web.url.clone(), form.join("&")));
    if acme.down {
        return Err("nothing answers there".into());
    }
    let good = |v: Value| Ok((200, Secret(v.to_string())));
    let at = |path: &str| format!("{ACME}/{path}");
    if web.url == at(".well-known/openid-configuration") {
        let usual = json!({ "issuer": ACME, "authorization_endpoint": at("authorize?tenant=1"),
            "token_endpoint": at("token"), "jwks_uri": at("keys") });
        return Ok((200, Secret(acme.page.clone().unwrap_or_else(|| usual.to_string()))));
    }
    if web.url == at("keys") {
        return Ok((200, Secret(acme.signer.keys())));
    }
    assert_eq!(web.url, at("token"));
    let (id, secret) = web.basic.as_ref().expect("the client's secret");
    if (id.as_str(), secret.0.as_str()) != ("panel", "client-secret") || !form.contains(&"code=good".to_owned()) {
        return Ok((400, Secret(json!({ "error": "invalid_grant" }).to_string())));
    }
    let mut claims = json!({ "iss": ACME, "sub": acme.subject, "aud": "panel", "exp": now() + 300, "iat": now(),
        "nonce": acme.nonce, "email": "ann@elsewhere.example" });
    claims.as_object_mut().unwrap().extend(acme.change.as_object().unwrap().clone());
    good(json!({ "id_token": acme.signer.sign(&claims), "access_token": "unused" }))
}

struct World {
    p: Test,
    acme: Arc<Mutex<Acme>>,
    _dir: tempfile::TempDir,
}

fn ip() -> IpAddr {
    "192.0.2.10".parse().unwrap()
}

fn text(t: &str) -> String {
    t.into()
}

/// The fields of the address that a browser is sent to.
fn field(address: &str, name: &str) -> String {
    let all = address.split_once('?').unwrap().1.split('&').filter_map(|p| p.split_once('='));
    all.into_iter().find(|(n, _)| *n == name).unwrap().1.to_owned()
}

impl World {
    /// Accounts `bob` and `dora`, a provider that is on everywhere, and nobody linked.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let session = Fake { root_password: Some("root-password".into()) };
        let p = Panel::new(store, FakeSystem { session, ..Default::default() });
        let acme = Acme {
            signer: Signer::new("a"),
            change: json!({}),
            subject: "42",
            nonce: String::new(),
            down: false,
            page: None,
            asked: vec![],
        };
        let acme = Arc::new(Mutex::new(acme));
        let theirs = acme.clone();
        p.with_system(|s| {
            let mut now = s.server.now.lock().unwrap();
            now.hostname = "Server.Example".into();
            now.web = Some(Box::new(move |web| answer(&mut theirs.lock().unwrap(), web)));
        });
        let w = Self { p, acme, _dir: dir };
        for user in ["bob", "dora"] {
            w.root(crate::every::create(user)).unwrap();
        }
        w.external(Op::Add { id: text("acme"), name: text("Acme"), issuer: ACME.into() }).unwrap();
        for service in SERVICES {
            let client = Client { id: text("panel"), secret: Secret("client-secret".into()) };
            w.external(Op::SetClient { provider: text("acme"), service, client }).unwrap();
            w.enable(service, true).unwrap();
        }
        w
    }

    fn root(&self, op: AnyOp) -> Outcome {
        self.p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn ask(&self, auth: Auth, op: AnyOp) -> Outcome {
        self.p.handle(Request { auth, op }, false)
    }

    fn external(&self, op: Op) -> Result<Reply, Failure> {
        match self.root(AnyOp::External(op))? {
            AnyReply::External(reply) => Ok(reply),
            other => panic!("{other:?}"),
        }
    }

    fn enable(&self, service: Service, on: bool) -> Result<Reply, Failure> {
        self.external(Op::Enable { provider: text("acme"), service, on })
    }

    fn link(&self, login: &str) {
        let (provider, subject, name) = (text("acme"), text("42"), text("Ann"));
        self.external(Op::Link { login: login.into(), provider, subject, name }).unwrap();
    }

    fn links(&self) -> Vec<Link> {
        let Reply::Links(all) = self.external(Op::Links).unwrap() else { panic!() };
        all
    }

    fn stranger(&self, op: Op) -> Result<Reply, Failure> {
        match self.ask(Auth::Nobody { ip: ip() }, AnyOp::External(op))? {
            AnyReply::External(reply) => Ok(reply),
            other => panic!("{other:?}"),
        }
    }

    /// Goes to the provider. Returns the browser's secret and the state.
    fn begin(&self, service: Service, connect: bool) -> (Secret, Secret) {
        let begin = Op::Begin { provider: text("acme"), service, host: text("server.example"), connect };
        let Reply::Begun { attempt, address } = self.stranger(begin).unwrap() else { panic!() };
        self.acme.lock().unwrap().nonce = field(&address, "nonce");
        (attempt, Secret(field(&address, "state")))
    }

    fn end(&self, service: Service, (attempt, state): &(Secret, Secret)) -> Result<Reply, Failure> {
        let (attempt, state, code) = (attempt.clone(), state.clone(), Secret("good".into()));
        self.stranger(Op::Finish { provider: text("acme"), service, attempt, state, code, issuer: None })
    }

    /// Comes back from the provider. Returns the browser's secret and who can sign in.
    fn come_back(&self, service: Service, connect: bool) -> (Secret, Vec<String>) {
        let began = self.begin(service, connect);
        match self.end(service, &began).unwrap() {
            Reply::Finished { logins, .. } => (began.0, logins),
            other => panic!("{other:?}"),
        }
    }

    fn sign_in(&self, auth: Auth) -> Result<sessions::Reply, Failure> {
        match self.ask(auth, AnyOp::Session(sessions::Op::SignIn))? {
            AnyReply::Session(reply) => Ok(reply),
            other => panic!("{other:?}"),
        }
    }

    fn enter(&self, service: Service, login: &str) -> Result<sessions::Reply, Failure> {
        let (attempt, _) = self.come_back(service, false);
        self.sign_in(proven(attempt, login, service))
    }

    fn by_password(&self, login: &str, password: &str, service: Service) -> Auth {
        let auth = Auth::Password { user: login.into(), password: password.into(), service, ip: ip() };
        session_of(self.sign_in(auth).unwrap(), service)
    }

    fn connect(&self, auth: Auth, attempt: Secret) -> Result<(), Failure> {
        self.ask(auth, AnyOp::External(Op::Connect { attempt })).map(|_| ())
    }
}

fn proven(attempt: Secret, login: &str, service: Service) -> Auth {
    Auth::External(Proven { attempt, login: login.into(), service, ip: ip() })
}

fn session_of(reply: sessions::Reply, service: Service) -> Auth {
    let sessions::Reply::Session { id, security_token, .. } = reply else { panic!("{reply:?}") };
    Auth::Session { id: id.0, security_token: security_token.0, service, ip: ip() }
}

fn denied<T: std::fmt::Debug>(answer: Result<T, Failure>) {
    assert!(matches!(answer, Err(Failure::AccessDenied)), "{answer:?}");
}

#[test]
fn a_linked_identity_signs_in() {
    let w = World::new();
    let (_, logins) = w.come_back(Customer, false);
    assert!(logins.is_empty(), "an identity that nobody linked opens nothing");
    w.link("bob");
    let auth = session_of(w.enter(Customer, "bob").unwrap(), Customer);
    let who = w.ask(auth, AnyOp::Session(sessions::Op::WhoAmI)).unwrap();
    assert!(format!("{who:?}").contains("bob"));
    let asked = w.acme.lock().unwrap().asked.clone();
    // Its configuration and keys once, and each code once.
    assert_eq!(asked.iter().filter(|(url, _)| url.ends_with("configuration")).count(), 1);
    assert_eq!(asked.iter().filter(|(url, _)| url.ends_with("keys")).count(), 1);
    let sent = &asked.iter().find(|(url, _)| url.ends_with("token")).unwrap().1;
    assert!(sent.contains("redirect_uri=https://server.example:2083/openid_connect_callback/acme"), "{sent}");
    assert!(sent.contains("code_verifier=") && !sent.contains("client-secret"));
}

#[test]
fn the_browser_goes_to_the_provider_with_everything_it_needs() {
    let w = World::new();
    let begin = |host: &str, connect| {
        w.stranger(Op::Begin { provider: text("acme"), service: Admin, host: host.into(), connect })
    };
    let Reply::Elsewhere(address) = begin("192.0.2.1", true).unwrap() else { panic!() };
    assert_eq!(address, "https://server.example:2087/openid_connect/acme?connect=1");
    let Reply::Begun { address, attempt } = begin("SERVER.example", false).unwrap() else { panic!() };
    assert!(address.starts_with(&format!("{ACME}/authorize?tenant=1&response_type=code&")), "{address}");
    assert_eq!(field(&address, "redirect_uri"), "https%3A%2F%2Fserver.example%3A2087%2Fopenid_connect_callback%2Facme");
    assert_eq!(field(&address, "code_challenge_method"), "S256");
    assert_eq!(field(&address, "scope"), "openid%20profile%20email");
    assert!(!address.contains(&attempt.0), "the browser's own secret goes to nobody");
    for id in ["google", "nobody", ""] {
        let begin = Op::Begin { provider: id.into(), service: Admin, host: text("server.example"), connect: false };
        assert!(matches!(w.stranger(begin), Err(Failure::Rejected(_))), "{id}");
    }
    w.enable(Admin, false).unwrap();
    assert!(begin("server.example", false).is_err());
}

#[test]
fn what_belongs_to_another_browser_or_sign_in_is_refused() {
    let w = World::new();
    w.link("bob");
    // The victim's browser gets the address of the attacker's own sign-in, or the other way around.
    let (mine, theirs) = (w.begin(Customer, false), w.begin(Customer, false));
    denied(w.end(Customer, &(mine.0.clone(), theirs.1.clone())));
    // That used it up.
    denied(w.end(Customer, &mine));
    denied(w.end(Customer, &(Secret("made-up".into()), theirs.1.clone())));
    // For another service.
    denied(w.end(Admin, &theirs));
    // The address with the code, twice.
    let began = w.begin(Customer, false);
    w.end(Customer, &began).unwrap();
    denied(w.end(Customer, &began));
    // The second time took away what the first gave.
    denied(w.sign_in(proven(began.0, "bob", Customer)));
    // Before the provider said anything.
    denied(w.sign_in(proven(w.begin(Customer, false).0, "bob", Customer)));
    // Somebody else's login, another service, and the same sign-in twice.
    let (attempt, _) = w.come_back(Customer, false);
    denied(w.sign_in(proven(attempt, "dora", Customer)));
    let (attempt, _) = w.come_back(Customer, false);
    denied(w.sign_in(proven(attempt, "bob", Mail)));
    let (attempt, _) = w.come_back(Customer, false);
    w.sign_in(proven(attempt.clone(), "bob", Customer)).unwrap();
    denied(w.sign_in(proven(attempt, "bob", Customer)));
    // It is good for nothing but a sign-in.
    let (attempt, _) = w.come_back(Customer, false);
    denied(w.ask(proven(attempt, "bob", Customer), AnyOp::Session(sessions::Op::WhoAmI)));
}

#[test]
fn a_provider_that_lies_or_fails_opens_nothing() {
    let w = World::new();
    w.link("bob");
    let refused = || {
        let answer = w.end(Customer, &w.begin(Customer, false));
        let Err(Failure::Rejected(why)) = answer else { panic!("{answer:?}") };
        assert!(why.contains("did not confirm"), "{why}");
    };
    for (name, value) in [("nonce", json!("another")), ("aud", json!("other")), ("iss", json!("https://evil.example"))]
    {
        w.acme.lock().unwrap().change = json!({ name: value });
        refused();
    }
    w.acme.lock().unwrap().change = json!({});
    let began = w.begin(Customer, false);
    let (attempt, state, code) = (began.0, began.1, Secret("good".into()));
    let issuer = Some(text("https://other.example"));
    let mixed = Op::Finish { provider: text("acme"), service: Customer, attempt, state, code, issuer };
    assert!(matches!(w.stranger(mixed), Err(Failure::Rejected(_))));
    // A new key is fetched, but not again and again.
    let keys = || w.acme.lock().unwrap().asked.iter().filter(|(url, _)| url.ends_with("keys")).count();
    w.acme.lock().unwrap().signer = Signer::new("b");
    refused();
    let before = keys();
    refused();
    assert_eq!(keys(), before);
    w.p.lock().live.external.known.get_mut("acme").unwrap().keys.as_mut().unwrap().0 -= KEYS_AGAIN;
    w.end(Customer, &w.begin(Customer, false)).unwrap();
    // Somebody signs with a key of the same name.
    w.acme.lock().unwrap().signer = Signer::new("b");
    refused();
}

#[test]
fn whatever_stops_a_password_stops_this_too() {
    let w = World::new();
    w.link("bob");
    w.link("root");
    let logins = |service| w.come_back(service, false).1;
    assert_eq!(logins(Customer), ["bob"]);
    // Bob is no reseller, and root is no customer.
    assert_eq!(logins(Admin), ["root"]);
    assert_eq!(logins(Mail), ["bob"]);
    let suspend = AnyOp::SuspendAccount { user: text("bob"), reason: text(""), lock: false, leave_ftp: false };
    let (attempt, _) = w.come_back(Customer, false);
    w.root(suspend).unwrap();
    assert!(logins(Customer).is_empty() && logins(Mail).is_empty());
    denied(w.sign_in(proven(attempt, "bob", Customer)));
    w.root(AnyOp::UnsuspendAccount { user: text("bob") }).unwrap();
    assert_eq!(logins(Customer), ["bob"]);
    // Root may sign in from some places only.
    let (attempt, _) = w.come_back(Admin, false);
    w.root(AnyOp::Protection(Protection::RestrictRoot { from: vec![text("198.51.100.0/24")] })).unwrap();
    assert!(logins(Admin).is_empty());
    denied(w.sign_in(proven(attempt, "root", Admin)));
    w.root(AnyOp::Protection(Protection::AllowRoot)).unwrap();
    // A provider that is off lets nobody finish what they began.
    let (attempt, _) = w.come_back(Customer, false);
    w.enable(Customer, false).unwrap();
    assert!(w.sign_in(proven(attempt, "bob", Customer)).is_err());
    assert_eq!(logins(Admin), ["root"]);
}

#[test]
fn the_second_factor_is_still_asked() {
    let w = World::new();
    w.link("bob");
    let two = |op| match w.root(AnyOp::Security(Security::TwoFactor(op))).unwrap() {
        AnyReply::Security(reply) => reply,
        other => panic!("{other:?}"),
    };
    let Secured::Generated { secret, .. } = two(TwoFactorOp::Generate { user: Some(text("bob")) }) else { panic!() };
    let code = |time| crate::security::twofactor::code_at(&secret.0, time);
    two(TwoFactorOp::Set { user: Some(text("bob")), secret: secret.clone(), code: code(now()) });
    let sessions::Reply::NeedsCode { ticket } = w.enter(Customer, "bob").unwrap() else { panic!() };
    let code = Auth::Code { ticket: ticket.0, code: code(now() + 30), service: Customer, ip: ip() };
    let auth = session_of(w.sign_in(code).unwrap(), Customer);
    // Nobody gave the password, so this session links nobody else.
    let (attempt, _) = w.come_back(Customer, true);
    denied(w.connect(auth, attempt));
}

#[test]
fn only_a_password_links_an_identity() {
    let w = World::new();
    let (account, password) = (text("bob"), Secret("bob-password".into()));
    let contacts = Personal::SetContacts { account, password, old: vec![], new: vec![text("me@bob.example")] };
    w.root(AnyOp::Personal(contacts)).unwrap();
    let old = w.by_password("bob", "bob-password", Customer);
    let (attempt, _) = w.come_back(Customer, true);
    // It may be a session that somebody left open.
    w.p.lock().live.external.attempts.values_mut().for_each(|a| a.proven.as_mut().unwrap().1 += 1);
    denied(w.connect(old, attempt));
    assert!(w.links().is_empty());
    let (attempt, _) = w.come_back(Customer, false);
    w.connect(w.by_password("bob", "bob-password", Customer), attempt.clone()).unwrap();
    let links = w.links();
    assert_eq!((links[0].login.as_str(), links[0].subject.as_str()), ("bob", "42"));
    assert_eq!(links[0].name, "ann@elsewhere.example");
    // Only once.
    assert!(w.connect(w.by_password("dora", "dora-password", Customer), attempt).is_err());
    let mut sent = vec![];
    w.p.with_system(|s| sent.clone_from(&s.server.now.lock().unwrap().messages));
    assert!(sent.iter().any(|(to, text)| to == "me@bob.example" && text.contains("Acme")), "{sent:?}");
    // A session that began with this identity adds no other one, or a borrowed browser would be enough.
    let mine = session_of(w.enter(Customer, "bob").unwrap(), Customer);
    w.acme.lock().unwrap().subject = "43";
    let (attempt, logins) = w.come_back(Customer, true);
    assert!(logins.is_empty());
    denied(w.connect(mine, attempt));
    // Neither does one that an operator opened, nor a password without a session.
    let address = sessions::Op::CreateAddress { user: text("bob"), service: Customer, security_token: None };
    let AnyReply::Session(sessions::Reply::Session { id, security_token, .. }) =
        w.root(AnyOp::Session(address)).unwrap()
    else {
        panic!()
    };
    let address = Auth::SignInAddress { id: id.0, security_token: security_token.0, service: Customer, ip: ip() };
    let operator = session_of(w.sign_in(address).unwrap(), Customer);
    denied(w.connect(operator, w.come_back(Customer, true).0));
    let password = Auth::Password { user: text("bob"), password: text("bob-password"), service: Customer, ip: ip() };
    denied(w.connect(password, w.come_back(Customer, true).0));
    // For another service than the one where the provider was asked.
    denied(w.connect(w.by_password("bob", "bob-password", Customer), w.come_back(Admin, true).0));
    assert_eq!(w.links().len(), 1);
}

#[test]
fn a_mailbox_and_a_team_user_of_one_name_are_two() {
    let w = World::new();
    let address = || text("tina@bob.example");
    let mailbox = || {
        let password = NewPassword::Plain(Secret(PASSWORD.into()));
        let (account, quota) = (text("bob"), Quota::Default);
        w.root(AnyOp::Mail(MailOp::AddMailbox { account, address: address(), password, quota, welcome: false }))
            .unwrap()
    };
    mailbox();
    let person = Person {
        contact: Some(text("tina@elsewhere.example")),
        roles: Some([Role::Email].into()),
        password: Some(Secret("team-password-1".into())),
        ..Default::default()
    };
    let add = People::AddMember { account: text("bob"), name: text("tina"), invite: false, change: Box::new(person) };
    w.root(AnyOp::People(add)).unwrap();
    let (attempt, _) = w.come_back(Mail, false);
    w.connect(w.by_password("tina@bob.example", PASSWORD, Mail), attempt).unwrap();
    assert!(w.come_back(Customer, false).1.is_empty(), "the mailbox opened the team user");
    assert_eq!(w.come_back(Mail, false).1, [address()]);
    let (attempt, _) = w.come_back(Customer, false);
    w.connect(w.by_password("tina@bob.example", "team-password-1", Customer), attempt).unwrap();
    assert_eq!(w.links().len(), 2);
    let session = w.by_password("tina@bob.example", "team-password-1", Customer);
    let own = || match w.ask(session.clone(), AnyOp::External(Op::Own { user: text("bob") })).unwrap() {
        AnyReply::External(Reply::Links(all)) => all.len(),
        other => panic!("{other:?}"),
    };
    assert_eq!(own(), 1);
    // Later ones with the same names are other people.
    w.root(AnyOp::Mail(MailOp::DeleteMailbox { account: text("bob"), address: address(), keep_files: false })).unwrap();
    mailbox();
    assert!(w.come_back(Mail, false).1.is_empty());
    assert_eq!(w.come_back(Customer, false).1, [address()]);
    w.root(AnyOp::People(People::RemoveMember { account: text("bob"), name: text("tina") })).unwrap();
    assert!(w.links().is_empty());
}

#[test]
fn links_end_with_the_account_and_the_provider() {
    let w = World::new();
    w.link("bob");
    w.link("dora");
    w.root(AnyOp::RemoveAccount { user: text("bob"), keep_dns: false }).unwrap();
    w.root(crate::every::create("bob")).unwrap();
    assert_eq!(w.come_back(Customer, false).1, ["dora"]);
    let (attempt, _) = w.come_back(Customer, false);
    w.external(Op::Remove { id: text("acme") }).unwrap();
    denied(w.sign_in(proven(attempt, "dora", Customer)));
    assert!(w.links().is_empty());
    // The one that comes with the panel is there again, without what was set.
    w.external(Op::Remove { id: text("google") }).unwrap();
    let Reply::Providers(all) = w.external(Op::Providers).unwrap() else { panic!() };
    assert_eq!(all.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["google"]);
}

#[test]
fn resellers_decide_about_their_customers_only() {
    let w = World::new();
    for (user, acl) in [("rita", "manage-oidc"), ("hans", "all")] {
        w.root(crate::every::create(user)).unwrap();
        w.root(AnyOp::Resellers(Reseller::Add { user: user.into(), own_itself: false })).unwrap();
        let acls = [acl.to_owned()].into();
        w.root(AnyOp::Resellers(Reseller::SetPrivileges { user: user.into(), acls })).unwrap();
    }
    w.root(AnyOp::Resellers(Reseller::SetOwner { user: text("bob"), owner: text("rita") })).unwrap();
    w.link("dora");
    let rita = w.by_password("rita", "rita-password", Admin);
    let ask = |op| w.ask(rita.clone(), AnyOp::External(op));
    let link = |login: &str| Op::Link {
        login: login.into(),
        provider: text("acme"),
        subject: text("7"),
        name: text("Rita's friend"),
    };
    ask(link("bob")).unwrap();
    for other in ["dora", "root", "hans", "nobody", "x@bob.example"] {
        assert!(ask(link(other)).is_err(), "{other}");
    }
    assert!(ask(Op::Unlink { login: text("dora"), provider: text("acme"), subject: text("42") }).is_err());
    let AnyReply::External(Reply::Links(all)) = ask(Op::Links).unwrap() else { panic!() };
    assert_eq!(all.iter().map(|l| l.login.as_str()).collect::<Vec<_>>(), ["bob"]);
    // What the server sends people to, and its secrets, are the administrator's.
    for op in [
        Op::Providers,
        Op::Check,
        Op::Remove { id: text("acme") },
        Op::Enable { provider: text("acme"), service: Customer, on: false },
        Op::Add { id: text("mine"), name: text("Mine"), issuer: text("https://mine.example") },
    ] {
        assert!(matches!(ask(op), Err(Failure::MissingPrivilege(_))));
    }
    // A customer sees and removes only their own.
    let bob = w.by_password("bob", "bob-password", Customer);
    let ask = |op| w.ask(bob.clone(), AnyOp::External(op));
    let gone = |user: &str, subject: &str| {
        ask(Op::RemoveOwn { user: user.into(), provider: text("acme"), subject: subject.into() })
    };
    assert!(gone("bob", "42").is_err() && gone("dora", "42").is_err());
    assert!(ask(Op::Links).is_err() && ask(link("bob")).is_err());
    gone("bob", "7").unwrap();
    assert_eq!(w.links().len(), 1);
}

#[test]
fn bad_settings_are_refused() {
    let w = World::new();
    let add = |id: &str, name: &str, issuer: &str| {
        w.external(Op::Add { id: id.into(), name: name.into(), issuer: issuer.into() })
    };
    for (id, name, issuer) in [
        ("A", "A", "https://a.example"),
        ("a/b", "A", "https://a.example"),
        ("..", "A", "https://a.example"),
        ("google", "A", "https://a.example"),
        ("a", "", "https://a.example"),
        ("a", "A\n", "https://a.example"),
        ("a", "A", "http://a.example"),
        ("a", "A", "https://"),
        ("a", "A", "https://a.example\"\nurl=x"),
        ("a", "A", "https://me@a.example"),
        ("a", "A", "https://a.example/?x"),
    ] {
        assert!(add(id, name, issuer).is_err(), "{id} {name} {issuer}");
    }
    add("b", "B", "https://b.example/.well-known/openid-configuration").unwrap();
    let on = Op::Enable { provider: text("b"), service: Mail, on: true };
    let Err(Failure::Rejected(why)) = w.external(on) else { panic!() };
    assert!(why.contains("client"), "{why}");
    let display = |display| w.external(Op::SetDisplay { provider: text("b"), service: Mail, display });
    let icon =
        |icon: &str, kind: &str| Change { icon: Some(icon.into()), icon_type: Some(kind.into()), ..Default::default() };
    for bad in [
        Change { color: Some(text("red;}")), ..Default::default() },
        Change { text_color: Some(text("12345")), ..Default::default() },
        Change { label: Some(text(" ")), ..Default::default() },
        icon("not base64!", "image/png"),
        icon("AAAA", "text/html"),
    ] {
        assert!(display(bad.clone()).is_err(), "{bad:?}");
    }
    display(Change { color: Some(text("#1A73E8")), ..icon("AAAA", "image/png") }).unwrap();
    let Reply::Providers(all) = w.external(Op::Providers).unwrap() else { panic!() };
    let b = &all.iter().find(|p| p.id == "b").unwrap().doors[2].button;
    assert_eq!((b.color.as_str(), b.label.as_str()), ("1a73e8", "Sign in with B"));
}

#[test]
fn providers_that_cannot_work_are_turned_off() {
    let w = World::new();
    let check = || {
        let Reply::Checked(all) = w.external(Op::Check).unwrap() else { panic!() };
        all
    };
    assert!(check().is_empty());
    w.acme.lock().unwrap().down = true;
    let all = check();
    assert_eq!((all[0].disabled.len(), all[0].left_on.len()), (0, 3));
    w.acme.lock().unwrap().down = false;
    let page = |issuer: &str, token: &str| {
        json!({ "issuer": issuer, "authorization_endpoint": format!("{ACME}/a"), "token_endpoint": token,
                "jwks_uri": format!("{ACME}/keys") })
        .to_string()
    };
    for bad in [text("<html>"), page("https://evil.example", "https://id.example/t"), page(ACME, "http://id.example/t")]
    {
        w.enable(Customer, true).unwrap();
        w.acme.lock().unwrap().page = Some(bad.clone());
        let all = check();
        assert!(all[0].disabled.contains(&Customer) && all[0].left_on.is_empty(), "{bad}: {all:?}");
        let Reply::Buttons(buttons) = w.stranger(Op::Buttons { service: Customer }).unwrap() else { panic!() };
        assert!(buttons.is_empty());
    }
    assert!(check().is_empty());
}

#[test]
fn strangers_cannot_fill_the_memory() {
    let w = World::new();
    let begin = || {
        w.stranger(Op::Begin {
            provider: text("acme"),
            service: Customer,
            host: text("server.example"),
            connect: false,
        })
    };
    for _ in 0..MOST_FROM_ONE {
        begin().unwrap();
    }
    assert!(matches!(begin(), Err(Failure::Rejected(_))));
    // Old ones go.
    w.p.lock().live.external.attempts.values_mut().for_each(|a| a.began -= PATIENCE);
    w.p.lock().live.external.begun.values_mut().for_each(|b| b.0 -= PATIENCE);
    begin().unwrap();
    assert_eq!(w.p.lock().live.external.attempts.len(), 1);
}
