//! Two servers in one process. A thread plays the program between them, so the
//! answers of the other server can be made hostile.

use super::super::tests::{HASH, Server, furnished};
use super::*;
use panelkeel_proto::backup::{Action, AgentOp, Op as Backup, Place, Reply as Backups, Skip};
use panelkeel_proto::{Auth, Limits, Request, Secret, resellers as reseller};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::Mutex;

/// What the other server really answers: nothing is changed.
type Trick = dyn Fn(&str, Vec<u8>) -> Vec<u8> + Send + Sync;

/// Between the two servers, with what is done to the answers on the way.
struct Net {
    trick: Arc<Mutex<Arc<Trick>>>,
    /// Requests, with whether a login came with them.
    seen: Arc<Mutex<Vec<(String, bool)>>>,
}

fn ask(s: &Server, op: Op) -> Result<Reply, Failure> {
    match s.any(AnyOp::Transfer(op))? {
        AnyReply::Transfer(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

/// The addresses of the other server, without the web server and the functions in between.
fn answer(s: &Server, path: &str) -> Result<Vec<u8>, String> {
    let (at, query) = path.split_once('?').unwrap();
    let get = |name: &str| {
        let pair = query.split('&').find_map(|p| p.strip_prefix(&format!("{name}=")));
        pair.unwrap_or_default().to_owned()
    };
    let op = match at {
        "json-api/panelkeel_transfer_overview" => Op::Overview,
        "json-api/panelkeel_transfer_receipt" => Op::Sent { account: get("account"), id: get("id") },
        "json-api/panelkeel_transfer_readdress" => {
            let (from, to) = (get("from").parse().unwrap(), get("to").parse().unwrap());
            Op::Readdress { account: get("account"), from, to }
        }
        "transfer/archive" => {
            let op = AnyOp::Transfer(Op::Send { account: get("account"), id: get("id"), skip: Skip::default() });
            let (sent, file) = s.panel.handle_with_file(Request { auth: Auth::LocalRoot, op }, true);
            sent.map_err(|e| reason(&e))?;
            let panel = s.panel.clone();
            let sending = std::thread::spawn(move || panel.send_next());
            let mut text = Vec::new();
            file.unwrap().read_to_end(&mut text).unwrap();
            assert!(sending.join().unwrap());
            return Ok(text);
        }
        other => panic!("{other}"),
    };
    let answer = match ask(s, op) {
        Ok(Reply::Overview(o)) => json!({ "metadata": { "result": 1 }, "data": { "overview": o } }),
        Ok(Reply::Receipt(r)) => json!({ "metadata": { "result": 1 }, "data": { "receipt": r } }),
        Ok(Reply::Readdressed(z)) => json!({ "metadata": { "result": 1 }, "data": { "zones": z } }),
        Ok(other) => panic!("{other:?}"),
        Err(e) => json!({ "metadata": { "result": 0, "reason": reason(&e) } }),
    };
    Ok(answer.to_string().into_bytes())
}

/// Lets `new` reach `old`, whose certificate no authority knows.
fn connect(new: &Server, old: Arc<Server>) -> Net {
    let certificate = rcgen::generate_simple_self_signed(["old.example".to_owned()]).unwrap().cert.pem();
    let net = Net { trick: Arc::new(Mutex::new(Arc::new(|_, a| a))), seen: Default::default() };
    for _ in 0..2 {
        let (panel, old, trick, seen) = (new.panel.clone(), old.clone(), net.trick.clone(), net.seen.clone());
        let certificate = certificate.clone();
        std::thread::spawn(move || {
            loop {
                let ask = |op| {
                    let op = AnyOp::Backup(Backup::Agent(op));
                    panel.handle_transport(Request { auth: Auth::Transport, op })
                };
                let (Ok(AnyReply::Backup(Backups::Work(Some(w)))), file) = ask(AgentOp::Next) else { continue };
                let Place::Panel { login, fingerprint, .. } = &w.destination.place else { panic!() };
                let (mut problem, mut host_key) = (None, None);
                match &w.action {
                    Action::Identify => {
                        assert!(login.is_none());
                        seen.lock().unwrap().push(("identify".into(), false));
                        host_key = Some(certificate.clone());
                    }
                    Action::Get { path } => {
                        assert!(fingerprint.is_some());
                        seen.lock().unwrap().push((path.clone(), login.is_some()));
                        let good = matches!(login, Some(Login::Password(p)) if p.0 == "right");
                        let trick = trick.lock().unwrap().clone();
                        match answer(&old, path).map(|a| trick(path, a)) {
                            _ if !good => problem = Some("The requested URL returned error: 403".into()),
                            Ok(text) => {
                                if let Err(e) = file.unwrap().write_all(&text) {
                                    problem = Some(e.to_string());
                                }
                            }
                            Err(e) => problem = Some(e),
                        }
                    }
                    other => panic!("{other:?}"),
                }
                let _ = ask(AgentOp::Finished { id: w.id, problem, host_key });
            }
        });
    }
    // The first question tells the panel that the program runs.
    while new.panel.lock().carrier().is_err() {
        std::thread::sleep(Duration::from_millis(5));
    }
    net
}

fn new_session() -> New {
    New {
        kind: Kind::Server,
        host: "old.example".into(),
        port: 2087,
        user: "root".into(),
        login: Login::Password(Secret("right".into())),
        fingerprint: None,
        threads: 2,
        trusted: true,
        resellers: true,
        keep_incomplete: false,
    }
}

fn start_session(s: &Server, new: New) -> String {
    let Reply::Identity { trusted: false, fingerprint } =
        ask(s, Op::Identify { host: new.host.clone(), port: new.port }).unwrap()
    else {
        panic!()
    };
    let Reply::Id(id) = ask(s, Op::Create(Box::new(New { fingerprint: Some(fingerprint), ..new }))).unwrap() else {
        panic!()
    };
    id
}

fn account(user: &str) -> Account {
    Account { user: user.into(), local: user.into(), skip: Skip::default(), reseller: false, switch: false }
}

fn move_all(s: &Server, id: &str, items: Vec<What>) -> Session {
    for item in items {
        ask(s, Op::Enqueue { id: id.into(), item }).unwrap();
    }
    ask(s, Op::Start { id: id.into() }).unwrap();
    while s.panel.move_next() {}
    session(s, id)
}

fn session(s: &Server, id: &str) -> Session {
    let Reply::Sessions(mut all) = ask(s, Op::Sessions { id: Some(id.into()) }).unwrap() else { panic!() };
    all.pop().unwrap()
}

fn has(s: &Server, user: &str) -> bool {
    s.panel.lock().store.state.accounts.contains_key(user)
}

/// A second server, whose address is another one.
fn second() -> Server {
    let s = Server::new();
    s.panel.lock().store.update(|x| x.shared_ip = "198.51.100.7".into()).unwrap();
    s.panel.with_system(|x| x.domains.folders.extend(["bob", "robert"].map(|u| format!("/home/{u}/code"))));
    s
}

fn zone_text(s: &Server, zone: &str) -> String {
    s.panel.lock().store.state.dns.zones[zone].text.clone()
}

#[test]
fn an_account_moves_is_checked_and_can_go_back() {
    let (old, new) = (Arc::new(furnished()), second());
    let net = connect(&new, old.clone());
    let refused = ask(&new, Op::Create(Box::new(new_session()))).unwrap_err();
    assert!(reason(&refused).contains("SHA256:"), "{refused:?}");
    assert!(net.seen.lock().unwrap().iter().all(|(_, login)| !login), "the login stayed here");

    let id = start_session(&new, new_session());
    let Reply::Overview(there) = ask(&new, Op::Remote { id: id.clone() }).unwrap() else { panic!() };
    assert_eq!((there.accounts.len(), there.accounts[0].domain.as_str()), (1, "bob.example"));
    let before = old.panel.lock().store.state.clone();
    let done = move_all(&new, &id, vec![What::Account(account("bob"))]);
    let item = &done.items[0];
    assert_eq!((done.stage, item.step), (Stage::Completed, Step::Done), "{} {:#?}", item.problem, item.findings);
    assert!(item.bytes > 0 && item.uid.is_some());
    assert!(item.checked.len() == 3 && item.checked.iter().all(|c| c.ends_with("as they were.")), "{:?}", item.checked);
    assert_eq!(std::fs::read_to_string(new.home("bob").join("public_html/index.html")).unwrap(), "hello");
    new.panel.with_system(|s| assert_eq!(s.users["bob"].0, HASH));
    assert!(zone_text(&new, "bob.example").contains("198.51.100.7"));
    let after = old.panel.lock().store.state.clone();
    assert_eq!(serde_json::to_value(&before.accounts).unwrap(), serde_json::to_value(&after.accounts).unwrap());

    // Nothing secret is on the disk or in a log.
    let state = std::fs::read_to_string(new.dir.path().join("state/state.json")).unwrap();
    assert!(!state.contains("right"), "the login is not in the state");
    for item in [None, Some(0)] {
        let Reply::Log(text) = ask(&new, Op::Log { id: id.clone(), item }).unwrap() else { panic!() };
        assert!(text.contains("bob") && !text.contains("right") && !text.contains("$6$"), "{text}");
    }

    // The zones at the other server, there and back.
    let first = zone_text(&old, "bob.example");
    let switch = |back| ask(&new, Op::Switch { id: id.clone(), user: "bob".into(), back });
    assert!(switch(true).is_err());
    switch(false).unwrap();
    let changed = zone_text(&old, "bob.example");
    assert!(changed.contains("198.51.100.7") && !changed.contains("192.0.2.1"), "{changed}");
    assert!(switch(false).is_err());
    assert!(ask(&new, Op::Undo { id: id.clone(), user: "bob".into() }).is_err(), "visitors would find nothing");
    switch(true).unwrap();
    let records = |t: &str| crate::dns::copy::records("bob.example", t, &Default::default()).unwrap();
    assert_eq!(records(&first), records(&zone_text(&old, "bob.example")));

    ask(&new, Op::Undo { id: id.clone(), user: "bob".into() }).unwrap();
    assert!(!has(&new, "bob") && has(&old, "bob"));
    assert_eq!(session(&new, &id).items[0].step, Step::Undone);
    // An account of the same name that somebody made since is not this session's.
    new.create("bob");
    assert!(ask(&new, Op::Undo { id, user: "bob".into() }).is_err());
    assert!(has(&new, "bob"));
}

#[test]
fn another_name_and_an_untrusted_server() {
    let (old, new) = (Arc::new(furnished()), second());
    let _net = connect(&new, old);
    new.create("bob");
    new.any(AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    let more = |s: &mut crate::State| {
        let p = s.packages.entry("default".into()).or_default();
        (p.parked_domains, p.addon_domains) = (None, None);
    };
    new.panel.lock().store.update(more).unwrap();
    let id = start_session(&new, New { trusted: false, resellers: false, ..new_session() });
    let item = What::Account(Account { local: "robert".into(), ..account("bob") });
    let done = move_all(&new, &id, vec![item]);
    let i = &done.items[0];
    assert_eq!(i.step, Step::Done, "{} {:#?}", i.problem, i.findings);
    assert!(new.panel.lock().store.state.db.database("robert", "robert_shop").is_ok());
}

#[test]
fn packages_lists_and_resellers_come_first() {
    let (old, new) = (Server::new(), second());
    old.create("rita");
    old.create("carl");
    let run = |op| old.any(op).unwrap();
    let settings = [("mysql".to_owned(), false)].into();
    use panelkeel_proto::features as f;
    run(AnyOp::Features(f::Op::WriteList { name: "small".into(), settings, write: f::Write::New }));
    let limits = Limits { quota_mb: Some(77), feature_list: "small".into(), ..Limits::default() };
    run(AnyOp::AddPackage { name: "mini".into(), limits });
    run(AnyOp::Resellers(reseller::Op::Add { user: "rita".into(), own_itself: false }));
    let acls = ["all".to_owned(), "list-accts".to_owned()].into();
    run(AnyOp::Resellers(reseller::Op::SetPrivileges { user: "rita".into(), acls }));
    run(AnyOp::Resellers(reseller::Op::SetOwner { user: "carl".into(), owner: "rita".into() }));
    let old = Arc::new(old);
    let _net = connect(&new, old);
    let id = start_session(&new, new_session());
    let done = move_all(
        &new,
        &id,
        vec![
            What::Account(account("carl")),
            What::Account(Account { reseller: true, ..account("rita") }),
            What::Package { name: "mini".into() },
            What::Package { name: "default".into() },
            What::FeatureList { name: "small".into() },
        ],
    );
    assert!(done.items.iter().all(|i| i.step == Step::Done), "{:#?}", done.items);
    let p = new.panel.lock();
    let s = &p.store.state;
    assert_eq!((s.packages["mini"].quota_mb, s.packages["mini"].feature_list.as_str()), (Some(77), "small"));
    assert_eq!(s.accounts["carl"].owner, "rita");
    drop(p);
    let op = AnyOp::Resellers(reseller::Op::Read { user: Some("rita".into()) });
    let AnyReply::Resellers(reseller::Reply::Reseller(r)) = new.any(op).unwrap() else { panic!() };
    assert_eq!(r.acls, ["list-accts".to_owned()].into(), "never every privilege");
}

/// Changes what comes, tries to move the account, and expects that nothing of it stays.
fn fails(what: &str, trick: impl Fn(&str, Vec<u8>) -> Vec<u8> + Send + Sync + 'static) -> String {
    let (old, new) = (Arc::new(furnished()), second());
    let net = connect(&new, old.clone());
    let id = start_session(&new, new_session());
    ask(&new, Op::Enqueue { id: id.clone(), item: What::Account(account("bob")) }).unwrap();
    *net.trick.lock().unwrap() = Arc::new(trick);
    ask(&new, Op::Start { id: id.clone() }).unwrap();
    while new.panel.move_next() {}
    let done = session(&new, &id);
    assert_eq!((done.stage, done.items[0].step), (Stage::Failed, Step::Failed), "{what}: {:#?}", done.items[0]);
    assert!(!has(&new, "bob") && done.items[0].uid.is_none(), "{what}: it is gone here");
    assert!(has(&old, "bob"), "{what}: it is still there");
    let work = new.dir.path().join("backup/.work");
    assert!(!work.exists() || std::fs::read_dir(work).unwrap().next().is_none(), "{what}: nothing is left behind");
    done.items[0].problem.clone()
}

/// The archive with another record. Its receipt follows, as a hostile server would do it.
fn forged(change: impl Fn(&mut Value) + Send + Sync + 'static) -> impl Fn(&str, Vec<u8>) -> Vec<u8> + Send + Sync {
    use super::super::archive::{Reader, Writer, open};
    let sent: Mutex<(usize, String)> = Mutex::default();
    move |path, answer| {
        use sha2::{Digest, Sha256};
        if path.starts_with("transfer/archive") {
            let mut from = Reader::new(open(std::io::Cursor::new(answer)).unwrap());
            let mut to = Writer::new(Vec::new(), "");
            while let Some(e) = from.next_entry().unwrap() {
                if e.path.ends_with("panelkeel/account.json") {
                    let mut record: Value = serde_json::from_slice(&from.small(1 << 20).unwrap()).unwrap();
                    change(&mut record);
                    to.text(e.path.to_str().unwrap(), record.to_string().as_bytes()).unwrap();
                } else {
                    to.put(&e, &mut from).unwrap();
                }
            }
            let out = to.finish().unwrap();
            let mut hash = Sha256::new();
            hash.update(&out);
            *sent.lock().unwrap() = (out.len(), source::hex(hash));
            return out;
        }
        let mut answer: Value = serde_json::from_slice(&answer).unwrap();
        let (bytes, hash) = sent.lock().unwrap().clone();
        answer["data"]["receipt"]["bytes"] = bytes.into();
        answer["data"]["receipt"]["sha256"] = hash.into();
        answer.to_string().into_bytes()
    }
}

#[test]
fn a_broken_or_hostile_archive_leaves_nothing() {
    let cut = fails("cut", |path, a| if path.starts_with("transfer/") { a[..a.len() / 2].to_vec() } else { a });
    assert!(cut.contains("did not arrive"), "{cut}");
    fails("not an archive", |path, a| if path.starts_with("transfer/") { b"<html>".to_vec() } else { a });
    let why = fails("another answer", |path, a| if path.contains("receipt") { b"[]".to_vec() } else { a });
    assert!(why.contains("not that of this panel") || why.contains("refused"), "{why}");
    // Texts of the other server come as one short line.
    let why = fails("a long reason", |path, a| match path.contains("receipt") {
        true => json!({ "metadata": { "result": 0, "reason": format!("a\nb\u{1b}[2J{}", "x".repeat(9000)) } })
            .to_string()
            .into_bytes(),
        false => a,
    });
    assert!(why.len() < 600 && !why.contains(['\n', '\u{1b}']), "{why}");
    // What the restore refuses, so after the account was made.
    let why = fails("bad records", forged(|r| r["dns"]["bob.example"] = "rubbish".into()));
    assert!(why.contains("removed here"), "{why}");
    let why = fails("a bad password", forged(|r| r["password"] = "x:y\nroot:z".into()));
    assert!(why.contains("removed here"), "{why}");
    fails("another account", forged(|r| r["user"] = "root".into()));
    fails("another format", forged(|r| r["format"] = 99.into()));
}

#[test]
fn an_archive_of_another_account_is_refused() {
    let why = fails("not the one that was asked for", forged(|r| r["user"] = "eve".into()));
    assert!(why.contains("of the account “eve”"), "{why}");
}

#[test]
fn wrong_logins_and_a_restart() {
    let (old, new) = (Arc::new(furnished()), second());
    let _net = connect(&new, old);
    let Reply::Identity { fingerprint, .. } = ask(&new, Op::Identify { host: "old.example".into(), port: 1 }).unwrap()
    else {
        panic!()
    };
    let login = Login::Password(Secret("wrong".into()));
    let bad = New { login: login.clone(), fingerprint: Some(fingerprint), ..new_session() };
    let e = ask(&new, Op::Create(Box::new(bad))).unwrap_err();
    assert_eq!(reason(&e), "The other server refused the login.");
    let Reply::Sessions(all) = ask(&new, Op::Sessions { id: None }).unwrap() else { panic!() };
    assert!(all.is_empty());

    let id = start_session(&new, new_session());
    ask(&new, Op::Enqueue { id: id.clone(), item: What::Account(account("bob")) }).unwrap();
    ask(&new, Op::Start { id: id.clone() }).unwrap();
    // As if the service had been stopped while an account was coming, which it had made already.
    new.create("bob");
    let uid = new.panel.lock().store.state.accounts["bob"].uid;
    {
        let mut p = new.panel.lock();
        p.change_item(&id, 0, |i| (i.step, i.uid) = (Step::Restoring, Some(uid))).unwrap();
        p.backup.moves = Live::default();
    }
    new.panel.recover_transfers();
    assert!(!has(&new, "bob"), "half an account does not stay");
    let s = session(&new, &id);
    assert_eq!((s.stage, s.items[0].step, s.signed_in), (Stage::Failed, Step::Failed, false));
    let again = || ask(&new, Op::Enqueue { id: id.clone(), item: What::Account(account("bob")) });
    assert!(again().is_err(), "the other server is not known any more");
    assert!(ask(&new, Op::SignIn { id: id.clone(), login }).is_err());
    ask(&new, Op::SignIn { id: id.clone(), login: new_session().login }).unwrap();
    let done = move_all(&new, &id, vec![What::Account(account("bob"))]);
    assert_eq!((done.stage, done.items[1].step), (Stage::Failed, Step::Done), "the first try stays in the record");
}

#[test]
fn an_aborted_session_removes_what_is_not_complete() {
    let (old, new) = (Arc::new(furnished()), second());
    let net = connect(&new, old);
    let id = start_session(&new, new_session());
    ask(&new, Op::Enqueue { id: id.clone(), item: What::Account(account("bob")) }).unwrap();
    // Aborts while the archive is on its way.
    let (panel, now) = (new.panel.clone(), id.clone());
    *net.trick.lock().unwrap() = Arc::new(move |path, a| {
        if path.starts_with("transfer/") {
            let op = AnyOp::Transfer(Op::Abort { id: now.clone() });
            panel.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
        }
        a
    });
    ask(&new, Op::Start { id: id.clone() }).unwrap();
    while new.panel.move_next() {}
    let s = session(&new, &id);
    assert_eq!((s.stage, s.items[0].step), (Stage::Aborted, Step::Aborted));
    assert!(!has(&new, "bob"));
    assert!(ask(&new, Op::Start { id }).is_err());
}

#[test]
fn what_cannot_be_asked_for() {
    let (old, new) = (Arc::new(furnished()), second());
    let _net = connect(&new, old.clone());
    let id = start_session(&new, New { resellers: false, ..new_session() });
    let bad = |item| ask(&new, Op::Enqueue { id: id.clone(), item }).unwrap_err();
    bad(What::Account(account("nobody")));
    bad(What::Account(Account { local: "root".into(), ..account("bob") }));
    bad(What::Account(Account { local: "../x".into(), ..account("bob") }));
    bad(What::Account(Account { reseller: true, ..account("bob") }));
    bad(What::Package { name: "none".into() });
    new.create("bob");
    bad(What::Account(account("bob")));
    assert!(ask(&new, Op::Start { id: id.clone() }).is_err(), "there is nothing to move");
    for host in ["", "a b", "-x", "a/b", "a@b", "x:1"] {
        assert!(ask(&new, Op::Identify { host: host.into(), port: 1 }).is_err(), "{host}");
    }
    assert!(ask(&new, Op::Create(Box::new(New { user: "a:b".into(), ..new_session() }))).is_err());
    assert!(ask(&new, Op::Create(Box::new(New { trusted: false, ..new_session() }))).is_err());

    // An account sends itself and nobody else.
    let as_user = |op| old.panel.handle_local_user(Request { auth: Auth::LocalUser, op: AnyOp::Transfer(op) }, 1);
    assert!(as_user(Op::Overview).is_err());
    let bob = || Caller::account("bob", How::Local);
    old.create("eve");
    let send = |who, account: &str| {
        let op = Op::Send { account: account.into(), id: "abcdefgh1".into(), skip: Skip::default() };
        old.panel.run_transfer(who, AnyOp::Transfer(op)).map(|_| ())
    };
    assert!(send(bob(), "eve").is_err());
    send(bob(), "bob").unwrap();
    assert!(old.panel.run_transfer(bob(), AnyOp::Transfer(Op::Overview)).is_err());
}
