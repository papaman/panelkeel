//! An account with a bit of everything gets new names, also if the power goes off at any step.

use super::*;
use crate::store::Store;
use panelkeel_proto::mail::{NewPassword, Quota, Responder, Target};
use panelkeel_proto::{
    Auth, Outcome, Reply as AnyReply, Request, Secret, db as dbs, dns as dnss, domains as doms, ftp as ftps,
    mail as mails, pg as pgs, resellers as proto,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

type Test = Panel<FakeSystem>;

fn root(p: &Test, op: AnyOp) -> Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

fn secret() -> Secret {
    Secret("a-long-password".into())
}

fn account(p: &Test, user: &str, owner: &str, reseller: bool) {
    let op = proto::Op::CreateAccount {
        user: user.into(),
        domain: format!("{user}.example"),
        password: Some(secret()),
        contact_email: format!("me@{user}.example"),
        package: "default".into(),
        owner: Some(owner.into()),
        reseller,
        feature_list: None,
        more: Box::default(),
    };
    root(p, AnyOp::Resellers(op)).unwrap();
}

const FAR: &str = "192.0.2.50";

/// A second database server, which is in use after this.
fn use_far(p: &Test) {
    let seen = db::Seen { version: "11.8.2".into(), seen_as: "192.0.2.1".into(), problems: vec![] };
    p.lock().system.db.far.servers.lock().unwrap().insert(FAR.into(), (secret().0, seen));
    let server =
        dbs::Server { host: FAR.into(), port: 3306, user: "admin".into(), password: secret(), note: String::new() };
    root(p, AnyOp::Db(dbs::Op::AddServer { name: "far".into(), server })).unwrap();
    root(p, AnyOp::Db(dbs::Op::UseServer { name: "far".into() })).unwrap();
}

/// "bob" has everything, "rita" is a reseller, and "dora" is somebody else.
fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    account(&p, "bob", "root", false);
    account(&p, "rita", "root", true);
    account(&p, "dora", "root", false);
    p.lock().store.update(|s| s.accounts.get_mut("bob").unwrap().limits.addon_domains = None).unwrap();
    let bob = || "bob".to_owned();
    let new = || NewPassword::Plain(secret());
    let addon = doms::Op::AddAddon {
        account: bob(),
        domain: "addon.example".into(),
        subdomain: "addon.bob.example".into(),
        docroot: None,
    };
    let sub = |name: &str| doms::Op::AddSubdomain {
        account: Some(bob()),
        name: name.into(),
        parent: None,
        docroot: None,
        canonical: false,
    };
    let redirect = doms::Redirect {
        domain: "bob.example".into(),
        www: doms::Www::Both,
        path: "/old".into(),
        target: "https://bob.example/new".into(),
        wildcard: false,
        permanent: false,
    };
    for op in
        [addon, sub("*.bob.example"), sub("shop.addon.example"), doms::Op::AddRedirect { account: bob(), redirect }]
    {
        root(&p, AnyOp::Domains(op)).unwrap();
    }
    let mailbox = |address: &str| mails::Op::AddMailbox {
        account: bob(),
        address: address.into(),
        password: new(),
        quota: Quota::Default,
        welcome: false,
    };
    let forward = mails::Op::AddForwarders {
        account: bob(),
        address: "sales@bob.example".into(),
        to: vec![Target::Address("info@bob.example".into()), Target::User(bob())],
    };
    let reply = Responder {
        from: "Bob".into(),
        subject: "Away".into(),
        body: "Later.".into(),
        html: false,
        interval: 8,
        start: 0,
        stop: 0,
    };
    let responder =
        mails::Op::SetResponder { account: bob(), address: "info@bob.example".into(), responder: Some(reply) };
    for op in [mailbox("info@bob.example"), mailbox("x@addon.example"), forward, responder] {
        root(&p, AnyOp::Mail(op)).unwrap();
    }
    for login in ["web@bob.example", "web@addon.example"] {
        let op = ftps::Op::Add {
            account: bob(),
            login: login.into(),
            password: new(),
            dir: "public_html".into(),
            quota_mb: 0,
        };
        root(&p, AnyOp::Ftp(op)).unwrap();
    }
    let name = |n: &str| format!("bob_{n}");
    for op in [
        dbs::Op::CreateDatabase { account: bob(), name: name("shop"), prefix_size: 16 },
        dbs::Op::CreateDatabase { account: bob(), name: name("blog"), prefix_size: 16 },
        dbs::Op::CreateUser { account: bob(), name: name("shop"), password: secret(), prefix_size: 16 },
        dbs::Op::SetPrivileges {
            account: bob(),
            database: name("shop"),
            user: name("shop"),
            privileges: vec!["SELECT".into()],
        },
    ] {
        root(&p, AnyOp::Db(op)).unwrap();
    }
    use_far(&p);
    for op in [
        dbs::Op::CreateDatabase { account: bob(), name: name("far"), prefix_size: 16 },
        dbs::Op::CreateUser { account: bob(), name: name("far"), password: secret(), prefix_size: 16 },
        dbs::Op::SetPrivileges {
            account: bob(),
            database: name("far"),
            user: name("far"),
            privileges: vec!["SELECT".into()],
        },
        dbs::Op::AddHost { account: bob(), host: "203.0.113.9".into() },
        dbs::Op::UseServer { name: "localhost".into() },
    ] {
        root(&p, AnyOp::Db(op)).unwrap();
    }
    for op in [
        pgs::Op::CreateDatabase { account: bob(), name: name("pg") },
        pgs::Op::CreateUser { account: bob(), name: name("pg"), password: secret() },
    ] {
        root(&p, AnyOp::Pg(op)).unwrap();
    }
    {
        let mut p = p.lock();
        p.system.cron.0.insert("bob".into(), "0 5 * * * true\n".into());
        // What other parts keep, without the work that makes it.
        let person = |contact: &str, team: Value| {
            serde_json::json!({
                "real_name": "", "alternate_email": contact, "guid": "g", "created_at": 1, "hash": "h",
                "has_password": true, "link": null, "linked": ["email"], "team": team,
            })
        };
        let mut all = serde_json::to_value(&p.store.state).unwrap();
        for (part, path, value) in [
            ("security", "waf.off", serde_json::json!({"bob": ["bob.example"]})),
            ("security", "full_shells", serde_json::json!(["bob"])),
            ("security", "blocked", serde_json::json!({"bob": ["203.0.113.0/24"]})),
            ("security", "two_factor.issuer", serde_json::json!({"bob": "Bob"})),
            ("account_part", "demos", serde_json::json!(["dora"])),
            ("account_part", "must_change", serde_json::json!(["bob"])),
            ("backup", "off", serde_json::json!(["bob"])),
            ("stats", "over_limit", serde_json::json!(["dora"])),
            ("stats", "forgiven", serde_json::json!({"bob": "2026-12"})),
            (
                "people",
                "accounts",
                serde_json::json!({"bob": {"users": {
                "eve@bob.example": person("info@bob.example", serde_json::json!({
                    "second_contact": "", "roles": ["web"], "notes": "", "locale": "", "expires_at": null,
                    "expire_reason": "", "suspended_at": null, "suspend_reason": "", "last_sign_in": null,
                })),
                "x@addon.example": person("", Value::Null),
            }, "dismissed": {"info@bob.example": ["ftp"]}}}),
            ),
            (
                "security",
                "two_factor.users",
                serde_json::json!({
                    "bob": {"secret": "s", "since": 1}, "eve@bob.example": {"secret": "t", "since": 2}
                }),
            ),
            (
                "session",
                "tokens",
                serde_json::json!({"bob": {"a.example": {
                    "hash": "h", "created_at": 1, "expires_at": null, "read_only": false, "member": "eve@bob.example"
                }}}),
            ),
            (
                "webdisk",
                "accounts",
                serde_json::json!({"bob": {
                    "disk@bob.example": {"hash": "h", "dir": "bob.example", "read_only": false, "private": true, "digest": "d"},
                    "disk@addon.example": {"hash": "h", "dir": "x", "read_only": true, "private": true, "digest": "e"},
                }}),
            ),
            ("webdisk", "own", serde_json::json!({"bob": {"digest": "f", "stamp": "g"}})),
            (
                "calendars",
                "accounts",
                serde_json::json!({"bob": {"common": true, "shares": [
                    {"from": "bob", "collection": "calendar", "to": "info@bob.example", "read_only": true},
                    {"from": "info@bob.example", "collection": null, "to": "x@addon.example", "read_only": false},
                ]}}),
            ),
            ("protection", "greylist.off", serde_json::json!({"bob": ["bob.example", "addon.example"]})),
            ("protection", "viruses.own", serde_json::json!({"bob": ["mail"]})),
            ("protection", "hardening.compiler_users", serde_json::json!(["bob", "dora"])),
            ("mail", "redirects", serde_json::json!({"bob.example": "mx.far.example"})),
            ("mail", "domains_since", serde_json::json!({"bob.example": 1000, "addon.example": 1000})),
            (
                "dns",
                "dynamic",
                serde_json::json!([
                    {"id": "i", "account": "bob", "domain": "home.bob.example", "description": "bob.example", "created": 1},
                    {"id": "j", "account": "bob", "domain": "home.addon.example", "description": "", "created": 1},
                    {"id": "k", "account": "dora", "domain": "home.dora.example", "description": "", "created": 1},
                ]),
            ),
        ] {
            let place = path.split('.').fold(&mut all[part], |v, k| &mut v[k]);
            *place = value;
        }
        let state = serde_json::from_value(all).unwrap();
        p.store.update(|s| *s = state).unwrap();
        let folder = p.store.folder().join("statistics");
        std::fs::create_dir_all(&folder).unwrap();
        let counts = serde_json::json!({
            "counted": {"bob.example": {"inode": 1, "offset": 5}, "addon.bob.example-ssl_log": {"inode": 2, "offset": 6}}
        });
        std::fs::write(folder.join("bob.json"), counts.to_string()).unwrap();
        let folder = p.store.folder().join("team");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("bob.log"), "history").unwrap();
    }
    (p, dir)
}

fn rename(user: Option<&str>, domain: Option<&str>) -> AnyOp {
    let (user, domain) = (user.map(str::to_owned), domain.map(str::to_owned));
    AnyOp::Accounts(Op::Rename { account: "bob".into(), user, domain, databases: true })
}

fn rename_addon(new: &str) -> AnyOp {
    AnyOp::Domains(doms::Op::Rename { account: "bob".into(), domain: "addon.example".into(), new: new.into() })
}

/// State and system, without what is new each time.
fn picture(p: &Test) -> Value {
    let p = p.lock();
    let mut state = serde_json::to_value(&p.store.state).unwrap();
    for s in state["ssl"]["accounts"].as_object_mut().unwrap().values_mut() {
        *s = s["sites"].as_object().unwrap().keys().cloned().collect();
    }
    fn same_each_time(v: &mut Value) {
        const RANDOM: &[&str] =
            &["last_change", "hash", "key", "role", "created_at", "verify_secret", "keys_made", "text", "last_uid"];
        match v {
            Value::Object(all) => {
                all.retain(|k, _| !RANDOM.contains(&k.as_str()));
                all.values_mut().for_each(same_each_time);
            }
            Value::Array(all) => all.iter_mut().for_each(same_each_time),
            _ => {}
        }
    }
    // Names of records, without their values.
    for z in state["dns"]["zones"].as_object_mut().unwrap().values_mut() {
        let lines: Vec<String> = z["text"].as_str().unwrap().lines().map(str::to_owned).collect();
        z["names"] = lines.iter().filter_map(|l| l.split_whitespace().next()).filter(|n| n.ends_with('.')).collect();
    }
    same_each_time(&mut state);
    // What the test wrote stays apart from “now”.
    for path in ["/mail/domains_since", "/account_part/named"] {
        for t in state.pointer_mut(path).unwrap().as_object_mut().unwrap().values_mut() {
            *t = (t.as_i64() == Some(1000)).into();
        }
    }
    let s = &p.system;
    let files = |user: &str| std::fs::read_to_string(p.store.folder().join(format!("statistics/{user}.json"))).ok();
    let history = ["bob", "robert"].map(|u| p.store.folder().join(format!("team/{u}.log")).exists());
    serde_json::json!({
        "state": state,
        "users": s.users.iter().map(|(n, u)| (n.clone(), u.2)).collect::<BTreeMap<_, _>>(),
        "sites": s.sites.iter().map(|(n, s)| (n.clone(), format!("{} {} {:?}", s.home, s.suspended, s.websites.iter().map(|w| (&w.name, &w.aliases)).collect::<Vec<_>>()))).collect::<BTreeMap<_, _>>(),
        "databases": [format!("{:?}", s.db.databases), format!("{:?}", s.pg.databases.keys())],
        "database users": [format!("{:?}", s.db.users.keys()), format!("{:?}", s.pg.users.keys())],
        "at": s.db.at,
        "far": s.db.others.iter().map(|(at, c)| (format!("{at:?}"), format!("{:?} {:?} {:?} {:?}", c.0, c.1.keys(), c.2, c.3))).collect::<BTreeMap<_, _>>(),
        "zones": s.dns.zones.keys().collect::<Vec<_>>(),
        "cron": s.cron.0.keys().collect::<Vec<_>>(),
        "links": s.accounts.renaming.links,
        "statistics": [files("bob"), files("robert")],
        "history": history,
    })
}

#[test]
fn nothing_keeps_the_old_names() {
    let (p, _dir) = panel();
    // The web tools' own user on the other server goes, and its password with it.
    for op in [
        dbs::Op::UseServer { name: "far".into() },
        dbs::Op::OpenTool { account: "bob".into(), tool: dbs::Tool::PhpMyAdmin },
        dbs::Op::UseServer { name: "localhost".into() },
    ] {
        root(&p, AnyOp::Db(op)).unwrap();
    }
    let answer = root(&p, rename(Some("robert"), Some("new.example"))).unwrap();
    let AnyReply::AccountPart(Reply::Renamed { user, domain, notes }) = answer else { panic!("{answer:?}") };
    assert_eq!((user.as_str(), domain.as_str()), ("robert", "new.example"));
    assert!(notes.iter().any(|n| n.contains("bob_shop → robert_shop")), "{notes:?}");

    let mut after = picture(&p);
    assert_eq!(after["state"]["account_part"]["former"], serde_json::json!({"bob": "robert"}));
    assert_eq!(after["links"], serde_json::json!({"/home/bob": "/home/robert"}));
    after["state"]["account_part"]["former"] = Value::Null;
    after["links"] = Value::Null;
    // Names that people chose stay.
    assert_eq!(after["state"]["mail"]["accounts"]["robert"]["responders"]["info@new.example"]["from"], "Bob");
    after["state"]["mail"]["accounts"]["robert"]["responders"] = Value::Null;
    after["state"]["security"]["two_factor"]["issuer"]["robert"] = Value::Null;
    after["state"]["dns"]["dynamic"][0]["description"] = Value::Null;
    // A folder keeps its name.
    let dir = after["state"]["webdisk"]["accounts"]["robert"]["disk@new.example"]["dir"].take();
    assert_eq!(dir, "bob.example");
    fn look(v: &Value, at: &str) {
        match v {
            Value::Object(all) => all.iter().for_each(|(k, v)| {
                assert!(!k.contains("bob"), "{at}/{k}");
                look(v, &format!("{at}/{k}"));
            }),
            Value::Array(all) => all.iter().for_each(|v| look(v, at)),
            Value::String(s) => assert!(!s.contains("bob"), "{at}: {s}"),
            _ => {}
        }
    }
    look(&after, "");

    let state = &after["state"];
    let mail = &state["mail"]["accounts"]["robert"];
    assert_eq!(mail["forwarders"]["sales@new.example"], serde_json::json!(["info@new.example", "robert"]));
    assert!(mail["boxes"]["x@addon.example"].is_object());
    assert_eq!(state["domains"]["accounts"]["robert"]["redirects"][0]["target"], "https://new.example/new");
    assert_eq!(state["domains"]["accounts"]["robert"]["aliases"]["addon.example"]["on"], "addon.new.example");
    assert_eq!(state["accounts"]["robert"]["contact_email"], "me@new.example");
    assert!(state["dns"]["zones"]["new.example"]["names"].to_string().contains("addon.new.example."));
    assert_eq!(state["dns"]["dynamic"][0]["domain"], "home.new.example");
    assert_eq!(state["dns"]["dynamic"][1]["domain"], "home.addon.example");
    let disk = &state["webdisk"]["accounts"]["robert"];
    assert_eq!(
        (&disk["disk@new.example"]["digest"], &disk["disk@addon.example"]["digest"]),
        (&Value::Null, &"e".into())
    );
    assert_eq!(state["webdisk"]["own"], serde_json::json!({}));
    assert!(notes.iter().any(|n| n.contains("robert, disk@new.example")), "{notes:?}");
    let shares = &state["calendars"]["accounts"]["robert"]["shares"];
    assert_eq!((&shares[0]["from"], &shares[0]["to"]), (&"robert".into(), &"info@new.example".into()));
    assert!(state["security"]["two_factor"]["users"]["eve@new.example"].is_object());
    assert!(state["people"]["accounts"]["robert"]["users"]["eve@new.example"]["team"].is_object());
    // The logs from before belong to whoever had the new names then.
    assert_eq!(state["mail"]["domains_since"], serde_json::json!({"addon.example": true, "new.example": false}));
    assert_eq!(state["account_part"]["named"], serde_json::json!({"robert": false}));
    assert_eq!(after["history"], serde_json::json!([false, true]));
    let far = &state["db"]["elsewhere"]["far"];
    assert_eq!(far["databases"]["robert_far"]["owner"], "robert");
    assert!(far["databases"]["robert_far"]["grants"]["robert_far"].is_array() && far["hosts"]["robert"].is_object());
    assert_eq!((&far["logins"], &far["login_passwords"]), (&serde_json::json!([]), &serde_json::json!({})));
    assert_eq!((&after["at"], &state["db"]["away_from"]), (&Value::Null, &Value::Null));
    assert_eq!(after["users"]["robert"], false, "the login is open again");
    assert!(after["statistics"][1].as_str().unwrap().contains("addon.new.example-ssl_log"));
}

#[test]
fn one_domain_gets_another_name() {
    let (p, _dir) = panel();
    let before = picture(&p);
    let AnyReply::Domains(doms::Reply::Changed(done)) = root(&p, rename_addon("www.other.example")).unwrap() else {
        panic!()
    };
    assert_eq!((done.domain.as_str(), done.kind), ("other.example", doms::Kind::Addon));
    let after = picture(&p);
    let state = &after["state"];
    let domains = &state["domains"]["accounts"]["bob"];
    assert_eq!(domains["aliases"]["other.example"]["on"], "addon.bob.example");
    assert!(state["mail"]["accounts"]["bob"]["boxes"]["x@other.example"].is_object());
    assert!(state["dns"]["zones"]["other.example"].is_object() && state["dns"]["zones"]["bob.example"].is_object());
    assert_eq!(state["accounts"]["bob"]["domain"], "bob.example");
    // Folders keep their names.
    let left = after.to_string().replace("public_html/shop.addon.example", "");
    assert!(!left.contains("addon.example"), "{after:#}");
    // The way back gives the same as before, only that the logs of these days belong to the new name.
    let back = doms::Op::Rename { account: "bob".into(), domain: "other.example".into(), new: "addon.example".into() };
    root(&p, AnyOp::Domains(back)).unwrap();
    let mut now = picture(&p);
    let since = "/state/mail/domains_since";
    *now.pointer_mut(since).unwrap() = before.pointer(since).unwrap().clone();
    now["state"]["webdisk"] = before["state"]["webdisk"].clone();
    similar(&now, &before, "");

    let refused = |new: &str, text: &str| match root(&p, rename_addon(new)) {
        Err(Failure::Rejected(why)) => assert!(why.contains(text), "{why}"),
        other => panic!("{other:?}"),
    };
    refused("addon.example", "exists already");
    refused("dora.example", "exists already");
    refused("x.dora.example", "another account");
    refused("co.uk", "public suffix");
    let sub = doms::Op::Rename { account: "bob".into(), domain: "addon.bob.example".into(), new: "z.example".into() };
    assert!(matches!(root(&p, AnyOp::Domains(sub)), Err(Failure::Rejected(why)) if why.starts_with("Only the main")));
    let foreign = doms::Op::Rename { account: "bob".into(), domain: "dora.example".into(), new: "z.example".into() };
    assert!(root(&p, AnyOp::Domains(foreign)).is_err());
}

/// Runs the change with the power going off, or a step failing, at each step.
fn at_every_step(change: impl Fn() -> AnyOp, prepare: impl Fn(&FakeSystem, u32), cut: bool) {
    let (p, _dir) = panel();
    let before = picture(&p);
    root(&p, change()).unwrap();
    let after = picture(&p);
    let mut seen = (0, 0);
    for n in 0.. {
        assert!(n < 60, "the change does not end");
        let (p, _dir) = panel();
        prepare(&p.lock().system, n);
        let answer = catch_unwind(AssertUnwindSafe(|| root(&p, change())));
        let missed = {
            let p = p.lock();
            let fake = &p.system.accounts.renaming;
            let left = if cut { fake.stop_in.take() } else { fake.fail_in.take() };
            left.is_some_and(|n| n > 0)
        };
        if cut {
            db::start(&mut p.lock());
            p.finish_renaming();
        }
        let now = picture(&p);
        if now == before {
            assert!(!matches!(answer, Ok(Ok(_))), "step {n}: success, but nothing changed");
            seen.0 += 1;
        } else if matches!(answer, Ok(Ok(_))) && !cut && now != after {
            // A database that could not be renamed is named in the answer.
            let Ok(Ok(AnyReply::AccountPart(Reply::Renamed { notes, .. }))) = answer else { unreachable!() };
            assert!(notes.iter().any(|n| n.contains("kept its name")), "step {n}: {notes:?}");
        } else {
            let end = if matches!(answer, Ok(Err(_))) { &before } else { &after };
            similar(&now, end, &format!("step {n}"));
            seen.1 += 1;
        }
        if missed {
            break;
        }
    }
    assert!(seen.0 >= 3 && seen.1 >= 1, "{seen:?}");
}

fn similar(a: &Value, b: &Value, at: &str) {
    if let (Value::Object(x), Value::Object(y)) = (a, b) {
        assert_eq!(x.keys().collect::<Vec<_>>(), y.keys().collect::<Vec<_>>(), "{at}");
        x.iter().for_each(|(k, v)| similar(v, &y[k], &format!("{at}/{k}")));
    } else {
        assert_eq!(a, b, "{at}");
    }
}

#[test]
fn a_cut_leaves_the_old_names_or_the_new_ones() {
    let cut = |s: &FakeSystem, n| s.accounts.renaming.stop_in.set(Some(n));
    at_every_step(|| rename(Some("robert"), Some("new.example")), cut, true);
    at_every_step(|| rename(None, Some("new.example")), cut, true);
    at_every_step(|| rename_addon("other.example"), cut, true);
}

#[test]
fn a_failure_is_undone() {
    let fail = |s: &FakeSystem, n| s.accounts.renaming.fail_in.set(Some(n));
    at_every_step(|| rename(Some("robert"), Some("new.example")), fail, false);
    at_every_step(|| rename(Some("robert"), None), fail, false);
    at_every_step(|| rename_addon("other.example"), fail, false);
}

#[test]
fn what_cannot_change_is_refused_before_anything_changes() {
    let (p, _dir) = panel();
    let before = picture(&p);
    let says = |op: AnyOp, text: &str| match root(&p, op) {
        Err(Failure::Rejected(why)) => assert!(why.contains(text), "{why}"),
        other => panic!("{other:?}"),
    };
    says(rename(None, None), "already");
    says(rename(Some("dora"), None), "in use");
    says(rename(Some("root"), None), "");
    says(rename(Some("1bob"), None), "");
    says(rename(Some("testbob"), None), "");
    says(rename(None, Some("dora.example")), "exists already");
    says(rename(None, Some("sub.dora.example")), "another account");
    says(rename(None, Some("addon.example")), "exists already");
    says(rename(None, Some("not a domain")), "");
    let rita = Op::Rename { account: "rita".into(), user: Some("lisa".into()), domain: None, databases: true };
    says(AnyOp::Accounts(rita), "reseller");
    let set = |p: &Test, change: &dyn Fn(&mut store::State)| p.lock().store.update(change).unwrap();
    p.lock().system.db.with_code.insert("bob_blog".into());
    says(rename(Some("robert"), None), "views");
    p.lock().system.db.with_code.clear();
    p.lock().system.db.with_code.insert("bob_far".into());
    says(rename(Some("robert"), None), "views");
    p.lock().system.db.with_code.clear();
    p.lock().system.db.silent.insert(FAR.into());
    says(rename(Some("robert"), None), "does not answer");
    says(rename(None, Some("new.example")), "does not answer");
    p.lock().system.db.silent.clear();
    set(&p, &|s| s.mail.accounts.get_mut("bob").unwrap().lists = ["news@bob.example".into()].into());
    says(rename(None, Some("new.example")), "mailing list");
    set(&p, &|s| s.mail.accounts.get_mut("bob").unwrap().lists.clear());
    p.lock().system.domains.folders.insert("/home/bob/mail/new.example".into());
    says(rename(None, Some("new.example")), "mail/new.example");
    p.lock().system.domains.folders.remove("/home/bob/mail/new.example");
    for (folder, user, domain) in [
        (".caldav/robert", Some("robert"), None),
        (".caldav/info@new.example", None, Some("new.example")),
        ("mail/archive/new.example", None, Some("new.example")),
        ("etc/new.example", None, Some("new.example")),
    ] {
        p.lock().system.domains.folders = [".caldav", folder].map(|f| format!("/home/bob/{f}")).into();
        says(rename(user, domain), folder);
    }
    p.lock().system.domains.folders.clear();
    set(&p, &|s| drop(s.mail.redirects.insert("new.example".into(), "mx.far.example".into())));
    says(rename(None, Some("new.example")), "passed on");
    set(&p, &|s| drop(s.mail.redirects.remove("new.example")));
    p.lock().system.accounts.moving.taken.insert("/home/robert".into());
    says(rename(Some("robert"), None), "/home/robert");
    p.lock().system.accounts.moving.taken.clear();
    root(&p, AnyOp::Dns(dnss::Op::SetNameServers([Some("ns1.bob.example".into()), None, None, None]))).unwrap();
    says(rename(None, Some("new.example")), "name server");
    root(&p, AnyOp::Dns(dnss::Op::SetNameServers([Some("ns1.host.example".into()), None, None, None]))).unwrap();
    let mut now = picture(&p);
    now["state"]["dns"]["nameservers"] = before["state"]["dns"]["nameservers"].clone();
    similar(&now, &before, "");
}

#[test]
fn the_old_name_stays_reserved_and_can_come_back() {
    let (p, _dir) = panel();
    root(&p, rename(Some("robert"), None)).unwrap();
    let taken = root(&p, AnyOp::CheckUsername { user: "bob".into() });
    assert!(matches!(taken, Err(Failure::Rejected(why)) if why.contains("before")));
    let back = Op::Rename { account: "robert".into(), user: Some("bob".into()), domain: None, databases: true };
    root(&p, AnyOp::Accounts(back)).unwrap();
    let former = p.lock().store.state.account_part.former.clone();
    assert_eq!(former, BTreeMap::from([("robert".to_owned(), "bob".to_owned())]));
    root(&p, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    root(&p, AnyOp::CheckUsername { user: "robert".into() }).unwrap();
}

#[test]
fn every_part_of_the_state_was_considered() {
    let (p, _dir) = panel();
    let state = serde_json::to_value(&p.lock().store.state).unwrap();
    let covered = |path: &str| {
        names::places().any(|p| {
            p == path
                || p.strip_prefix(path).is_some_and(|r| r.starts_with('.'))
                || path.strip_prefix(p).is_some_and(|r| r.starts_with('.'))
        })
    };
    const TABLES: &[&str] = &["accounts", "packages", "tokens", "settings"];
    for (part, v) in state.as_object().unwrap() {
        let fields: Vec<String> = match v {
            Value::Object(all) if !TABLES.contains(&part.as_str()) => {
                all.keys().map(|k| format!("{part}.{k}")).collect()
            }
            _ => vec![part.clone()],
        };
        for field in fields {
            assert!(covered(&field), "say in accounts/renaming/names.rs whether {field} holds names of accounts");
        }
    }
}
