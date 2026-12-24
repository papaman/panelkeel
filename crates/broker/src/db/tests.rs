use super::*;
use crate::access::Reach;
use crate::{FakeSystem, Panel, store::Store};
use panelkeel_proto::{Auth, Limits, Request};

pub(super) type Fakes = Panel<FakeSystem>;

/// Accounts: ab, abc, performance, and small, which may have one database.
pub(super) fn panel() -> (Fakes, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    let limits = Limits { databases: Some(1), ..Limits::default() };
    root(&p, panelkeel_proto::Op::AddPackage { name: "one".into(), limits }).unwrap();
    for (user, package) in [("ab", "default"), ("abc", "default"), ("performance", "default"), ("small", "one")] {
        let op = panelkeel_proto::Op::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: None,
            contact_email: String::new(),
            package: package.into(),
        };
        root(&p, op).unwrap();
    }
    (p, dir)
}

pub(super) fn root(p: &Fakes, op: panelkeel_proto::Op) -> panelkeel_proto::Outcome {
    p.handle(Request { auth: Auth::LocalRoot, op }, true)
}

/// Calls this part as a customer, or as an administrator with these privileges.
pub(super) fn call(p: &Fakes, user: &str, acls: &[&str], op: Op) -> Result<Reply, Failure> {
    let caller = Caller {
        user: user.into(),
        acls: acls.iter().map(|a| a.to_string()).collect(),
        how: crate::session::How::Token,
        reach: if acls.is_empty() { Reach::Own } else { Reach::Everything },
        member: None,
        mailbox: None,
        program: false,
    };
    run(&mut p.inner.lock().unwrap(), &caller, op)
}

pub(super) fn database(account: &str, name: &str) -> Op {
    Op::CreateDatabase { account: account.into(), name: name.into(), prefix_size: 16 }
}

pub(super) fn user(account: &str, name: &str) -> Op {
    Op::CreateUser { account: account.into(), name: name.into(), password: Secret("pass-word".into()), prefix_size: 16 }
}

pub(super) fn grant(account: &str, database: &str, user: &str, privileges: &[&str]) -> Op {
    Op::SetPrivileges {
        account: account.into(),
        database: database.into(),
        user: user.into(),
        privileges: privileges.iter().map(|p| p.to_string()).collect(),
    }
}

pub(super) fn suspend(p: &Fakes, user: &str, on: bool) -> panelkeel_proto::Outcome {
    let user = user.into();
    root(
        p,
        if on {
            panelkeel_proto::Op::SuspendAccount { user, reason: "unpaid".into(), lock: false, leave_ftp: false }
        } else {
            panelkeel_proto::Op::UnsuspendAccount { user }
        },
    )
}

#[test]
fn one_account_cannot_reach_another() {
    let (p, _d) = panel();
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    call(&p, "abc", &[], user("abc", "app")).unwrap();
    call(&p, "ab", &[], database("ab", "own")).unwrap();
    call(&p, "ab", &[], user("ab", "own")).unwrap();
    let (db, name) = ("abc_shop".to_owned(), "abc_app".to_owned());
    // As itself but naming the other's things, and by naming the other account.
    for account in ["ab", "abc"] {
        let account = account.to_owned();
        let (a, optional) = (|| account.clone(), || Some(account.clone()));
        let attempts = [
            Op::DeleteDatabase { account: a(), name: db.clone() },
            Op::RenameDatabase { account: optional(), from: db.clone(), to: "ab_stolen".into() },
            Op::DeleteUser { account: a(), name: name.clone() },
            Op::RenameUser { account: optional(), from: name.clone(), to: "ab_stolen".into() },
            Op::SetPassword { account: optional(), name: name.clone(), password: Secret("stolen-pass".into()) },
            Op::Privileges { account: a(), database: db.clone(), user: name.clone() },
            grant(&account, &db, "ab_own", &["SELECT"]),
            grant(&account, "ab_own", &name, &["SELECT"]),
            Op::Check { account: a(), name: db.clone(), repair: false },
            Op::Routines { account: a(), user: Some(name.clone()) },
            Op::DumpSchema { account: a(), name: db.clone() },
        ];
        for op in attempts {
            let label = format!("{op:?}");
            assert!(call(&p, "ab", &[], op).is_err(), "{label}");
        }
    }
    // Without an account the record would name the owner, so that needs a full administrator.
    let rename = || Op::RenameUser { account: None, from: name.clone(), to: "abc_new".into() };
    assert!(call(&p, "ab", &[], rename()).is_err());
    assert!(call(&p, "ab", &["cpanel-api"], rename()).is_err());
    for op in [Op::Everything, Op::Server { account: None }, Op::Overview { account: "abc".into() }] {
        assert!(matches!(call(&p, "ab", &[], op), Err(Failure::MissingPrivilege(_))));
    }
    // An administrator who may only look.
    for op in [Op::Server { account: Some("abc".into()) }, Op::Overview { account: "abc".into() }] {
        call(&p, "root", &["mysql-info"], op).unwrap();
    }
    assert!(call(&p, "ab", &[], Op::Server { account: Some("abc".into()) }).is_err());
    let Reply::Users(mine) = call(&p, "ab", &[], Op::Users { account: "ab".into() }).unwrap() else { panic!() };
    assert_eq!(mine.len(), 1);
    call(&p, "root", &["all"], rename()).unwrap();
}

#[test]
fn a_longer_prefix_belongs_to_the_longer_name() {
    let (p, _d) = panel();
    // Today's usernames have no underscore, but an imported account could.
    {
        let mut inner = p.inner.lock().unwrap();
        let copy = inner.store.state.accounts["ab"].clone();
        inner.store.update(|s| s.accounts.insert("ab_c".into(), copy)).unwrap();
    }
    assert!(call(&p, "ab", &[], database("ab", "c_x")).is_err());
    assert!(call(&p, "ab", &[], user("ab", "ab_c_x")).is_err());
    call(&p, "ab_c", &[], database("ab_c", "x")).unwrap();
    assert!(call(&p, "ab", &[], Op::DeleteDatabase { account: "ab".into(), name: "ab_c_x".into() }).is_err());
    root(&p, panelkeel_proto::Op::RemoveAccount { user: "ab".into(), keep_dns: false }).unwrap();
    assert!(p.inner.lock().unwrap().system.db.databases.contains("ab_c_x"));
}

#[test]
fn names_follow_the_rules() {
    let (p, _d) = panel();
    let long = |n: usize| "x".repeat(n);
    // "ab_" and the underscore's second character leave 60.
    call(&p, "ab", &[], database("ab", &long(60))).unwrap();
    assert!(call(&p, "ab", &[], database("ab", &long(61))).is_err());
    assert!(call(&p, "ab", &[], database("ab", &format!("_{}", long(59)))).is_err());
    call(&p, "ab", &[], user("ab", &long(44))).unwrap();
    assert!(call(&p, "ab", &[], user("ab", &long(45))).is_err());
    for bad in ["", "ab_", "a b", "a`b", "a'b", "a\\", "a%", "a.b", "a/b", "é", "a\n", "x; DROP DATABASE y"] {
        assert!(call(&p, "ab", &[], database("ab", bad)).is_err(), "{bad:?}");
        assert!(call(&p, "ab", &[], user("ab", bad)).is_err(), "{bad:?}");
    }
    assert!(call(&p, "performance", &[], database("performance", "schema")).is_err());
    assert!(call(&p, "performance", &[], database("performance", "SCHEMA")).is_err());
    let short = Op::CreateDatabase { account: "performance".into(), name: "x".into(), prefix_size: 8 };
    call(&p, "performance", &[], short).unwrap();
    call(&p, "performance", &[], database("performance", "performance_y")).unwrap();
    let names = p.inner.lock().unwrap().system.db.databases.clone();
    assert!(names.contains("performa_x") && names.contains("performance_y"), "{names:?}");
    // A new name must be complete when something is renamed.
    let rename = |to: &str| Op::RenameDatabase { account: None, from: "performa_x".into(), to: to.into() };
    assert!(call(&p, "root", &["all"], rename("z")).is_err());
    assert!(call(&p, "root", &["all"], rename("ab_z")).is_err());
    call(&p, "root", &["all"], rename("performance_z")).unwrap();
}

#[test]
fn only_documented_privileges_are_given() {
    let (p, _d) = panel();
    call(&p, "ab", &[], database("ab", "d")).unwrap();
    call(&p, "ab", &[], user("ab", "u")).unwrap();
    for bad in ["GRANT OPTION", "FILE", "SUPER", "SELECT ON *.* TO x; --", "USAGE", "", "ALL PRIVILEGES, FILE"] {
        assert!(call(&p, "ab", &[], grant("ab", "ab_d", "ab_u", &["SELECT", bad])).is_err(), "{bad}");
    }
    call(&p, "ab", &[], grant("ab", "ab_d", "ab_u", &["all privileges"])).unwrap();
    let read = || Op::Privileges { account: "ab".into(), database: "ab_d".into(), user: "ab_u".into() };
    let names = |r| if let Ok(Reply::Names(n)) = r { n } else { panic!() };
    assert_eq!(names(call(&p, "ab", &[], read())), [ALL]);
    call(&p, "ab", &[], grant("ab", "ab_d", "ab_u", &["select", " Lock Tables"])).unwrap();
    assert_eq!(names(call(&p, "ab", &[], read())), ["LOCK TABLES", "SELECT"]);
}

#[test]
fn the_package_limits_databases() {
    let (p, _d) = panel();
    call(&p, "small", &[], database("small", "one")).unwrap();
    assert!(call(&p, "small", &[], database("small", "two")).is_err());
    assert!(call(&p, "small", &[], Op::Setup { account: "small".into(), prefix: String::new() }).is_err());
    call(&p, "small", &[], Op::DeleteDatabase { account: "small".into(), name: "small_one".into() }).unwrap();
    call(&p, "small", &[], Op::Setup { account: "small".into(), prefix: "wp".into() }).unwrap();
}

#[test]
fn a_failed_setup_leaves_nothing_behind() {
    let (p, _d) = panel();
    p.inner.lock().unwrap().system.db.fail_grants = true;
    assert!(call(&p, "ab", &[], Op::Setup { account: "ab".into(), prefix: String::new() }).is_err());
    let inner = p.inner.lock().unwrap();
    assert!(inner.system.db.databases.is_empty() && inner.system.db.users.is_empty());
    assert!(inner.db().databases.is_empty() && inner.db().users.is_empty());
}

#[test]
fn users_follow_the_account() {
    let (p, _d) = panel();
    let locked = |n: &str| p.inner.lock().unwrap().system.db.users.get(n).map(|u| u.1);
    call(&p, "ab", &[], user("ab", "u")).unwrap();
    call(&p, "abc", &[], user("abc", "u")).unwrap();
    call(&p, "ab", &[], database("ab", "d")).unwrap();
    call(&p, "abc", &[], database("abc", "d")).unwrap();
    suspend(&p, "ab", true).unwrap();
    assert_eq!((locked("ab_u"), locked("abc_u")), (Some(true), Some(false)));
    // An administrator may still add one, but it stays locked too.
    call(&p, "root", &["all"], user("ab", "late")).unwrap();
    call(&p, "root", &["all"], Op::Reapply { account: "ab".into() }).unwrap();
    assert_eq!((locked("ab_u"), locked("ab_late")), (Some(true), Some(true)));
    suspend(&p, "ab", false).unwrap();
    assert_eq!((locked("ab_u"), locked("ab_late")), (Some(false), Some(false)));
    root(&p, panelkeel_proto::Op::RemoveAccount { user: "ab".into(), keep_dns: false }).unwrap();
    let inner = p.inner.lock().unwrap();
    assert_eq!(inner.system.db.databases, ["abc_d".to_owned()].into());
    assert_eq!(inner.system.db.users.keys().collect::<Vec<_>>(), ["abc_u"]);
    assert_eq!((inner.db().databases.len(), inner.db().users.len()), (1, 1));
}

#[test]
fn accounts_work_without_a_database_server() {
    let (p, _d) = panel();
    p.inner.lock().unwrap().system.db.missing = true;
    let op = panelkeel_proto::Op::CreateAccount {
        user: "new".into(),
        domain: "new.example".into(),
        password: None,
        contact_email: String::new(),
        package: "default".into(),
    };
    root(&p, op).unwrap();
    suspend(&p, "new", true).unwrap();
    suspend(&p, "new", false).unwrap();
    assert!(call(&p, "new", &[], database("new", "d")).is_err());
    root(&p, panelkeel_proto::Op::RemoveAccount { user: "new".into(), keep_dns: false }).unwrap();
}

#[test]
fn passwords_are_not_kept() {
    let (p, dir) = panel();
    call(&p, "ab", &[], user("ab", "u")).unwrap();
    assert!(!std::fs::read_to_string(dir.path().join("state.json")).unwrap().contains("pass-word"));
    assert!(!format!("{:?}", user("ab", "u")).contains("pass-word"));
}
