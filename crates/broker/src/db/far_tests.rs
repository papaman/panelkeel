//! Other database servers, versions, and databases without an owner.

use super::far::Seen;
use super::tests::*;
use super::*;
use crate::{FakeSystem, Panel, store::Store};
use panelkeel_proto::link;

const FAR: &str = "192.0.2.50";

fn far(p: &Fakes, op: Op) -> Result<Reply, Failure> {
    match root(p, panelkeel_proto::Op::Db(op))? {
        panelkeel_proto::Reply::Db(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

fn why(answer: Result<Reply, Failure>) -> String {
    match answer {
        Err(Failure::Rejected(text)) => text,
        other => panic!("{other:?}"),
    }
}

fn server(host: &str) -> Server {
    Server { host: host.into(), port: 3306, user: "admin".into(), password: Secret("far-pass".into()), note: "".into() }
}

fn exists(p: &Fakes, host: &str, problems: &[&str]) {
    let seen = Seen {
        version: "11.8.2".into(),
        seen_as: "192.0.2.1".into(),
        problems: problems.iter().map(|t| t.to_string()).collect(),
    };
    p.lock().system.db.far.servers.lock().unwrap().insert(host.into(), ("far-pass".into(), seen));
}

fn use_server(p: &Fakes, name: &str) -> Result<Reply, Failure> {
    far(p, Op::UseServer { name: name.into() })
}

/// With the profile “far” in use.
fn with_far() -> (Fakes, tempfile::TempDir) {
    let (p, d) = panel();
    exists(&p, FAR, &[]);
    far(&p, Op::AddServer { name: "far".into(), server: server(FAR) }).unwrap();
    (p, d)
}

fn known(p: &Fakes) -> Vec<KnownServer> {
    let Reply::Servers(all) = far(p, Op::Servers).unwrap() else { panic!() };
    all
}

#[test]
fn new_databases_are_made_on_the_active_server_and_old_ones_stay() {
    let (p, _d) = with_far();
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    call(&p, "abc", &[], user("abc", "app")).unwrap();
    call(&p, "abc", &[], grant("abc", "abc_shop", "abc_app", &["ALL PRIVILEGES"])).unwrap();
    use_server(&p, "far").unwrap();
    let list = || match call(&p, "abc", &[], Op::Databases { account: "abc".into() }).unwrap() {
        Reply::Databases(all) => all.into_iter().map(|d| d.name).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert!(list().is_empty());
    // One name is never on two servers, because a backup could hold only one of them.
    assert!(why(call(&p, "abc", &[], database("abc", "shop"))).contains("already exists"));
    assert!(why(call(&p, "abc", &[], user("abc", "app"))).contains("already exists"));
    call(&p, "abc", &[], database("abc", "blog")).unwrap();
    assert_eq!(p.lock().system.db.at.as_deref(), Some(FAR));
    assert!(p.lock().system.db.databases.contains("abc_blog"));
    let all = known(&p);
    assert_eq!(
        all.iter().map(|s| (s.name.as_str(), s.active, s.databases)).collect::<Vec<_>>(),
        [("localhost", false, 1), ("far", true, 1)]
    );
    let Reply::Server { host, remote, .. } = far(&p, Op::Server { account: None }).unwrap() else { panic!() };
    assert_eq!((host.as_str(), remote), (FAR, true));
    use_server(&p, "localhost").unwrap();
    assert_eq!(list(), ["abc_shop"]);
    let Reply::ServerChange(Some(change)) = far(&p, Op::ServerChange).unwrap() else { panic!() };
    assert_eq!((change.progress, change.steps.len()), (Progress::Done, 2));
}

#[test]
fn an_account_ends_on_every_server() {
    let (p, _d) = with_far();
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    call(&p, "abc", &[], user("abc", "app")).unwrap();
    use_server(&p, "far").unwrap();
    call(&p, "abc", &[], user("abc", "two")).unwrap();
    call(&p, "abc", &[], database("abc", "blog")).unwrap();
    call(&p, "ab", &[], database("ab", "stays")).unwrap();
    // The limit counts all servers.
    suspend(&p, "abc", true).unwrap();
    let locked = |at: Option<&str>, name: &str| {
        let p = p.lock();
        let at = at.map(str::to_owned);
        if p.system.db.at == at { p.system.db.users[name].1 } else { p.system.db.others[&at].1[name].1 }
    };
    assert!(locked(Some(FAR), "abc_two") && locked(None, "abc_app"));
    suspend(&p, "abc", false).unwrap();
    assert!(!locked(Some(FAR), "abc_two") && !locked(None, "abc_app"));
    root(&p, panelkeel_proto::Op::RemoveAccount { user: "abc".into(), keep_dns: false }).unwrap();
    let p = p.lock();
    assert_eq!(p.system.db.at.as_deref(), Some(FAR));
    assert_eq!(p.system.db.databases.iter().collect::<Vec<_>>(), ["ab_stays"]);
    assert!(p.system.db.others[&None].0.is_empty() && p.system.db.others[&None].1.is_empty());
    assert!(p.db().elsewhere.is_empty() && p.db().away_from.is_none());
}

#[test]
fn a_limit_counts_all_servers() {
    let (p, _d) = with_far();
    call(&p, "small", &[], database("small", "one")).unwrap();
    use_server(&p, "far").unwrap();
    assert!(why(call(&p, "small", &[], database("small", "two"))).contains("limit"));
}

#[test]
fn a_visit_that_was_interrupted_ends_at_the_next_start() {
    let (p, d) = with_far();
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    use_server(&p, "far").unwrap();
    {
        let mut p = p.lock();
        p.save_db(|s| {
            s.change_to("localhost");
            s.away_from = Some("far".into());
        })
        .unwrap();
        assert!(p.db().databases.contains_key("abc_shop"));
    }
    drop(p);
    let store = Store::open(&d.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    let p = p.lock();
    assert_eq!((p.db().active(), p.db().away_from.is_none()), ("far", true));
    assert_eq!(p.system.db.at.as_deref(), Some(FAR));
    assert!(p.db().databases.is_empty() && p.db().elsewhere.contains_key("localhost"));
}

#[test]
fn a_server_that_cannot_be_used_does_not_become_active() {
    let (p, _d) = panel();
    exists(&p, FAR, &["it lets users place tables anywhere"]);
    far(&p, Op::AddServer { name: "far".into(), server: server(FAR) }).unwrap();
    assert!(why(use_server(&p, "far")).contains("anywhere"));
    assert!(why(far(&p, Op::TestServer { name: "far".into() })).contains("anywhere"));
    let Reply::ServerChange(Some(change)) = far(&p, Op::ServerChange).unwrap() else { panic!() };
    assert_eq!((change.progress, change.steps.len()), (Progress::Failed, 1));
    assert!(known(&p)[0].active);
    assert!(why(use_server(&p, "none")).contains("no profile"));
    far(&p, Op::AddServer { name: "dead".into(), server: server("192.0.2.66") }).unwrap();
    assert!(why(use_server(&p, "dead")).contains("did not answer"));
    p.lock().system.db.missing = true;
    assert!(far(&p, Op::TestServer { name: "localhost".into() }).is_err());
}

#[test]
fn profiles_follow_rules() {
    let (p, _d) = with_far();
    let add = |name: &str, s: Server| far(&p, Op::AddServer { name: name.into(), server: s });
    for host in ["127.0.0.1", "localhost", "::1", "0.0.0.0", "a b", "", "x;id", "-h", "::ffff:127.0.0.1"] {
        assert!(add("x", server(host)).is_err(), "{host}");
    }
    for name in ["", "localhost", "LocalHost", " x", "far", "a\nb"] {
        assert!(add(name, server("192.0.2.51")).is_err(), "{name:?}");
    }
    assert!(add("again", server(FAR)).is_err(), "two profiles for one server");
    assert!(add("x", Server { port: 0, ..server("192.0.2.51") }).is_err());
    assert!(add("x", Server { password: Secret(String::new()), ..server("192.0.2.51") }).is_err());
    assert!(add("x", Server { password: Secret("a\nplugin-dir=/x".into()), ..server("192.0.2.51") }).is_err());
    assert!(add("x", Server { user: "a\nb".into(), ..server("192.0.2.51") }).is_err());

    let edit = |host: Option<&str>, password: Option<&str>| {
        far(
            &p,
            Op::EditServer {
                name: "far".into(),
                host: host.map(Into::into),
                port: None,
                user: None,
                password: password.map(|t| Secret(t.into())),
                note: None,
            },
        )
    };
    // Not in use: anything can change. In use: only what still works.
    edit(None, Some("wrong")).unwrap();
    assert!(why(use_server(&p, "far")).contains("does not accept"));
    edit(None, Some("far-pass")).unwrap();
    use_server(&p, "far").unwrap();
    assert!(why(edit(None, Some("wrong"))).contains("does not accept"));
    assert!(why(edit(Some("192.0.2.52"), None)).contains("must stay"));
    assert!(why(far(&p, Op::RemoveServer { name: "far".into() })).contains("active"));
    call(&p, "abc", &[], database("abc", "blog")).unwrap();
    use_server(&p, "localhost").unwrap();
    let refused = why(far(&p, Op::RemoveServer { name: "far".into() }));
    assert!(refused.contains("abc"), "{refused}");
    use_server(&p, "far").unwrap();
    call(&p, "abc", &[], Op::DeleteDatabase { account: "abc".into(), name: "abc_blog".into() }).unwrap();
    use_server(&p, "localhost").unwrap();
    far(&p, Op::RemoveServer { name: "far".into() }).unwrap();
    assert_eq!(known(&p).len(), 1);
    assert!(far(&p, Op::RemoveServer { name: "localhost".into() }).is_err());
}

#[test]
fn what_only_this_machine_can_do_is_refused_elsewhere() {
    let (p, _d) = with_far();
    use_server(&p, "far").unwrap();
    for op in [Op::Settings, Op::Advice, Op::ChangeSettings { settings: vec![] }] {
        assert!(why(far(&p, op)).contains("Another machine"));
    }
}

#[test]
fn the_web_tool_gets_a_password_on_another_server() {
    let (p, _d) = with_far();
    use_server(&p, "far").unwrap();
    call(&p, "abc", &[], database("abc", "blog")).unwrap();
    call(&p, "abc", &[], Op::OpenTool { account: "abc".into(), tool: Tool::PhpMyAdmin }).unwrap();
    let p = p.lock();
    let password = &p.db().login_passwords["abc"].0;
    assert_eq!(password.len(), 40);
    assert_eq!(&p.system.db.users["abc"].0, password);
}

#[test]
fn ssh_makes_a_user_there() {
    let (p, _d) = panel();
    let add = |name: &str, user: &str, root: Option<link::Root>| {
        far(
            &p,
            Op::AddServerOverSsh {
                name: name.into(),
                host: FAR.into(),
                port: 22,
                user: user.into(),
                login: SshLogin::Password(Secret("ssh-pass".into())),
                root,
            },
        )
    };
    let answers = |all: &[&str]| {
        *p.lock().system.db.far.answers.lock().unwrap() = all.iter().map(|t| t.to_string()).collect();
    };
    answers(&["192.0.2.1\n", "11.8.2-MariaDB\t3306\t0\t127.0.0.1\n", ""]);
    let Reply::ServerMade { server, fingerprint, closed } = add("far", "root", None).unwrap() else { panic!() };
    assert_eq!((fingerprint.as_str(), closed), ("SHA256:abc", true));
    assert!(server.server.user.starts_with("panelkeel_") && server.server.password.0.len() == 40);
    {
        let p = p.lock();
        let asked = p.system.db.far.asked.lock().unwrap();
        // The key of the first connection holds for the others.
        assert_eq!(asked.iter().map(|t| t.known.is_some()).collect::<Vec<_>>(), [false, true, true]);
        let link::Command::Sql(Secret(made)) = &asked[2].command else { panic!() };
        assert!(made.contains(&format!("'{}'@'192.0.2.1'", server.server.user)));
    }
    far(&p, Op::RemoveServer { name: "far".into() }).unwrap();
    // What the other machine says never gets into a statement unchecked.
    for (n, bad) in [
        vec!["x'; DROP USER root; --"],
        vec!["192.0.2.1", "8.0.40\t3306\t0\t*"],
        vec!["192.0.2.1", "11.8.2-MariaDB\tx\t0\t*"],
        vec!["192.0.2.1", "nothing"],
        vec!["192.0.2.1", "11.8.2-MariaDB\t3306\t0\t*"],
    ]
    .iter()
    .enumerate()
    {
        answers(bad);
        assert!(add("far", "root", None).is_err(), "{n}");
        assert_eq!(known(&p).len(), 1, "{n}: nothing is left behind");
    }
    assert!(why(add("far", "admin", None)).contains("sudo"));
    for user in ["-oProxyCommand=id", "a b", "a@b", ""] {
        let root = link::Root { method: link::Method::Sudo, password: Secret("x".into()) };
        assert!(add("far", user, Some(root)).is_err(), "{user}");
    }
}

#[test]
fn hosts_for_all_accounts_reach_every_user() {
    let (p, _d) = with_far();
    call(&p, "abc", &[], user("abc", "app")).unwrap();
    use_server(&p, "far").unwrap();
    call(&p, "ab", &[], user("ab", "app")).unwrap();
    let set = |hosts: &[&str]| far(&p, Op::SetCommonHosts { hosts: hosts.iter().map(|h| h.to_string()).collect() });
    // 192.0.2.1 is this machine, as the other server knows it.
    set(&["198.51.100.0/24", "192.0.2.1"]).unwrap();
    let range = "198.51.100.0/255.255.255.0".to_owned();
    assert_eq!(p.lock().system.db.hosts["ab_app"], std::slice::from_ref(&range));
    assert_eq!(p.lock().system.db.others[&None].3["abc_app"], ["192.0.2.1".to_owned(), range.clone()]);
    // New users have them too, and an account's own hosts come and go beside them.
    call(&p, "ab", &[], user("ab", "new")).unwrap();
    let host = || "203.0.113.9".to_owned();
    call(&p, "ab", &[], Op::AddHost { account: "ab".into(), host: host() }).unwrap();
    assert_eq!(p.lock().system.db.hosts["ab_new"], [range.clone(), host()]);
    call(&p, "ab", &[], Op::RemoveHost { account: "ab".into(), host: host() }).unwrap();
    assert_eq!(p.lock().system.db.hosts["ab_new"], [range]);
    assert!(
        why(call(&p, "ab", &[], Op::AddHost { account: "ab".into(), host: "192.0.2.1".into() })).contains("already")
    );
    assert!(set(&["localhost"]).is_err() && set(&["x'; --"]).is_err());
    p.lock().system.db.fail_hosts = true;
    assert!(why(set(&[])).contains("Save it again"));
    p.lock().system.db.fail_hosts = false;
    set(&[]).unwrap();
    assert!(p.lock().system.db.hosts["ab_app"].is_empty());
    assert!(matches!(far(&p, Op::CommonHosts).unwrap(), Reply::Names(n) if n.is_empty()));
}

#[test]
fn databases_without_an_owner_can_be_given_to_an_account() {
    let (p, _d) = panel();
    call(&p, "ab", &[], database("ab", "own")).unwrap();
    let select: Privileges = ["SELECT".to_owned()].into();
    {
        let db = &mut p.lock().system.db;
        db.databases.extend(["old_shop".into(), "ab_new".into(), "other".into()]);
        for u in ["old_app", "wide", "reader"] {
            db.users.insert(u.into(), ("x".into(), false));
        }
        db.grants.insert(("~old_shop".into(), "old_app".into()), select.clone());
        db.grants.insert(("old_shop".into(), "wide".into()), select.clone());
        db.grants.insert(("ab_own".into(), "wide".into()), select.clone());
    }
    let Reply::Unowned { databases, users } = far(&p, Op::Unowned).unwrap() else { panic!() };
    assert_eq!(databases, ["ab_new", "old_shop", "other"]);
    assert_eq!(users, ["old_app", "reader", "wide"]);
    let adopt = |account: &str, databases: &[&str], users: &[&str]| {
        let list = |l: &[&str]| l.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        far(&p, Op::Adopt { account: account.into(), databases: list(databases), users: list(users) })
    };
    // It reaches a database of another account.
    assert!(why(adopt("abc", &["old_shop"], &["old_app", "wide"])).contains("ab"));
    assert!(why(adopt("abc", &["old_shop"], &["old_app"])).contains("wide"));
    assert!(adopt("abc", &["ab_own"], &[]).is_err(), "it has an owner");
    assert!(why(adopt("abc", &["ab_new"], &[])).contains("another account's prefix"));
    p.lock().system.db.grants.insert(("~oth%".into(), "reader".into()), select.clone());
    assert!(why(adopt("abc", &["other"], &[])).contains("reader"), "somebody without an account could still read it");
    assert!(why(adopt("abc", &["other"], &["reader"])).contains("oth%"));
    assert!(adopt("nobody", &["other"], &[]).is_err());
    assert!(adopt("abc", &[], &[]).is_err());
    p.lock().system.db.users.remove("wide");
    p.lock().system.db.grants.retain(|(_, u), _| u != "wide");
    suspend(&p, "abc", true).unwrap();
    adopt("abc", &["old_shop"], &["old_app"]).unwrap();
    assert!(p.lock().system.db.users["old_app"].1, "locked, like the account");
    let given: Vec<String> =
        p.lock().system.db.grants.keys().filter(|(_, u)| u == "old_app").map(|(d, _)| d.clone()).collect();
    assert_eq!(given, ["old_shop"], "for this database alone");
    let p = p.lock();
    p.db().user("abc", "old_app").unwrap();
    assert_eq!(p.db().database("abc", "old_shop").unwrap().grants["old_app"], select);
}

#[test]
fn upgrades_go_only_to_newer_versions() {
    let (p, _d) = with_far();
    // Also while another machine's server is in use: it is about this machine.
    use_server(&p, "far").unwrap();
    let Reply::Versions { versions, last } = far(&p, Op::Versions).unwrap() else { panic!() };
    assert_eq!((versions.as_slice(), last), (["10.11", "11.4", "11.8", "12.3"].map(String::from).as_slice(), None));
    let start = |v: Option<&str>| far(&p, Op::StartUpgrade { version: v.map(Into::into) });
    for bad in ["10.6", "11.5", "99.1", "11", "", "11.8; id", "../x"] {
        assert!(start(Some(bad)).is_err(), "{bad}");
    }
    let Reply::UpgradeStarted { id, pid } = start(None).unwrap() else { panic!() };
    assert_eq!(pid, 4242);
    let task = |id: &str| p.lock().system.db.far.upgrades.lock().unwrap()[id].0.clone();
    assert_eq!(task(&id), "check\n12.3");
    assert!(why(start(Some("11.8"))).contains("running already"));
    let status = |id: &str| far(&p, Op::UpgradeStatus { id: id.into() });
    assert!(matches!(status(&id).unwrap(), Reply::Upgrade { progress: Progress::Running, .. }));
    assert!(status("../../etc").is_err());
    p.lock().system.db.far.upgrades.lock().unwrap().get_mut(&id).unwrap().1.progress = Progress::Failed;
    p.lock().system.db.far.upgrades.lock().unwrap().remove("x");
    let Reply::UpgradeStarted { id, .. } = start(Some("10.11")).unwrap() else { panic!() };
    assert_eq!(task(&id), "upgrade\ninstalled");
}

#[test]
fn only_full_administrators_reach_the_servers() {
    let (p, _d) = with_far();
    let all = [
        Op::Servers,
        Op::RemoveServer { name: "far".into() },
        Op::ServerChange,
        Op::Versions,
        Op::StartUpgrade { version: None },
        Op::Processes,
        Op::Unowned,
        Op::Adopt { account: "abc".into(), databases: vec![], users: vec![] },
        Op::CommonHosts,
    ];
    for op in all {
        assert!(matches!(call(&p, "abc", &["mysql-info"], op), Err(Failure::MissingPrivilege(_))));
    }
    let caller = Caller { acls: Default::default(), ..Caller::root(crate::session::How::Local) };
    assert!(p.run_far(&caller, Op::UseServer { name: "far".into() }).is_err());
}

#[test]
fn a_program_gets_the_place_of_the_server_in_use() {
    let (p, _d) = with_far();
    assert_eq!(place(&p.lock()).unwrap(), (None, 3306));
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    use_server(&p, "far").unwrap();
    let mut p = p.lock();
    assert_eq!(place(&p).unwrap(), (Some(FAR.into()), 3306));
    // The name is in use on the other server.
    assert_eq!(name_for_app(&p, "abc", "shop").unwrap(), ("abc_shop".into(), true, false));
    let made = for_app(&mut p, "abc", "abc_app", "abc_app", true, "a-long-password").unwrap();
    assert_eq!(made, (Some(FAR.into()), 3306));
    assert!(p.system.db.databases.contains("abc_app"));
}

#[test]
fn what_is_on_another_server_is_named_as_such() {
    let (p, _d) = with_far();
    call(&p, "abc", &[], database("abc", "shop")).unwrap();
    call(&p, "abc", &[], user("abc", "app")).unwrap();
    use_server(&p, "far").unwrap();
    let delete = |account: &str, name: &str| {
        why(call(&p, account, &[], Op::DeleteDatabase { account: account.into(), name: name.into() }))
    };
    assert!(delete("abc", "abc_shop").contains("another database server"));
    assert!(delete("abc", "abc_none").contains("no database"));
    // Not for strangers.
    assert!(delete("ab", "abc_shop").contains("no database"));
    let must = |name: &str| copy::must_be_here(&p.lock(), "abc", name);
    assert!(must("abc_shop").is_err() && must("abc_new").is_ok());
}
