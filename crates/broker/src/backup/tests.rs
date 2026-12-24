//! Whole backups and restores, with home directories in a temporary folder.

use super::archive::{Entry, Kind, Writer};
use super::*;
use crate::{FakeSystem, Panel, store::Store};
use panelkeel_proto::{
    Auth, Op as AnyOp, Outcome as Answer, Reply as AnyReply, Request, Secret, apps, calendars, convert, db, domains,
    features, ftp, lists, mail, people, pg, quota, resellers, security, stats, web, webapps, webdisk,
};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};

pub(super) const HASH: &str = "$6$abcdefgh$abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";

const PG_HASH: &str = "SCRAM-SHA-256$4096:c2FsdA==$a2V5+/k=:c2Vj";

pub(super) struct Server {
    pub panel: Arc<Panel<FakeSystem>>,
    pub dir: tempfile::TempDir,
}

impl Server {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs(&dir.path().join("state"));
        let store = Store::open(&dir.path().join("state/state.json"), "192.0.2.1");
        let backup = Fake { root: dir.path().join("root"), ..Fake::default() };
        let panel = Panel::new(store.unwrap(), FakeSystem { backup, ..Default::default() });
        let s = Self { panel: Arc::new(panel), dir };
        let settings =
            Settings { folder: s.path("backup"), staging: s.path("backup"), min_free: 0, ..Settings::default() };
        s.panel.lock().store.update(|x| x.backup.settings = settings).unwrap();
        s
    }

    pub fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    pub fn home(&self, user: &str) -> PathBuf {
        self.dir.path().join("root/home").join(user)
    }

    pub fn any(&self, op: AnyOp) -> Answer {
        self.panel.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    pub fn root(&self, op: Op) -> Result<Reply, Failure> {
        match self.any(AnyOp::Backup(op))? {
            AnyReply::Backup(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    pub fn create(&self, user: &str) {
        self.any(AnyOp::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret(format!("{user}-password"))),
            contact_email: format!("{user}@elsewhere.example"),
            package: "default".into(),
        })
        .unwrap();
        self.panel.with_system(|s| s.users.get_mut(user).unwrap().0 = HASH.into());
        let change = |x: &mut crate::store::State| x.accounts.get_mut(user).unwrap().limits.parked_domains = Some(5);
        self.panel.lock().store.update(change).unwrap();
        fs(&self.home(user).join("public_html"));
    }

    pub fn last(&self) -> Job {
        let Reply::Jobs(mut all) = self.root(Op::Jobs { kinds: vec![] }).unwrap() else { panic!() };
        all.pop().unwrap()
    }

    pub fn run(&self, lane: Lane, op: Op) -> Job {
        self.root(op).unwrap();
        if lane == Lane::Restores {
            self.root(Op::StartRestores).unwrap();
        }
        assert!(self.panel.run_next_job(lane), "there was a job");
        self.last()
    }

    pub fn pack(&self, user: &str) -> Job {
        let op =
            Op::Pack { user: user.into(), folder: Some(self.path("packed")), compress: true, skip: Skip::default() };
        std::fs::create_dir_all(self.path("packed")).unwrap();
        self.run(Lane::Server, op)
    }

    pub fn restore(&self, path: &str, options: Options) -> Job {
        self.run(Lane::Restores, Op::RestoreArchive { path: path.into(), options, delete: false })
    }
}

fn fs(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
}

/// An account with something in every part.
pub(super) fn furnished() -> Server {
    let s = Server::new();
    s.create("bob");
    let a = || "bob".to_owned();
    let secret = || Secret("another-Password1".into());
    s.any(AnyOp::Domains(domains::Op::AddSubdomain {
        account: Some(a()),
        name: "shop.bob.example".into(),
        parent: None,
        docroot: None,
        canonical: false,
    }))
    .unwrap();
    s.any(AnyOp::Domains(domains::Op::AddAlias { account: a(), domain: "bob-two.example".into(), on: None })).unwrap();
    s.any(AnyOp::Db(db::Op::CreateDatabase { account: a(), name: "bob_shop".into(), prefix_size: 16 })).unwrap();
    s.any(AnyOp::Db(db::Op::CreateUser { account: a(), name: "bob_web".into(), password: secret(), prefix_size: 16 }))
        .unwrap();
    s.any(AnyOp::Db(db::Op::SetPrivileges {
        account: a(),
        database: "bob_shop".into(),
        user: "bob_web".into(),
        privileges: vec!["SELECT".into()],
    }))
    .unwrap();
    s.any(AnyOp::Db(db::Op::AddHost { account: a(), host: "192.0.2.%".into() })).unwrap();
    let note = "the office".into();
    s.any(AnyOp::Db(db::Op::SetHostNote { account: a(), host: "192.0.2.%".into(), note })).unwrap();
    s.any(AnyOp::Pg(pg::Op::CreateDatabase { account: a(), name: "bob_stock".into() })).unwrap();
    s.any(AnyOp::Pg(pg::Op::CreateUser { account: a(), name: "bob_clerk".into(), password: secret() })).unwrap();
    s.panel.with_system(|x| x.pg.users.get_mut("bob_clerk").unwrap().0 = PG_HASH.into());
    let (database, user) = ("bob_stock".into(), "bob_clerk".into());
    s.any(AnyOp::Pg(pg::Op::Access { account: a(), database, user, allowed: true })).unwrap();
    let password = mail::NewPassword::Plain(secret());
    s.any(AnyOp::Mail(mail::Op::AddMailbox {
        account: a(),
        address: "info@bob.example".into(),
        password,
        quota: mail::Quota::Mb(50),
        welcome: false,
    }))
    .unwrap();
    s.any(AnyOp::Mail(mail::Op::AddForwarders {
        account: a(),
        address: "x@bob.example".into(),
        to: vec![mail::Target::Address("y@else.example".into())],
    }))
    .unwrap();
    s.panel.with_system(|x| x.domains.folders.extend(["/home/bob/code".into()]));
    s.any(AnyOp::Apps(apps::Op::FindSites { account: a() })).unwrap();
    let source = Some(apps::Source { remote_name: "origin".into(), url: "https://code.example/x.git".into() });
    let (root, name) = ("code".into(), "Code".into());
    s.any(AnyOp::Apps(apps::Op::CreateRepository { account: a(), root, name, source })).unwrap();
    s.panel.tend_apps();
    let app = apps::App {
        name: "Shop".into(),
        domain: "shop.bob.example".into(),
        base_uri: "/app".into(),
        path: "/home/bob/code".into(),
        production: true,
        enabled: true,
        environment: [("KEY".into(), Secret("app-secret".into()))].into(),
    };
    s.any(AnyOp::Apps(apps::Op::RegisterApp { account: a(), app })).unwrap();
    with_settings(&s);
    let home = s.home("bob");
    std::fs::write(home.join("public_html/index.html"), "hello").unwrap();
    std::fs::set_permissions(home.join("public_html/index.html"), std::fs::Permissions::from_mode(0o4755)).unwrap();
    std::fs::hard_link(home.join("public_html/index.html"), home.join("public_html/same.html")).unwrap();
    symlink("/etc/passwd", home.join("link")).unwrap();
    fs(&home.join("mail/bob.example/info"));
    std::fs::write(home.join("mail/bob.example/info/1"), "a message").unwrap();
    s
}

/// FTP accounts, cron jobs, and choices about websites and visitors.
fn with_settings(s: &Server) {
    let a = || "bob".to_owned();
    let limits = |x: &mut crate::store::State| x.accounts.get_mut("bob").unwrap().limits.ftp_accounts = Some(1);
    s.panel.lock().store.update(limits).unwrap();
    s.any(AnyOp::Ftp(ftp::Op::Add {
        account: a(),
        login: "web@bob.example".into(),
        password: mail::NewPassword::Hash(Secret(HASH.into())),
        dir: "public_html".into(),
        quota_mb: 7,
    }))
    .unwrap();
    let crontab = "MAILTO=\"bob@bob.example\"\n@daily /home/bob/run\n*/5 * * * * php /home/bob/x.php\n";
    s.panel.with_system(|x| drop(x.cron.0.insert("bob".into(), crontab.into())));
    let settings = [("date.timezone", "Europe/Athens"), ("memory_limit", "300M")];
    let text = settings.map(|(n, v)| format!("{n} = {v}\n")).concat();
    s.any(AnyOp::Web(web::Op::WriteSettings { scope: web::Scope::Account(a()), text: Secret(text) })).unwrap();
    let setting = |value: &str, fixed| web::PoolSetting { value: value.into(), fixed };
    let pool = web::Pool {
        max_children: Some(9),
        settings: [("disable_functions".into(), setting("exec, system", true))].into(),
        ..web::Pool::default()
    };
    s.any(AnyOp::Web(web::Op::Choose {
        account: Some(a()),
        sites: vec!["shop.bob.example".into()],
        version: Some(web::Choice::Own("8.1".into())),
        pool: Some(pool),
    }))
    .unwrap();
    let hotlinks = web::Hotlinks {
        allowed: vec!["https://friend.example".into()],
        endings: vec!["jpg".into()],
        target: "https://bob.example/no.png".into(),
        allow_direct: true,
    };
    s.any(AnyOp::Web(web::Op::SetHotlinks { account: a(), hotlinks: Some(hotlinks) })).unwrap();
    let change = Some((security::Change::Add, "198.51.100.0/24".into()));
    s.any(AnyOp::Security(security::Op::Block { user: a(), change })).unwrap();
    let domains = Some(vec!["shop.bob.example".into()]);
    s.any(AnyOp::Security(security::Op::Waf(security::WafOp::SetDomains { user: a(), domains, on: false }))).unwrap();
    let days = Some(web::Choice::Own(12));
    s.any(AnyOp::Stats(stats::Op::SetArchive { account: a(), archive: Some(true), only_this_month: None, days }))
        .unwrap();
    with_list(s);
}

fn with_list(s: &Server) {
    let (a, list) = (|| "bob".to_owned(), || "news@bob.example".to_owned());
    let run = |op| drop(s.any(AnyOp::Lists(op)).unwrap());
    let settings = lists::Change {
        title: Some("News of Bob".into()),
        subject_prefix: Some("[news]".into()),
        joins: Some(lists::Joins::Both),
        welcome: Some(false),
        password: Some(Secret("a-Password-for-posts1".into())),
        ..lists::Change::default()
    };
    run(lists::Op::Create { account: a(), list: list(), settings });
    let add = |role, addresses: Vec<String>| {
        run(lists::Op::AddMembers { account: a(), list: list(), role, addresses, how: lists::Joining::Silent });
    };
    // More than fit in one page or one call. One begins like the account's own names.
    (0..6).for_each(|n| add(lists::Role::Member, (0..90).map(|i| format!("m{n}-{i}@else.example")).collect()));
    add(lists::Role::Member, vec!["bob_smith@else.example".into()]);
    add(lists::Role::Owner, vec!["boss@else.example".into()]);
    let change = lists::MemberChange::Posts(Some(lists::Posts::Hold));
    run(lists::Op::SetMember { account: a(), list: list(), address: "m0-1@else.example".into(), change });
    let own = s.panel.lock().system.lists.0.lock().unwrap().lists["news@bob.example"].people[0].1.address.clone();
    run(lists::Op::RemoveMember { account: a(), list: list(), role: lists::Role::Owner, address: own });
}

/// What `with_settings` made.
fn settings(s: &Server, user: &str) -> serde_json::Value {
    let mut p = s.panel.lock();
    let r = serde_json::to_value(pack::record(&mut p, user, &Skip::default()).unwrap()).unwrap();
    drop(p);
    let mut lists = serde_json::to_value(crate::lists::copy::export(&s.panel, user).unwrap()).unwrap();
    // No server tells the password, so a restore only says that it is gone.
    lists.as_object_mut().into_iter().flatten().for_each(|(_, l)| l["had_password"] = false.into());
    let parts = ["ftp", "cron", "web", "security", "logs"].iter().map(|n| (n.to_string(), r[n].clone()));
    parts.chain([("lists".into(), lists)]).collect()
}

/// The records of WordPress, repositories and apps, without the numbers that every server gives itself.
fn software(s: &Server, user: &str) -> serde_json::Value {
    let mut all = serde_json::to_value(crate::apps::copy::export(&s.panel.lock(), user)).unwrap();
    all["sites"].as_array_mut().unwrap().iter_mut().for_each(|s| s["id"] = 0.into());
    all
}

fn move_to(from: &Server, to: &Server, path: &str) -> String {
    let _ = from;
    let name = Path::new(path).file_name().unwrap();
    fs(&to.dir.path().join("incoming"));
    let new = to.dir.path().join("incoming").join(name);
    std::fs::copy(path, &new).unwrap();
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
    new.display().to_string()
}

#[test]
fn an_account_moves_with_everything() {
    let old = furnished();
    let job = old.pack("bob");
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    assert!(job.file.ends_with("cpmove-bob.tar.gz") && job.bytes > 0);

    let new = Server::new();
    let path = move_to(&old, &new, &job.file);
    new.panel.with_system(|x| x.domains.folders.extend(["/home/bob/code".into()]));
    let job = new.restore(&path, Options::default());
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    assert_eq!(job.user, "bob");
    let bad: Vec<_> = job.findings.iter().filter(|f| matches!(f.result, Outcome::Failed)).collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let about: Vec<_> = job.findings.iter().filter(|f| f.module == "MailingLists").collect();
    assert!(about.len() == 2 && about[0].text.contains("password"), "{about:#?}");

    let home = new.home("bob");
    let index = home.join("public_html/index.html");
    assert_eq!(std::fs::read_to_string(&index).unwrap(), "hello");
    assert_eq!(std::fs::metadata(&index).unwrap().permissions().mode() & 0o7777, 0o755);
    assert_eq!(std::fs::read_to_string(home.join("public_html/same.html")).unwrap(), "hello");
    assert_eq!(std::fs::read_link(home.join("link")).unwrap(), Path::new("/etc/passwd"));
    assert_eq!(std::fs::read_to_string(home.join("mail/bob.example/info/1")).unwrap(), "a message");
    let filled = std::fs::read_to_string(new.dir.path().join("root/databases/bob_shop")).unwrap();
    assert!(filled.contains("content of bob_shop"));

    let (before, after) = (old.panel.lock().store.state.clone(), new.panel.lock().store.state.clone());
    let text = |x: &dyn erased::Text| x.text();
    assert_eq!(text(&before.domains), text(&after.domains));
    assert_eq!(text(&before.db), text(&after.db));
    assert_eq!(text(&before.mail.accounts), text(&after.mail.accounts));
    assert_eq!(before.accounts["bob"].contact_email, after.accounts["bob"].contact_email);
    old.panel.with_system(|a| {
        new.panel.with_system(|b| {
            assert_eq!(a.users["bob"], b.users["bob"]);
            let hash = |s: &FakeSystem| crate::db::System::db_user_hash(s, "bob_web").ok().flatten();
            assert!(hash(a).is_some() && hash(a) == hash(b) && a.db.users.len() == b.db.users.len());
            assert_eq!(a.db.grants, b.db.grants);
            assert_eq!(b.pg.users["bob_clerk"], (PG_HASH.to_owned(), false));
            assert_eq!(a.pg.databases.keys().collect::<Vec<_>>(), b.pg.databases.keys().collect::<Vec<_>>());
            assert!(b.pg.access.contains(&(b.pg.databases["bob_stock"].clone(), "bob_clerk".into())));
            assert!(!a.db.hosts.is_empty() && a.db.hosts == b.db.hosts);
            let zone = |z: &str| {
                z.lines()
                    .filter(|l| !l.contains("SOA") && !l.contains("serial"))
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            };
            assert_eq!(a.dns.zones.keys().collect::<Vec<_>>(), b.dns.zones.keys().collect::<Vec<_>>());
            for (name, text) in &a.dns.zones {
                let (x, y) = (zone(text), zone(&b.dns.zones[name]));
                assert_eq!(x.len(), y.len(), "{name}\n{text}\n{}", b.dns.zones[name]);
            }
        })
    });
    let settings_before = settings(&old, "bob");
    assert_eq!(settings_before, settings(&new, "bob"));
    assert!(settings_before.as_object().unwrap().values().all(|v| !v.is_null()), "{settings_before:#}");
    let list = &settings_before["lists"]["news@bob.example"];
    assert_eq!((list["members"].as_object().unwrap().len(), &list["account_is_owner"]), (541, &false.into()));
    assert_eq!(settings_before["web"]["settings"]["date.timezone"], "\"Europe/Athens\"");
    let published = |s: &Server| {
        let mut found = None;
        s.panel.with_system(|x| found = x.sites.get("bob").cloned());
        found.unwrap()
    };
    let (a, b) = (published(&old), published(&new));
    assert_eq!((a.php, a.websites[1].web.clone()), (b.php, b.websites[1].web.clone()));
    assert_eq!(a.websites[1].security, b.websites[1].security);
    let moved = software(&old, "bob");
    assert_eq!(moved, software(&new, "bob"));
    assert!(moved["repositories"]["/home/bob/code"]["source"]["url"] == "https://code.example/x.git");
    assert!(moved["apps"][0]["environment"]["KEY"] == "app-secret" && !moved["sites"].as_array().unwrap().is_empty());
    let folder = new.dir.path().join("root/databases");
    let filled = std::fs::read_to_string(folder.join("bob_panelkeel_restore")).unwrap();
    assert!(filled.contains("content of bob_stock"));
    // Nothing is left behind.
    assert_eq!(std::fs::read_dir(new.dir.path().join("state/backup/work")).unwrap().count(), 0);

    let again = new.restore(&path, Options::default());
    assert_eq!(again.stage, Stage::Failed);
    assert!(again.problem.contains("exists already"));
    let over = new.restore(&path, Options { overwrite: true, ..Options::default() });
    assert_eq!(over.stage, Stage::Done, "{}", over.problem);
    assert_eq!(software(&old, "bob"), software(&new, "bob"));
    assert_eq!(settings_before, settings(&new, "bob"));
}

/// Its address belongs to the old server, so records with it cannot stay as they are.
#[test]
fn an_ipv6_address_stays_with_its_server() {
    use panelkeel_proto::ipv6;
    let give = |s: &Server, range: &str| {
        let add = ipv6::Op::AddRange { name: "web".into(), range: range.into(), available: true, note: String::new() };
        s.any(AnyOp::Ipv6(add)).unwrap();
        let enable = ipv6::Op::Enable { users: vec!["bob".into()], range: "web".into() };
        let AnyReply::Ipv6(ipv6::Reply::Enabled { failures, .. }) = s.any(AnyOp::Ipv6(enable)).unwrap() else {
            panic!()
        };
        assert!(failures.is_empty(), "{failures:?}");
    };
    let zone = |s: &Server| {
        let mut text = String::new();
        s.panel.with_system(|x| text = x.dns.zones["bob.example"].clone());
        text
    };
    let old = Server::new();
    old.create("bob");
    give(&old, "2001:db8:1::/64");
    assert!(zone(&old).contains("2001:db8:1::1"));
    let job = old.pack("bob");

    let new = Server::new();
    let path = move_to(&old, &new, &job.file);
    let job = new.restore(&path, Options::default());
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    assert!(!zone(&new).contains("AAAA"), "{}", zone(&new));
    assert!(job.findings.iter().any(|f| f.text.contains("old IPv6 address")), "{:#?}", job.findings);

    // An account that has an address here gets its records with this one.
    give(&new, "2001:db8:2::/64");
    let job = new.restore(&path, Options { overwrite: true, ..Options::default() });
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    let text = zone(&new);
    assert!(text.contains("2001:db8:2::1") && !text.contains("2001:db8:1::1"), "{text}");
}

mod erased {
    pub trait Text {
        fn text(&self) -> String;
    }
    impl<T: serde::Serialize> Text for T {
        fn text(&self) -> String {
            serde_json::to_string_pretty(self).unwrap()
        }
    }
}

#[test]
fn another_name_changes_what_depends_on_it() {
    let old = furnished();
    let path = old.pack("bob").file;
    let new = Server::new();
    let path = move_to(&old, &new, &path);
    new.panel.with_system(|x| x.domains.folders.extend(["/home/robert/code".into()]));
    let options = Options { user: Some("robert".into()), restricted: true, ..Options::default() };
    let job = new.restore(&path, options);
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    let state = new.panel.lock().store.state.clone();
    assert!(state.accounts.contains_key("robert") && !state.accounts.contains_key("bob"));
    assert!(!state.accounts["robert"].limits.shell);
    let moved = software(&new, "robert");
    assert!(
        moved["repositories"].get("/home/robert/code").is_some() && moved["apps"][0]["path"] == "/home/robert/code"
    );
    let found = settings(&new, "robert");
    assert!(found["cron"].as_str().unwrap().contains("@daily /home/robert/run\n"), "{found:#}");
    assert_eq!(found["ftp"]["web@bob.example"]["dir"], "public_html");
    // The archive is not trusted, so it does not decide how many processes there are.
    assert_eq!(found["web"]["websites"]["shop.bob.example"]["version"], "8.1");
    assert!(found["web"]["websites"]["shop.bob.example"]["pool"]["max_children"].is_null());
    new.panel.with_system(|s| {
        assert_eq!(s.db.databases.iter().collect::<Vec<_>>(), ["robert_shop"]);
        assert!(s.db.users.contains_key("robert_web"));
    });
}

/// Rita is a reseller with a feature list of her own.
fn with_rita(s: &Server) {
    s.create("rita");
    s.any(AnyOp::Resellers(resellers::Op::Add { user: "rita".into(), own_itself: false })).unwrap();
    let settings = [("mysql".to_owned(), true)].into();
    let list = features::Op::WriteList { name: "rita_list".into(), settings, write: features::Write::Any };
    s.any(AnyOp::Features(list)).unwrap();
}

#[test]
fn owner_and_features_come_back_where_they_exist() {
    let old = furnished();
    with_rita(&old);
    let give = |owner: &str| {
        let op = resellers::Op::SetOwner { user: "bob".into(), owner: owner.into() };
        old.any(AnyOp::Resellers(op)).unwrap();
    };
    give("rita");
    let mut limits = old.panel.lock().store.state.accounts["bob"].limits.clone();
    limits.feature_list = "rita_list".into();
    let op = quota::Op::Modify {
        user: "bob".into(),
        limits: Box::new(limits),
        contact_email: String::new(),
        created_at: None,
    };
    old.any(AnyOp::Quota(op)).unwrap();
    let settings = [("zoneedit".to_owned(), Some(false))].into();
    old.any(AnyOp::Features(features::Op::SetOverrides { user: "bob".into(), settings })).unwrap();
    let path = old.pack("bob").file;

    let after = |known: bool, restricted: bool, path: &str| {
        let new = Server::new();
        // Other numbers than on the old server.
        new.create("zoe");
        if known {
            with_rita(&new);
        }
        let job = new.restore(&move_to(&old, &new, path), Options { restricted, ..Options::default() });
        assert_eq!(job.stage, Stage::Done, "{}", job.problem);
        let state = new.panel.lock().store.state.clone();
        let bob = &state.accounts["bob"];
        let changed =
            job.findings.iter().filter(|f| f.result == Outcome::Altered && f.module != "MailingLists").count();
        let off = crate::features::overrides(&state, "bob") == [("zoneedit".to_owned(), false)].into();
        assert_ne!(bob.uid, old.panel.lock().store.state.accounts["bob"].uid);
        (bob.owner.clone(), bob.limits.feature_list.clone(), off, changed > 0)
    };
    assert_eq!(after(true, false, &path), ("rita".into(), "rita_list".into(), true, false));
    assert_eq!(after(false, false, &path), ("root".into(), "default".into(), true, true));
    assert_eq!(after(true, true, &path), ("root".into(), "default".into(), false, true));

    give("bob");
    let path = old.pack("bob").file;
    assert_eq!(after(true, false, &path).0, "bob");
    // What a reseller may do is not in the archive, and that is said.
    old.any(AnyOp::Resellers(resellers::Op::Add { user: "bob".into(), own_itself: true })).unwrap();
    let new = Server::new();
    let job = new.restore(&move_to(&old, &new, &old.pack("bob").file), Options::default());
    assert!(job.findings.iter().any(|f| f.text.contains("reseller privileges")), "{:?}", job.findings);
    assert!(!crate::resellers::is_reseller(&new.panel.lock().store.state, "bob"));
}

#[test]
fn a_namesake_sees_nothing_of_the_one_before() {
    let s = furnished();
    s.run(Lane::Server, Op::Run { force: true });
    let path = || "/public_html/index.html".to_owned();
    let versions = || {
        let Reply::Versions(v) = s.root(Op::Versions { account: "bob".into(), path: path() }).unwrap() else {
            panic!()
        };
        v
    };
    let set = versions()[0].set.id();
    let later = || s.panel.lock().store.state.accounts.get_mut("bob").unwrap().created_at += 60;
    s.any(AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    s.create("bob");
    later();
    assert!(versions().is_empty());
    let Reply::Folder(found) = s.root(Op::Folder { account: "bob".into(), path: "/public_html".into() }).unwrap()
    else {
        panic!()
    };
    assert!(found.iter().all(|f| f.name != "same.html"), "{found:?}");
    let restore = Op::RestoreFile { account: "bob".into(), path: path(), set: set.clone(), overwrite: true };
    assert!(matches!(s.root(restore), Err(Failure::Rejected(m)) if m.contains("no such backup")));

    // When the administrator brings the first one back, the files are its own again.
    s.any(AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    s.root(Op::StartRestores).unwrap();
    let restore = Restore { user: "bob".into(), set, from: "local".into(), options: Options::default() };
    let job = s.run(Lane::Restores, Op::QueueRestore(restore));
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    assert_eq!(versions().len(), 1);
}

/// An archive with this record, and with entries that nobody honest would write.
fn hostile(
    s: &Server,
    name: &str,
    change: impl FnOnce(&mut serde_json::Value),
    more: impl FnOnce(&mut Writer<Vec<u8>>),
) -> String {
    let record = {
        let mut p = s.panel.lock();
        let mut r = serde_json::to_value(pack::record(&mut p, "bob", &Skip::default()).unwrap()).unwrap();
        change(&mut r);
        serde_json::to_vec(&r).unwrap()
    };
    let mut w = Writer::new(Vec::new(), "x");
    w.text(pack::RECORD, &record).unwrap();
    more(&mut w);
    fs(&s.dir.path().join("incoming"));
    let path = s.dir.path().join("incoming").join(name);
    std::fs::write(&path, w.finish().unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path.display().to_string()
}

#[test]
fn hostile_archives_do_no_harm() {
    let s = furnished();
    s.create("alice");
    let secret = s.home("alice").join("secret");
    std::fs::write(&secret, "alice's").unwrap();
    s.any(AnyOp::Db(db::Op::CreateDatabase { account: "alice".into(), name: "alice_db".into(), prefix_size: 16 }))
        .unwrap();
    let before = s.panel.lock().store.state.clone();

    let mut stolen = String::new();
    s.panel.with_system(|x| stolen = x.dns.zones["alice.example"].replace("192.0.2.1", "192.0.2.66"));
    assert!(stolen.contains("192.0.2.66"));
    let rename = Options { user: Some("mallory".into()), ..Options::default() };
    let path = hostile(
        &s,
        "one.tar",
        |r| {
            r["domain"] = "mallory.example".into();
            r["dns"] = serde_json::json!({"alice.example": stolen, "mallory.example": "x. IN A"});
            r["databases"] = serde_json::json!({
                "databases": {"alice_db": {"charset": "utf8`; DROP", "collation": "x", "grants": {"root": ["ALL PRIVILEGES"]}}, "mysql": {}},
                "users": {"root": null, "alice_x": null},
            });
            r["owner"] = "alice".into();
            r["ftp"] = serde_json::json!({
                "x@alice.example": {"hash": HASH, "dir": "", "quota_mb": 0},
                "up@mallory.example": {"hash": HASH, "dir": "../alice", "quota_mb": 0},
                "line@mallory.example": {"hash": "x\nuid:0", "dir": "", "quota_mb": 0},
            });
            let list = |members| {
                serde_json::json!({
                    "settings": {
                        "title": "x", "description": "", "subject_prefix": "", "advertised": true, "joins": "confirm",
                        "members_posts": "accept", "others_posts": "accept", "reply_to_list": false, "welcome": true,
                        "largest_post": 0,
                    },
                    "owners": ["x\ny@else.example"], "account_is_owner": false, "members": members, "stopped": 0,
                    "had_password": false,
                })
            };
            r["lists"] = serde_json::json!({
                "all@alice.example": list(serde_json::json!({})),
                "info-owner@mallory.example": list(serde_json::json!({})),
                "own@mallory.example": list(serde_json::json!({
                    "news@bob.example": null, "a&b=c\r\n@else.example": "accept", "good@else.example": "hold",
                })),
            });
            r["cron"] = format!("* * * * * {}\n", "x".repeat(5000)).into();
            r["web"] = serde_json::json!({
                "settings": {"open_basedir": "/", "date.timezone": "UTC\"\nphp_admin_value[open_basedir] = /", "disable_functions": ""},
                "websites": {
                    "alice.example": {"version": "8.1"},
                    "mallory.example": {"version": "9/../x", "pool": {"settings": {"open_basedir": {"value": "/", "fixed": true}}}},
                },
                "hotlinks": {"allowed": [], "endings": ["jpg\"\nInclude /etc/passwd"], "target": "x", "allow_direct": true},
            });
            r["security"] = serde_json::json!({"waf_off": ["alice.example"]});
            r["logs"] = serde_json::json!({"on": true, "days": 99999});
            let site = &mut r["apps"]["sites"][0];
            site["domain"] = "mallory.example".into();
            site["database"] = "alice_db".into();
            site["path"] = "/home/alice/public_html".into();
            let mut other = site.clone();
            other["domain"] = "alice.example".into();
            r["apps"]["sites"].as_array_mut().unwrap().push(other);
            let code = r["apps"]["repositories"]["/home/bob/code"].clone();
            r["apps"]["repositories"] =
                serde_json::json!({"/home/alice/code": code.clone(), "/home/bob/../alice/x": code});
            let app = &mut r["apps"]["apps"][0];
            app["path"] = "/home/alice/code".into();
            let mut other = app.clone();
            (app["domain"], other["domain"]) = ("mallory.example".into(), "alice.example".into());
            r["apps"]["apps"].as_array_mut().unwrap().push(other);
        },
        |w| {
            let mut run = Entry::new("homedir/run", Kind::File, 0);
            run.mode = 0o6755;
            w.put(&run, &mut std::io::empty()).unwrap();
            let mut link = Entry::new("homedir/way", Kind::Link, 0);
            link.target = "../alice".into();
            w.put(&link, &mut std::io::empty()).unwrap();
            w.put(&Entry::new("homedir/way/secret", Kind::File, 4), &mut &b"evil"[..]).unwrap();
            let mut hard = Entry::new("homedir/hard", Kind::HardLink, 0);
            hard.target = "../../etc/passwd".into();
            w.put(&hard, &mut std::io::empty()).unwrap();
            w.text("mysql/mysql.sql", b"DROP TABLE user").unwrap();
            w.text("mysql/alice_db.sql", b"evil").unwrap();
        },
    );
    let job = s.restore(&path, rename.clone());
    let after = s.panel.lock().store.state.clone();
    let text = |x: &dyn erased::Text| x.text();
    assert_eq!(text(&before.accounts["alice"]), text(&after.accounts["alice"]));
    assert_eq!(text(&after.db).matches("\"alice\"").count(), 1);
    let got = settings(&s, "mallory");
    assert_eq!(
        (got["ftp"].to_string().as_str(), &got["cron"], &got["logs"]),
        ("{}", &().into(), &().into()),
        "{got:#}"
    );
    assert!(got["web"]["hotlinks"].is_null() && got["web"]["websites"]["alice.example"].is_null(), "{got:#}");
    let own = &got["web"]["websites"]["mallory.example"];
    assert!(own["version"].is_null() && own["pool"]["settings"] == serde_json::json!({}), "{got:#}");
    assert_eq!(got["web"]["settings"], serde_json::json!({}), "{got:#}");
    assert_eq!(got["security"], serde_json::json!({"blocked": [], "waf_off": []}));
    let lists = got["lists"].as_object().unwrap();
    assert_eq!(lists.keys().collect::<Vec<_>>(), ["own@mallory.example"]);
    let own = &lists["own@mallory.example"];
    assert_eq!(own["members"], serde_json::json!({"good@else.example": "hold"}));
    assert!(own["owners"] == serde_json::json!([]) && own["account_is_owner"] == true, "{own:#}");
    let got = software(&s, "mallory");
    assert_eq!(got["sites"].as_array().unwrap().len(), 1, "{got:#}");
    assert!(got["sites"][0]["database"].is_null() && got["repositories"] == serde_json::json!({}), "{got:#}");
    assert!(got["sites"][0]["path"].as_str().unwrap().starts_with("/home/mallory/") && got["apps"][0].is_null());
    s.panel.with_system(|sys| {
        assert!(!sys.db.users.contains_key("root") && !sys.db.users.contains_key("alice_x"), "{:?}", sys.db.users);
        assert!(!sys.dns.zones["alice.example"].contains("192.0.2.66"));
    });
    let dangerous = job.findings.iter().filter(|f| f.result == Outcome::Dangerous).count();
    assert!(dangerous >= 2, "{:#?}", job.findings);
    let mode = std::fs::metadata(s.home("mallory").join("run")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o755);
    let filled = std::fs::read_dir(s.dir.path().join("root/databases")).map(|d| d.count()).unwrap_or(0);
    assert_eq!(filled, 0, "nothing was loaded: {:#?}", job.findings);
    // As a real user, tar could not write there either. Here it may, so only the paths count.
    assert!(job.stage == Stage::Failed || job.findings.iter().any(|f| f.result == Outcome::Failed), "{job:#?}");

    // Paths out of the archive end the restore before anything is made.
    for bad in ["../../etc/cron.d/x", "/etc/passwd"] {
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..bad.len()].copy_from_slice(bad.as_bytes());
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        let mut bytes = h.as_bytes().to_vec();
        bytes.extend([0; 1024]);
        let path = s.dir.path().join("incoming/two.tar");
        std::fs::write(&path, bytes).unwrap();
        let job = s.restore(&path.display().to_string(), Options { user: Some("eve".into()), ..Options::default() });
        assert_eq!(job.stage, Stage::Failed);
        assert!(!s.panel.lock().store.state.accounts.contains_key("eve"));
    }
    // Without a record, or with a name that is none.
    let path = s.dir.path().join("incoming/three.tar");
    std::fs::write(&path, [0; 1024]).unwrap();
    assert_eq!(s.restore(&path.display().to_string(), Options::default()).stage, Stage::Failed);
    let path = hostile(&s, "four.tar", |r| r["user"] = "../root".into(), |_| ());
    assert_eq!(s.restore(&path, Options::default()).stage, Stage::Failed);
    let path = hostile(&s, "five.tar", |r| r["user"] = "root".into(), |_| ());
    assert_eq!(s.restore(&path, Options { overwrite: true, ..Options::default() }).stage, Stage::Failed);
    // A home directory that belongs to somebody else.
    let path = hostile(&s, "six.tar", |r| r["domain"] = "alice.example".into(), |_| ());
    let job = s.restore(&path, Options { user: Some("eve".into()), ..Options::default() });
    assert_eq!(job.stage, Stage::Failed);
}

#[test]
fn the_schedule_keeps_what_it_should() {
    let s = furnished();
    s.create("alice");
    s.root(Op::SetAccount { user: Some("alice".into()), enabled: Some(false) }).unwrap();
    assert!(s.root(Op::Run { force: false }).is_err(), "it is switched off");
    let job = s.run(Lane::Server, Op::Run { force: true });
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    let Reply::Sets(sets) = s.root(Op::Sets).unwrap() else { panic!() };
    assert_eq!(sets.len(), 1);
    assert_eq!((&sets[0].users, sets[0].complete), (&vec!["bob".to_owned()], true));

    // Older ones of ours go, and folders of others stay.
    let folder = PathBuf::from(s.path("backup"));
    for day in 1..=6 {
        let set = Set { date: format!("2020-01-0{day}"), ..sets[0].clone() };
        fs(&folder.join(&set.date).join("accounts"));
        std::fs::write(folder.join(&set.date).join(".panelkeel.json"), serde_json::to_vec(&set).unwrap()).unwrap();
    }
    fs(&folder.join("2019-01-01"));
    s.run(Lane::Server, Op::Run { force: true });
    let Reply::Sets(sets) = s.root(Op::Sets).unwrap() else { panic!() };
    let dates: Vec<&str> = sets.iter().map(|s| s.date.as_str()).collect();
    assert_eq!(dates[..4], ["2020-01-03", "2020-01-04", "2020-01-05", "2020-01-06"]);
    assert_eq!(dates.len(), 5);
    assert!(folder.join("2019-01-01").exists());

    // A database that cannot be read makes the backup incomplete, and it says so.
    s.panel.with_system(|x| x.backup.broken = vec!["bob_shop".into()]);
    let job = s.run(Lane::Server, Op::Run { force: true });
    assert!(job.problem.contains("bob"), "{}", job.problem);
    s.panel.with_system(|x| x.backup.broken.clear());

    // From the queue, over the account.
    let today = dates.last().unwrap().to_string();
    std::fs::remove_file(s.home("bob").join("public_html/index.html")).unwrap();
    let options = Options { overwrite: true, ..Options::default() };
    let restore = Restore { user: "bob".into(), set: today, from: "local".into(), options };
    assert!(s.root(Op::QueueRestore(Restore { user: "alice".into(), ..restore.clone() })).is_err());
    s.root(Op::QueueRestore(restore.clone())).unwrap();
    assert!(!s.panel.run_next_job(Lane::Restores), "it waits until the queue is started");
    s.root(Op::StartRestores).unwrap();
    assert!(s.panel.run_next_job(Lane::Restores));
    let job = s.last();
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    assert!(s.home("bob").join("public_html/index.html").exists());
    assert!(!s.panel.run_next_job(Lane::Restores));
    s.root(Op::QueueRestore(restore)).unwrap();
    s.root(Op::ClearRestores(Clear::Pending)).unwrap();
    assert!(s.root(Op::ClearRestores(Clear::PendingOf("bob".into()))).is_err());
}

#[test]
fn customers_save_and_restore_parts() {
    let s = furnished();
    s.create("alice");
    let a = || "bob".to_owned();
    let job = s.run(
        Lane::Customers,
        Op::BackUpAccount { account: a(), to: To::Home, home: true, email: "me@else.example".into() },
    );
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    s.panel.with_system(|x| assert!(x.mail.sent.iter().any(|m| m.contains("complete")), "{:?}", x.mail.sent));
    let Reply::Archives(all) = s.root(Op::Archives { account: a() }).unwrap() else { panic!() };
    assert_eq!(all.len(), 1);
    let name = all[0].name.clone();
    let file = s.home("bob").join(&name);
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

    let download = |account: &str, what| {
        let op = AnyOp::Backup(Op::Download { account: account.into(), what });
        let (outcome, file) = s.panel.handle_with_file(Request { auth: Auth::LocalRoot, op }, true);
        outcome.map(|_| {
            let mut bytes = Vec::new();
            file.unwrap().read_to_end(&mut bytes).unwrap();
            bytes
        })
    };
    assert_eq!(download("bob", Download::Archive(name.clone())).unwrap(), std::fs::read(&file).unwrap());
    assert!(download("alice", Download::Archive(name.clone())).is_err());
    assert!(download("alice", Download::Database("bob_shop".into())).is_err());
    assert!(download("alice", Download::Forwarders("bob.example".into())).is_err());
    let plain = |bytes: Vec<u8>| {
        let mut text = String::new();
        flate2::read::GzDecoder::new(&bytes[..]).read_to_string(&mut text).unwrap();
        text
    };
    let dump = download("bob", Download::Database("bob_shop".into())).unwrap();
    assert!(plain(dump.clone()).contains("content of bob_shop"));
    let forwarders = download("bob", Download::Forwarders("bob.example".into())).unwrap();
    assert_eq!(plain(forwarders.clone()), "x@bob.example: y@else.example\n");
    let filters = download("bob", Download::Filters).unwrap();
    let home = download("bob", Download::Home).unwrap();

    // Everything goes back in.
    let put = |name: &str, bytes: &[u8]| std::fs::write(s.home("bob").join(name), bytes).unwrap();
    put("bob_shop.sql.gz", &dump);
    put("bob_new.sql", b"CREATE TABLE t (a int);\n");
    put("f.gz", &forwarders);
    put("g.gz", &filters);
    put("h.tar.gz", &home);
    let restore = |part, into: Option<&str>, files: &[&str]| {
        let files = files.iter().map(ToString::to_string).collect();
        s.root(Op::RestorePart { account: a(), part, into: into.map(Into::into), files, timeout: 60 })
    };
    s.any(AnyOp::Mail(mail::Op::DeleteForwarder {
        account: a(),
        address: "x@bob.example".into(),
        to: "y@else.example".into(),
    }))
    .unwrap();
    restore(Part::Forwarders, None, &["/home/bob/f.gz"]).unwrap();
    assert!(s.panel.lock().mail_of("bob").forwarders.contains_key("x@bob.example"));
    restore(Part::Filters, None, &["g.gz"]).unwrap();
    restore(Part::Databases, None, &["bob_shop.sql.gz", "bob_new.sql"]).unwrap();
    assert_eq!(
        std::fs::read_to_string(s.dir.path().join("root/databases/bob_new")).unwrap(),
        "CREATE TABLE t (a int);\n"
    );
    put("alice_db.sql", b"x");
    // A name that is not the account's is refused.
    let _ = restore(Part::Databases, None, &["alice_db.sql"]);
    s.panel.with_system(|x| assert!(!x.db.databases.contains("alice_db"), "{:?}", x.db.databases));
    std::fs::remove_file(s.home("bob").join("public_html/index.html")).unwrap();
    std::fs::set_permissions(s.home("bob").join("public_html/same.html"), std::fs::Permissions::from_mode(0o644))
        .unwrap();
    restore(Part::Files, Some("/home/bob/copy"), &["h.tar.gz"]).unwrap();
    assert_eq!(std::fs::read_to_string(s.home("bob").join("copy/public_html/index.html")).unwrap(), "hello");
    // The full backup too, which has its files in a folder of their own.
    restore(Part::Files, Some("full"), &[&name]).unwrap();
    assert!(s.home("bob").join("full/public_html/index.html").exists());
    assert!(!s.home("bob").join("full/mysql").exists());
    // Nothing outside the home directory is read, also not by a link.
    std::fs::write(s.home("alice").join("a.sql"), "x").unwrap();
    symlink(s.home("alice").join("a.sql"), s.home("bob").join("b.sql")).unwrap();
    for bad in ["b.sql", "../alice/a.sql", "missing.sql", "/etc/passwd"] {
        assert!(restore(Part::Databases, None, &[bad]).is_err(), "{bad}");
    }
}

#[test]
fn single_files_come_back() {
    let s = furnished();
    s.run(Lane::Server, Op::Run { force: true });
    let a = || "bob".to_owned();
    std::fs::remove_file(s.home("bob").join("public_html/index.html")).unwrap();
    let Reply::Folder(found) = s.root(Op::Folder { account: a(), path: "/public_html/".into() }).unwrap() else {
        panic!()
    };
    let names: Vec<_> = found.iter().map(|f| (f.name.as_str(), f.kind, f.now)).collect();
    assert_eq!(names, [("index.html", FileKind::File, None), ("same.html", FileKind::File, Some(FileKind::File))]);
    let Reply::Folder(top) = s.root(Op::Folder { account: a(), path: "/".into() }).unwrap() else { panic!() };
    assert!(top.iter().all(|f| f.name != "mail") && top.iter().any(|f| f.kind == FileKind::Symlink), "{top:?}");
    let path = "/public_html/index.html";
    let Reply::Versions(v) = s.root(Op::Versions { account: a(), path: path.into() }).unwrap() else { panic!() };
    assert_eq!((v.len(), v[0].bytes, v[0].exists), (1, 5, false));
    let set = v[0].set.id();
    let restore = |path: &str, overwrite| {
        s.root(Op::RestoreFile { account: a(), path: path.into(), set: set.clone(), overwrite })
    };
    restore(path, false).unwrap();
    assert_eq!(std::fs::read_to_string(s.home("bob").join("public_html/index.html")).unwrap(), "hello");
    assert!(restore(path, false).is_err(), "it exists");
    assert!(
        restore("/mail", true).is_err() && restore("/nothing", true).is_err() && restore("/../alice", true).is_err()
    );
}

#[test]
fn only_administrators_and_owners_may() {
    let s = furnished();
    s.create("alice");
    let bob = s.panel.lock().store.state.accounts["bob"].uid;
    let as_bob = |op| s.panel.handle_local_user(Request { auth: Auth::LocalUser, op: AnyOp::Backup(op) }, bob);
    let a = || "alice".to_owned();
    let place = Place::Local { path: "/x".into() };
    let restore =
        Restore { user: "bob".into(), set: "2026-01-01".into(), from: "local".into(), options: Options::default() };
    for op in [
        Op::Settings,
        Op::ChangeSettings(Box::default()),
        Op::Run { force: true },
        Op::Accounts,
        Op::SetAccount { user: Some("bob".into()), enabled: None },
        Op::Sets,
        Op::Destinations,
        Op::AddDestination(Box::new(Destination {
            id: String::new(),
            name: "x".into(),
            disabled: false,
            reason: String::new(),
            place,
            timeout: 30,
            host_key: String::new(),
        })),
        Op::RemoveDestination { id: "x".into() },
        Op::ValidateDestination { id: "x".into(), disable: true },
        Op::Transfers,
        Op::Sent,
        Op::Pack { user: "bob".into(), folder: None, compress: true, skip: Skip::default() },
        Op::QueueRestore(restore),
        Op::StartRestores,
        Op::ClearRestores(Clear::All),
        Op::RestoreArchive { path: "/x".into(), options: Options::default(), delete: true },
        Op::Jobs { kinds: vec![] },
        Op::Log { id: "x".into() },
        Op::Archives { account: a() },
        Op::BackUpAccount { account: a(), to: To::Home, home: true, email: String::new() },
        Op::Progress { account: a() },
        Op::ForgetProgress { account: a() },
        Op::RestorePart { account: a(), part: Part::Files, into: None, files: vec!["x".into()], timeout: 0 },
        Op::Folder { account: a(), path: "/".into() },
        Op::Versions { account: a(), path: "/".into() },
        Op::RestoreFile { account: a(), path: "/x".into(), set: "2026-01-01".into(), overwrite: true },
        Op::Download { account: a(), what: Download::Home },
        Op::Agent(AgentOp::Next),
    ] {
        let name = format!("{op:?}");
        assert!(matches!(as_bob(op), Err(Failure::MissingPrivilege(_) | Failure::AccessDenied)), "{name}");
    }
    assert!(as_bob(Op::Archives { account: "bob".into() }).is_ok());
    // The carrier's operations count only on its own socket.
    let agent = |auth, op| s.panel.handle_transport(Request { auth, op }).0;
    assert!(agent(Auth::Transport, AnyOp::Backup(Op::Settings)).is_err());
    assert!(agent(Auth::LocalRoot, AnyOp::Backup(Op::Agent(AgentOp::Next))).is_err());
    let op = AnyOp::Backup(Op::Agent(AgentOp::Finished { id: 1, problem: None, host_key: None }));
    assert!(agent(Auth::Transport, op).is_err());
    let fake = Request { auth: Auth::Transport, op: AnyOp::Backup(Op::Settings) };
    assert!(matches!(s.panel.handle(fake, true), Err(Failure::AccessDenied)));
}

/// Plays the program that carries backups: puts files in a folder, and fails while `down` is set.
fn carrier(s: &Server, down: Arc<std::sync::atomic::AtomicBool>) {
    let (panel, store) = (s.panel.clone(), s.dir.path().join("far"));
    std::thread::spawn(move || {
        loop {
            let ask = |op| panel.handle_transport(Request { auth: Auth::Transport, op: AnyOp::Backup(Op::Agent(op)) });
            let (Ok(AnyReply::Backup(Reply::Work(Some(w)))), file) = ask(AgentOp::Next) else { continue };
            let at = |p: &str| store.join(p);
            let done: std::io::Result<()> = (|| {
                if down.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(std::io::Error::other("it is down"));
                }
                match &w.action {
                    Action::Put { path, size } => {
                        fs(at(path).parent().unwrap());
                        let n = std::io::copy(&mut file.unwrap(), &mut File::create(at(path))?)?;
                        assert_eq!(n, *size);
                    }
                    Action::Get { path } => drop(std::io::copy(&mut File::open(at(path))?, &mut file.unwrap())?),
                    Action::Delete { path, folder: false } => std::fs::remove_file(at(path))?,
                    Action::Delete { path, folder: true } => std::fs::remove_dir(at(path))?,
                    Action::Validate | Action::Identify | Action::Ask { .. } => {}
                }
                Ok(())
            })();
            let problem = done.err().map(|e| e.to_string());
            let _ = ask(AgentOp::Finished { id: w.id, problem, host_key: Some("host ssh-ed25519 AAAA".into()) });
        }
    });
}

#[test]
fn backups_travel_and_come_back() {
    let s = furnished();
    let place = Place::Sftp {
        host: "backup.example".into(),
        port: 22,
        user: "u".into(),
        path: "x".into(),
        login: Login::Password(Secret("pw-1".into())),
    };
    let new = Destination {
        id: String::new(),
        name: "Far".into(),
        disabled: false,
        reason: String::new(),
        place,
        timeout: 30,
        host_key: String::new(),
    };
    let Reply::Id(id) = s.root(Op::AddDestination(Box::new(new))).unwrap() else { panic!() };
    let shown = || {
        let Reply::Destinations(all) = s.root(Op::Destinations).unwrap() else { panic!() };
        all[0].clone()
    };
    assert!(!serde_json::to_string(&shown()).unwrap().contains("pw-1"));
    assert!(s.root(Op::ValidateDestination { id: id.clone(), disable: false }).is_err(), "nobody carries it");
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    carrier(&s, down.clone());
    while s.root(Op::ValidateDestination { id: id.clone(), disable: true }).is_err() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(shown().host_key, "host ssh-ed25519 AAAA");
    let mut again = shown();
    again.name = "Farther".into();
    again.disabled = false;
    s.root(Op::ChangeDestination(Box::new(again))).unwrap();
    let kept = s.panel.lock().store.state.backup.destinations[&id].clone();
    assert!(matches!(kept.place, Place::Sftp { login: Login::Password(p), .. } if p.0 == "pw-1"));

    let mut settings = s.panel.lock().settings().clone();
    settings.keep_local = false;
    s.root(Op::ChangeSettings(Box::new(settings))).unwrap();
    assert!(s.root(Op::RemoveDestination { id: id.clone() }).is_err(), "backups would be nowhere");
    let job = s.run(Lane::Server, Op::Run { force: true });
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    let Reply::Sets(sets) = s.root(Op::Sets).unwrap() else { panic!() };
    assert!(sets.is_empty(), "the local copy is gone");
    let Reply::Sent(sent) = s.root(Op::Sent).unwrap() else { panic!() };
    let set = sent[&id]["bob"][0].clone();
    let Reply::Transfers(t) = s.root(Op::Transfers).unwrap() else { panic!() };
    assert_eq!((t.len(), t[0].stage), (1, Stage::Done));

    std::fs::remove_file(s.home("bob").join("link")).unwrap();
    let options = Options { overwrite: true, ..Options::default() };
    let job = s.run(Lane::Restores, Op::QueueRestore(Restore { user: "bob".into(), set, from: id, options }));
    assert_eq!(job.stage, Stage::Done, "{}", job.problem);
    assert!(s.home("bob").join("link").symlink_metadata().is_ok());

    // While it is away, the copy here stays.
    down.store(true, std::sync::atomic::Ordering::SeqCst);
    let job = s.run(Lane::Server, Op::Run { force: true });
    assert!(job.problem.contains("was kept"), "{}", job.problem);
    let Reply::Sets(sets) = s.root(Op::Sets).unwrap() else { panic!() };
    assert_eq!(sets.len(), 1);
}

#[test]
fn a_new_carrier_does_not_wait_for_the_old_one() {
    let s = Arc::new(furnished());
    let ask = |s: &Server, op| {
        s.panel.handle_transport(Request { auth: Auth::Transport, op: AnyOp::Backup(Op::Agent(op)) }).0
    };
    ask(&s, AgentOp::Hello).unwrap();
    let old = {
        let s = s.clone();
        std::thread::spawn(move || ask(&s, AgentOp::Next))
    };
    std::thread::sleep(std::time::Duration::from_millis(100));
    ask(&s, AgentOp::Hello).unwrap();
    assert!(matches!(old.join().unwrap(), Ok(AnyReply::Backup(Reply::Work(None)))), "a lost question gets no work");
    let place = Place::Ftp {
        host: "far.example".into(),
        port: 21,
        user: "u".into(),
        password: Secret("p".into()),
        path: String::new(),
        passive: true,
    };
    let to = To::Place(Box::new(place));
    s.root(Op::BackUpAccount { account: "bob".into(), to, home: false, email: String::new() }).unwrap();
    let job = {
        let s = s.clone();
        std::thread::spawn(move || s.panel.run_next_job(Lane::Customers))
    };
    assert!(matches!(ask(&s, AgentOp::Next), Ok(AnyReply::Backup(Reply::Work(Some(_))))));
    ask(&s, AgentOp::Hello).unwrap();
    job.join().unwrap();
    assert!(s.last().problem.contains("stopped in the middle"), "{}", s.last().problem);
}

#[test]
fn a_stop_in_the_middle_leaves_no_ghosts() {
    let s = furnished();
    s.root(Op::Pack { user: "bob".into(), folder: Some(s.path("state")), compress: false, skip: Skip::default() })
        .unwrap();
    s.panel.lock().save_backup(|b| b.jobs[0].job.stage = Stage::Running).unwrap();
    s.panel.start_backups();
    let job = s.last();
    assert_eq!(job.stage, Stage::Failed);
}

// ---- one website or one WordPress ----

impl Server {
    /// Runs a job of the account's websites to its end.
    fn site_job(&self, op: Op) -> Job {
        let Reply::Id(id) = self.root(op).unwrap() else { panic!() };
        assert!(self.panel.run_next_job(Lane::Sites), "there was a job");
        self.site_jobs("bob").into_iter().find(|j| j.id == id).unwrap()
    }

    fn site_jobs(&self, user: &str) -> Vec<Job> {
        let Reply::Jobs(all) = self.root(Op::SiteJobs { account: user.into() }).unwrap() else { panic!() };
        all
    }

    fn site_backups(&self) -> Vec<SiteBackup> {
        let Reply::SiteBackups(all) = self.root(Op::SiteBackups { account: "bob".into() }).unwrap() else { panic!() };
        all
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.home("bob").join(path)).unwrap_or_default()
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.home("bob").join(path);
        fs(path.parent().unwrap());
        std::fs::write(path, text).unwrap();
    }

    fn loaded(&self, database: &str) -> String {
        std::fs::read_to_string(self.dir.path().join("root/databases").join(database)).unwrap_or_default()
    }
}

fn website(name: &str) -> SiteName {
    SiteName::Website(name.into())
}

fn save(site: SiteName, databases: &[&str]) -> Op {
    let databases = databases.iter().map(ToString::to_string).collect();
    Op::BackUpSite { account: "bob".into(), site, databases, email: "me@else.example".into() }
}

fn bring_back(site: SiteName, from: &str, clean: bool, databases: Option<Vec<String>>) -> Op {
    Op::RestoreSite { account: "bob".into(), site, from: from.into(), clean, databases }
}

#[test]
fn a_website_is_saved_and_comes_back() {
    let s = furnished();
    s.create("alice");
    s.write("public_html/index.html", "old");
    s.write("public_html/a/b.txt", "deep");
    let job = s.site_job(save(website("bob.example"), &["bob_shop"]));
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    s.panel.with_system(|x| assert!(x.mail.sent.iter().any(|m| m.contains("bob.example is complete"))));
    let all = s.site_backups();
    let one = &all[0];
    assert_eq!((all.len(), &one.databases[..]), (1, &["bob_shop".to_owned()][..]));
    assert!(one.id.starts_with("bob.example-2") && one.sites.contains(&"bob.example".to_owned()), "{one:?}");
    let mode = |p: String| std::fs::metadata(s.home("bob").join(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(one.path.clone()), 0o600);
    let list = one.path.replace(".tar.gz", ".json");
    assert_eq!(mode(list.clone()), 0o600);
    // The list has no passwords, the archive has them as every full backup.
    assert!(!s.read(&list).contains("details"));
    assert!(
        !std::fs::read_dir(s.home("bob").join("website_backups"))
            .unwrap()
            .flatten()
            .any(|f| f.file_name().to_string_lossy().starts_with('.'))
    );

    // Merging keeps what is new.
    s.write("public_html/index.html", "changed");
    s.write("public_html/new.txt", "new");
    let job = s.site_job(bring_back(website("bob.example"), &one.id, false, None));
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""), "{job:?}");
    assert_eq!((s.read("public_html/index.html"), s.read("public_html/new.txt")), ("old".into(), "new".into()));
    assert!(s.loaded("bob_shop").contains("content of bob_shop"));
    // The snapshot does not, and the folder stays the same one, because the web server needs its group.
    let inode = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(s.home("bob").join("public_html")).unwrap());
    let before = inode();
    let _ = std::fs::remove_dir_all(s.dir.path().join("root/databases"));
    let job = s.site_job(bring_back(website("bob.example"), &one.id, true, Some(vec![])));
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""), "{job:?}");
    assert_eq!((s.read("public_html/a/b.txt"), s.read("public_html/new.txt")), ("deep".into(), String::new()));
    assert_eq!((inode(), s.loaded("bob_shop")), (before, String::new()));
    let left: Vec<_> = std::fs::read_dir(s.home("bob").join(".panelkeel")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");

    // A database that is gone is made again, with its privileges.
    s.any(AnyOp::Db(db::Op::DeleteDatabase { account: "bob".into(), name: "bob_shop".into() })).unwrap();
    let job = s.site_job(bring_back(website("bob.example"), &one.id, false, None));
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""), "{job:?}");
    s.panel.with_system(|x| {
        assert!(x.db.databases.contains("bob_shop"));
        assert!(x.db.grants[&("bob_shop".into(), "bob_web".into())].contains("SELECT"));
    });

    // Single files, beside others that stay.
    s.write("old/files/index.html", "mine");
    let extract = Op::ExtractSite { account: "bob".into(), from: one.id.clone(), path: "/home/bob/old".into() };
    let job = s.site_job(extract);
    assert_eq!(job.stage, Stage::Done);
    assert!(job.findings.iter().any(|f| f.text.contains("index.html")), "{job:?}");
    assert_eq!((s.read("old/files/index.html"), s.read("old/files/a/b.txt")), ("mine".into(), "deep".into()));
    assert!(s.read("old/mysql/bob_shop.sql").contains("content"));
    assert!(!s.home("bob").join("old/panelkeel").exists());

    for bad in [
        save(website("alice.example"), &[]),
        save(website("*.bob.example"), &[]),
        save(website("bob.example"), &["alice_db"]),
        save(website("bob.example"), &["bob_stock"]),
        bring_back(website("shop.bob.example"), "../../alice/x", false, None),
        bring_back(website("bob-two.example"), "nothing", false, None),
        bring_back(website("bob.example"), &one.id, false, Some(vec!["bob_other".into()])),
        Op::ExtractSite { account: "bob".into(), from: one.id.clone(), path: "../alice".into() },
        Op::ExtractSite { account: "alice".into(), from: one.id.clone(), path: "x".into() },
    ] {
        assert!(s.root(bad).is_err());
    }
    let ids = vec![one.id.clone(), "../x".into()];
    let Reply::Deleted(done) = s.root(Op::DeleteSiteBackups { account: "bob".into(), ids }).unwrap() else { panic!() };
    assert!(done[0].1.is_none() && done[1].1.is_some());
    assert!(s.site_backups().is_empty() && s.read(&list).is_empty());
}

#[test]
fn a_failed_restore_changes_nothing() {
    let s = furnished();
    s.write("public_html/index.html", "old");
    s.site_job(save(website("bob.example"), &["bob_shop"]));
    let one = s.site_backups().remove(0);
    let all = || bring_back(website("bob.example"), &one.id, true, None);

    // The database cannot be filled, neither with the backup nor with what it had.
    s.write("public_html/index.html", "now");
    let _ = std::fs::remove_file(s.dir.path().join("root/databases/bob_shop"));
    fs(&s.dir.path().join("root/databases/bob_shop"));
    let job = s.site_job(all());
    assert_eq!(job.stage, Stage::Failed);
    assert!(job.problem.contains("Its content is in website_backups/bob_shop-before-"), "{}", job.problem);
    let kept = job.problem.split("content is in ").nth(1).unwrap().split(".sql").next().unwrap();
    assert!(s.read(&format!("{kept}.sql")).contains("content of bob_shop"));
    assert_eq!(s.read("public_html/index.html"), "now");
    std::fs::remove_dir(s.dir.path().join("root/databases/bob_shop")).unwrap();

    // It cannot be saved before.
    s.panel.with_system(|x| x.backup.broken = vec!["bob_shop".into()]);
    let job = s.site_job(all());
    assert_eq!((job.stage, s.loaded("bob_shop")), (Stage::Failed, String::new()));
    let job = s.site_job(save(website("bob.example"), &["bob_shop"]));
    assert_eq!((job.stage, s.site_backups().len()), (Stage::Failed, 1));
    s.panel.with_system(|x| x.backup.broken.clear());

    // The archive is damaged.
    let path = s.home("bob").join(&one.path);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, &good[..good.len() - 9]).unwrap();
    let job = s.site_job(all());
    assert_eq!((job.stage, s.loaded("bob_shop")), (Stage::Failed, String::new()));
    assert_eq!(s.read("public_html/index.html"), "now");
    std::fs::write(&path, &good).unwrap();

    // Another website moved into the folder.
    s.any(AnyOp::Domains(domains::Op::AddSubdomain {
        account: Some("bob".into()),
        name: "late.bob.example".into(),
        parent: None,
        docroot: Some("public_html/late".into()),
        canonical: false,
    }))
    .unwrap();
    let job = s.site_job(all());
    assert!(job.problem.contains("late.bob.example"), "{}", job.problem);
}

#[test]
fn hostile_website_backups_do_no_harm() {
    let s = furnished();
    s.create("alice");
    std::fs::write(s.home("alice").join("secret"), "alice's").unwrap();
    let id = "bob.example-2026.12.31_12-00-00";
    let put = |record: serde_json::Value, more: &dyn Fn(&mut Writer<Vec<u8>>)| {
        let text = record.to_string();
        let mut w = Writer::new(Vec::new(), "");
        w.text("panelkeel/website.json", text.as_bytes()).unwrap();
        more(&mut w);
        s.write(&format!("website_backups/{id}.json"), &text);
        std::fs::write(s.home("bob").join(format!("website_backups/{id}.tar.gz")), w.finish().unwrap()).unwrap();
    };
    let record = |databases: serde_json::Value, details: serde_json::Value| serde_json::json!({"site": "bob.example", "sites": ["bob.example"], "made": 1, "databases": databases, "details": details});
    put(record(serde_json::json!([]), serde_json::json!(null)), &|w| {
        for path in ["files/../../alice/one", "/files/two", "files/ok.txt", "../three", "panelkeel/four"] {
            w.put(&Entry::new(path, Kind::File, 2), &mut &b"hi"[..]).unwrap();
        }
        let link = |path: &str, kind, to: &str| Entry { target: to.into(), ..Entry::new(path, kind, 0) };
        w.put(&link("files/hard", Kind::HardLink, "../alice/secret"), &mut std::io::empty()).unwrap();
        let mut run = Entry::new("files/run", Kind::File, 2);
        run.mode = 0o6755;
        w.put(&run, &mut &b"hi"[..]).unwrap();
    });
    let job = s.site_job(bring_back(website("bob.example"), id, false, None));
    assert_eq!(job.stage, Stage::Done);
    assert!(!job.problem.is_empty());
    assert_eq!(s.read("public_html/ok.txt"), "hi");
    let mode = std::fs::metadata(s.home("bob").join("public_html/run")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7000, 0);
    assert!(!s.home("alice").join("one").exists() && !s.home("bob").join("public_html/hard").exists());

    // Databases of others, and users of the server.
    for name in ["alice_db", "mysql", "../x"] {
        let details = serde_json::json!({
            "databases": {name: {"charset": "utf8`; DROP", "collation": "x", "grants": {"root": ["ALL PRIVILEGES"]}}},
            "users": {"root": null, "alice_x": null},
        });
        put(record(serde_json::json!([name]), details), &|w| {
            w.text(&format!("mysql/{name}.sql"), b"DROP").unwrap();
        });
        let job = s.site_job(bring_back(website("bob.example"), id, false, None));
        assert_eq!(job.stage, Stage::Failed, "{name}");
        s.panel.with_system(|x| {
            assert!(!x.db.databases.contains(name) && !x.db.users.contains_key("root"));
        });
    }
    // The list says one website, and the archive another.
    put(serde_json::json!({"site": "x", "sites": ["shop.bob.example"], "databases": []}), &|_| ());
    s.write(&format!("website_backups/{id}.json"), &record(serde_json::json!([]), serde_json::json!(null)).to_string());
    let job = s.site_job(bring_back(website("bob.example"), id, false, None));
    assert!(job.problem.contains("another website"), "{}", job.problem);
    // Lists that nobody can read, and links.
    s.write("website_backups/bad.json", "{");
    s.write("website_backups/bad.tar.gz", "x");
    s.write("website_backups/big.json", &" ".repeat(300 << 10));
    s.write("website_backups/big.tar.gz", "x");
    symlink(s.home("alice").join("secret"), s.home("bob").join("website_backups/link.json")).unwrap();
    assert_eq!(s.site_backups().len(), 1);
}

#[test]
fn a_wordpress_is_saved_with_its_database() {
    let s = furnished();
    let Reply::SiteBackups(none) = s.root(Op::SiteBackups { account: "bob".into() }).unwrap() else { panic!() };
    assert!(none.is_empty());
    let site = apps::Site {
        id: 7,
        domain: "bob.example".into(),
        folder: "blog".into(),
        path: "/home/bob/public_html/blog".into(),
        secure: false,
        version: "6.8".into(),
        database: Some("bob_gone".into()),
        copy_of: None,
        made_at: 1,
    };
    s.panel.lock().add_site_for_test("bob", site);
    let blog = SiteName::WordPress(7);
    s.write("public_html/blog/index.php", "blog");
    s.write("public_html/other.txt", "not part of it");
    // Without a database that belongs to the account it is not complete, so there is none.
    let job = s.site_job(save(blog.clone(), &[]));
    assert!(job.stage == Stage::Failed && job.problem.contains("database"), "{}", job.problem);
    s.write(
        "public_html/blog/wp-config.php",
        "<?php\n// define('DB_NAME', 'x');\ndefine( 'DB_NAME', 'bob_shop' );\ndefine(\"DB_USER\", \"bob_web\");\n",
    );
    s.write("public_html/blog/wp-includes/version.php", "<?php\n$wp_version = '6.7';\n");
    let job = s.site_job(save(blog.clone(), &[]));
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""));
    let one = s.site_backups().remove(0);
    assert!(one.id.starts_with("bob.example_blog__2") && one.wordpress, "{one:?}");
    assert_eq!((one.site.as_str(), &one.databases[..]), ("bob.example/blog", &["bob_shop".to_owned()][..]));

    // The configuration has the old password, so the user gets it back too.
    let hash = |s: &Server| s.panel.lock().system.db_user_hash("bob_web").unwrap();
    use crate::db::System;
    let old = hash(&s);
    let password = Secret("changed-Password1".into());
    s.any(AnyOp::Db(db::Op::SetPassword { account: Some("bob".into()), name: "bob_web".into(), password })).unwrap();
    assert_ne!(hash(&s), old);
    s.write("public_html/blog/index.php", "broken");
    // Nothing else may change the site meanwhile.
    let Reply::Id(_) = s.root(bring_back(blog.clone(), &one.id, false, None)).unwrap() else { panic!() };
    let update = apps::Op::UpdateSite { account: "bob".into(), id: 7, what: Default::default() };
    assert!(s.any(AnyOp::Apps(update)).is_err());
    assert!(s.root(save(website("bob.example"), &[])).is_err(), "one at a time");
    assert!(s.panel.run_next_job(Lane::Sites));
    let job = s.site_jobs("bob").pop().unwrap();
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Done, ""), "{job:?}");
    assert_eq!((s.read("public_html/blog/index.php"), hash(&s)), ("blog".into(), old));
    assert_eq!(s.panel.lock().stored_site("bob", 7).unwrap().site.version, "6.7");
    // It is not a backup of the whole website.
    assert!(s.root(bring_back(website("bob.example"), &one.id, false, None)).is_err());
}

#[test]
fn waiting_work_can_be_stopped() {
    let s = furnished();
    let Reply::Id(id) = s.root(save(website("bob.example"), &[])).unwrap() else { panic!() };
    let stop = |user: &str, id: &str| s.root(Op::StopSiteJob { account: user.into(), id: id.into() });
    s.create("alice");
    assert!(stop("alice", &id).is_err());
    stop("bob", &id).unwrap();
    assert!(!s.panel.run_next_job(Lane::Sites) && stop("bob", &id).is_err());
    let job = s.site_jobs("bob").remove(0);
    assert_eq!((job.stage, job.problem.as_str()), (Stage::Failed, "It was stopped."));
    s.root(Op::ForgetSiteJobs { account: "bob".into(), ids: vec![id] }).unwrap();
    assert!(s.site_jobs("bob").is_empty());
    // A restore must go on to its end.
    s.site_job(save(website("bob.example"), &[]));
    let one = s.site_backups().remove(0).id;
    let Reply::Id(id) = s.root(bring_back(website("bob.example"), &one, false, None)).unwrap() else { panic!() };
    assert!(stop("bob", &id).is_err());
    assert!(s.panel.run_next_job(Lane::Sites));
    // Only the last ones are remembered.
    for _ in 0..25 {
        s.site_job(Op::ExtractSite { account: "bob".into(), from: one.clone(), path: "x".into() });
    }
    assert_eq!(s.site_jobs("bob").len(), 20);
}

/// Bob's addon domain with something in every part that moves.
fn with_addon() -> Server {
    let s = furnished();
    let (a, d) = (|| "bob".to_owned(), || "new.example".to_owned());
    let limit = |s: &Server, most| {
        let change = |x: &mut crate::store::State| x.accounts.get_mut("bob").unwrap().limits.addon_domains = Some(most);
        s.panel.lock().store.update(change).unwrap();
    };
    limit(&s, 1);
    // As on a server whose websites can be anywhere in the home.
    s.panel.lock().store.update(|x| x.settings.set(&crate::domains::IN_PUBLIC_HTML, "0".into())).unwrap();
    let (subdomain, docroot) = ("new.bob.example".to_owned(), Some("sites/new".to_owned()));
    s.any(AnyOp::Domains(domains::Op::AddAddon { account: a(), domain: d(), subdomain, docroot })).unwrap();
    for name in ["info@new.example", "sales@new.example"] {
        let password = mail::NewPassword::Hash(Secret(HASH.into()));
        let (quota, address) = (mail::Quota::Mb(70), name.to_owned());
        s.any(AnyOp::Mail(mail::Op::AddMailbox { account: a(), address, password, quota, welcome: false })).unwrap();
    }
    let to = vec![mail::Target::Address("y@else.example".into())];
    s.any(AnyOp::Mail(mail::Op::AddForwarders { account: a(), address: "f@new.example".into(), to })).unwrap();
    let (from, to) = ("info@new.example".into(), "sales@new.example".into());
    let share = calendars::Share { from, collection: None, to, read_only: true };
    s.any(AnyOp::Calendars(calendars::Op::Share { account: a(), share, replace: false })).unwrap();
    // More than it may have, as after a smaller package.
    limit(&s, 0);
    let home = s.home("bob");
    fs(&home.join("sites/new/deep"));
    fs(&home.join("sites/newer"));
    std::fs::write(home.join("sites/new/deep/page.html"), "the new site").unwrap();
    std::fs::hard_link(home.join("sites/new/deep/page.html"), home.join("sites/new/same.html")).unwrap();
    std::fs::write(home.join("sites/newer/secret"), "of another site").unwrap();
    symlink("/etc/passwd", home.join("sites/new/link")).unwrap();
    fs(&home.join("mail/new.example/info"));
    s.panel.with_system(|x| x.domains.folders.extend(["/home/bob/mail/new.example".into()]));
    std::fs::write(home.join("mail/new.example/info/1"), "to the new domain").unwrap();
    fs(&home.join(".caldav/info@new.example"));
    s.panel.with_system(|x| x.domains.folders.extend(["/home/bob/.caldav/info@new.example".into()]));
    std::fs::write(home.join(".caldav/info@new.example/event"), "a birthday").unwrap();
    s
}

/// Logins that stay with the domain only if it stays.
fn more_logins(s: &Server) {
    let a = || "bob".to_owned();
    let password = mail::NewPassword::Hash(Secret(HASH.into()));
    let (login, dir) = ("disk@new.example".to_owned(), "sites/new".to_owned());
    let op = webdisk::Op::Add { account: a(), login, password, dir, read_only: true, private: false, digest: false };
    s.any(AnyOp::WebDisk(op)).unwrap();
    s.any(AnyOp::People(people::Op::AddUser {
        account: a(),
        login: "una@new.example".into(),
        password: Secret("another-Password1".into()),
        real_name: "Una".into(),
        alternate_email: String::new(),
        invite: false,
        welcome: false,
        services: Box::default(),
    }))
    .unwrap();
}

fn convert(s: &Server, op: convert::Op) -> Result<convert::Reply, Failure> {
    match s.root(Op::Convert(op))? {
        Reply::Convert(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

fn order() -> convert::Start {
    convert::Start {
        domain: "new.example".into(),
        username: "newbie".into(),
        package: "default".into(),
        ..convert::Start::default()
    }
}

fn converted(s: &Server, order: convert::Start) -> convert::Conversion {
    let convert::Reply::Started(id) = convert(s, convert::Op::Start(Box::new(order))).unwrap() else { panic!() };
    assert!(s.panel.convert_next() && !s.panel.convert_next());
    let convert::Reply::Conversions(mut all) = convert(s, convert::Op::Jobs { ids: vec![id] }).unwrap() else {
        panic!()
    };
    all.pop().unwrap()
}

/// The new account has no IPv6 address, and the old one's must not lead to a website that is not there.
#[test]
fn a_converted_domain_leaves_the_ipv6_address_behind() {
    use panelkeel_proto::ipv6;
    let s = with_addon();
    let (name, range) = ("web".to_owned(), "2001:db8:1::/64".into());
    s.any(AnyOp::Ipv6(ipv6::Op::AddRange { name, range, available: true, note: String::new() })).unwrap();
    s.any(AnyOp::Ipv6(ipv6::Op::Enable { users: vec!["bob".into()], range: "web".into() })).unwrap();
    let zone = || s.panel.lock().store.state.dns.zones["new.example"].text.clone();
    assert!(zone().contains("2001:db8:1::1"));
    let job = converted(&s, order());
    assert_eq!(job.stage, convert::Stage::Done, "{:#?}", job.steps);
    assert!(job.steps.iter().any(|s| s.warnings.contains("old IPv6 address")), "{:#?}", job.steps);
    assert!(!zone().contains("AAAA"), "{}", zone());
    assert!(s.panel.lock().store.state.dns.zones["bob.example"].text.contains("2001:db8:1::1"));
}

fn owned(s: &Server, user: &str) -> Vec<String> {
    let p = s.panel.lock();
    [crate::db::copy::names(&p, user), crate::db::copy::users(&p, user)].concat()
}

#[test]
fn an_addon_domain_becomes_an_account() {
    let s = with_addon();
    let convert::Reply::Domains(all) = convert(&s, convert::Op::Domains).unwrap() else { panic!() };
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].docroot.as_str(), all[0].subdomain.as_str()), ("/home/bob/sites/new", "new.bob.example"));
    let details = convert::Op::Details { domain: "new.example".into() };
    let convert::Reply::Details(d) = convert(&s, details).unwrap() else { panic!() };
    assert_eq!((d.mailboxes, d.forwarders, d.responders, d.obstacle.as_str()), (2, 1, 0, ""));
    assert_eq!(
        (d.databases.as_slice(), d.database_users.as_slice()),
        (&["bob_shop".into()][..], &["bob_web".into()][..])
    );

    let order = convert::Start { copy_databases: vec![("bob_shop".into(), "shop".into())], ..order() };
    let job = converted(&s, order);
    assert_eq!(job.stage, convert::Stage::Done, "{:#?}", job.steps);
    assert_eq!((job.source.as_str(), job.target.as_str()), ("bob", "newbie"));

    let state = s.panel.lock().store.state.clone();
    let json = serde_json::to_value(&state).unwrap();
    assert_eq!(state.accounts["newbie"].domain, "new.example");
    assert_eq!(state.accounts["newbie"].contact_email, "bob@elsewhere.example");
    assert!(!serde_json::to_string(&json["domains"]["accounts"]["bob"]).unwrap().contains("new.example"));
    assert_eq!(json["dns"]["zones"]["new.example"]["owner"], "newbie");
    let mail = serde_json::to_string(&state.mail.accounts["newbie"]).unwrap();
    assert!(mail.contains("sales@new.example") && mail.contains("f@new.example") && !mail.contains("bob.example"));
    assert!(mail.contains(HASH), "the passwords of the mailboxes stay");
    assert!(!serde_json::to_string(&state.mail.accounts["bob"]).unwrap().contains("@new.example"));

    let (old, new) = (s.home("bob"), s.home("newbie"));
    let read = |p: PathBuf| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    assert_eq!(read(new.join("public_html/deep/page.html")), "the new site");
    assert_eq!(read(new.join("public_html/same.html")), "the new site");
    assert_eq!(std::fs::read_link(new.join("public_html/link")).unwrap(), Path::new("/etc/passwd"));
    assert_eq!(read(new.join("mail/new.example/info/1")), "to the new domain");
    assert_eq!(read(new.join(".caldav/info@new.example/event")), "a birthday");
    let shared = |user: &str| json["calendars"]["accounts"][user]["shares"].to_string();
    assert!(shared("newbie").contains("sales@new.example") && !shared("bob").contains("new.example"));
    assert!(!new.join("mail/bob.example").exists() && !new.join("sites").exists());
    assert_eq!(read(old.join("sites/new/deep/page.html")), "the new site", "the old files stay");
    let filled = read(s.dir.path().join("root/databases/newbie_shop"));
    assert!(filled.contains("content of bob_shop"));
    assert_eq!(owned(&s, "bob"), ["bob_shop", "bob_web"]);
    assert_eq!(std::fs::read_dir(s.dir.path().join("state/backup/work")).unwrap().count(), 0);
}

#[test]
fn databases_can_move_with_their_users() {
    let s = with_addon();
    let (move_databases, move_users) = (vec!["bob_shop".into()], vec!["bob_web".into()]);
    let job = converted(&s, convert::Start { move_databases, move_users, ..order() });
    assert_eq!(job.stage, convert::Stage::Done, "{:#?}", job.steps);
    assert!(owned(&s, "bob").is_empty());
    assert_eq!(owned(&s, "newbie"), ["bob_shop", "bob_web"]);
    let grants = || serde_json::to_value(&s.panel.lock().store.state.db).unwrap()["databases"]["bob_shop"].clone();
    assert!(grants().to_string().contains("bob_web"), "the website still reaches its data");

    // The user stays, so it must not read what is somebody else's now.
    let s = with_addon();
    let job = converted(&s, convert::Start { move_databases: vec!["bob_shop".into()], ..order() });
    assert_eq!(job.stage, convert::Stage::Done, "{:#?}", job.steps);
    assert!(job.steps.iter().any(|s| s.warnings.contains("bob_web cannot use bob_shop")));
    assert_eq!((owned(&s, "bob"), owned(&s, "newbie")), (vec!["bob_web".to_owned()], vec!["bob_shop".to_owned()]));
    s.panel.with_system(|x| assert!(!format!("{:?}", x.db.grants).contains("SELECT"), "{:?}", x.db.grants));
}

#[test]
fn what_cannot_be_converted_is_refused() {
    let s = with_addon();
    let start = |order| convert(&s, convert::Op::Start(Box::new(order))).unwrap_err();
    for (order, text) in [
        (convert::Start { domain: "bob.example".into(), ..order() }, "no addon domain"),
        (convert::Start { domain: "bob-two.example".into(), ..order() }, "no addon domain"),
        (convert::Start { username: "bob".into(), ..order() }, "in use"),
        (convert::Start { username: "root".into(), ..order() }, ""),
        (convert::Start { package: "nothing".into(), ..order() }, "nothing"),
        (convert::Start { move_databases: vec!["other_db".into()], ..order() }, ""),
        (convert::Start { move_users: vec!["other_user".into()], ..order() }, "no database user"),
        (convert::Start { copy_databases: vec![("bob_shop".into(), "a;b".into())], ..order() }, ""),
    ] {
        let e = reason(&start(order));
        assert!(e.contains(text), "{e}");
    }
    // A copy or a new owner is only possible on the server in use.
    s.panel.with_system(|x| {
        let seen = crate::db::Seen { version: "11.8.2".into(), seen_as: "192.0.2.1".into(), problems: vec![] };
        x.db.far.servers.lock().unwrap().insert("192.0.2.50".into(), ("far-pass".into(), seen));
    });
    let password = Secret("far-pass".into());
    let host = "192.0.2.50".into();
    let far = db::Server { host, port: 3306, user: "admin".into(), password, note: String::new() };
    s.any(AnyOp::Db(db::Op::AddServer { name: "far".into(), server: far })).unwrap();
    s.any(AnyOp::Db(db::Op::UseServer { name: "far".into() })).unwrap();
    for order in [
        convert::Start { move_databases: vec!["bob_shop".into()], ..order() },
        convert::Start { move_users: vec!["bob_web".into()], ..order() },
        convert::Start { copy_databases: vec![("bob_shop".into(), "shop".into())], ..order() },
    ] {
        assert!(reason(&start(order)).contains("another database server"));
    }
    s.any(AnyOp::Db(db::Op::UseServer { name: "localhost".into() })).unwrap();
    let web = |work| s.any(AnyOp::WebApps(webapps::Op::Own { account: "bob".into(), work })).unwrap();
    web(webapps::Work::Stage(Box::new(webapps::Stage {
        name: "shop".into(),
        source: webapps::Source::Archive { path: "shop.zip".into() },
        appdir: None,
        parent: None,
        production: true,
        passphrase: None,
    })));
    let to = |domain: &str| {
        let change =
            webapps::Change { domain: Some(domain.into()), use_existing_domain: Some(true), ..Default::default() };
        web(webapps::Work::Configure { name: "shop".into(), change: Box::new(change) });
    };
    to("new.example");
    assert!(reason(&start(order())).contains("web application “shop”"));
    to("bob.example");
    let sub = domains::Op::AddSubdomain {
        account: Some("bob".into()),
        name: "a.new.example".into(),
        parent: None,
        docroot: None,
        canonical: false,
    };
    s.any(AnyOp::Domains(sub)).unwrap();
    assert!(reason(&start(order())).contains("a.new.example"));
    let details = convert::Op::Details { domain: "new.example".into() };
    let convert::Reply::Details(d) = convert(&s, details).unwrap() else { panic!() };
    assert!(d.obstacle.contains("a.new.example"));
    assert!(!s.panel.convert_next());
}

/// What the state says about everything but the conversions and what changes by itself.
fn settled(s: &Server) -> serde_json::Value {
    let all = serde_json::to_value(&s.panel.lock().store.state).unwrap();
    let mut out = serde_json::json!({ "zone": all["dns"]["zones"]["new.example"]["owner"] });
    for part in ["domains", "mail", "db", "ftp", "web", "accounts", "webdisk", "people", "calendars"] {
        out[part] = all[part].clone();
    }
    out
}

#[test]
fn a_domain_goes_back_when_the_account_cannot_be_made() {
    let s = with_addon();
    more_logins(&s);
    let before = settled(&s);
    s.panel.with_system(|x| x.fail_passwords = true);
    let job = converted(&s, order());
    s.panel.with_system(|x| x.fail_passwords = false);
    assert_eq!(job.stage, convert::Stage::Failed, "{:#?}", job.steps);
    assert!(job.steps.last().unwrap().warnings.contains("in its old account again"), "{:#?}", job.steps);
    assert_eq!(before, settled(&s));

    // The same when the panel stopped at the worst moment: gone here, not there yet.
    s.panel.with_system(|x| x.fail_passwords = true);
    let convert::Reply::Started(_) = convert(&s, convert::Op::Start(Box::new(order()))).unwrap() else { panic!() };
    s.panel.stop_conversion_halfway();
    assert_ne!(before, settled(&s));
    s.panel.recover_conversions();
    assert_eq!(before, settled(&s));
    s.panel.with_system(|x| x.fail_passwords = false);
    let job = converted(&s, order());
    assert_eq!(job.stage, convert::Stage::Skipped, "{:#?}", job.steps);
    let gone = job.steps.iter().any(|s| s.warnings.contains("web disk logins are gone: disk@new.example"));
    assert!(gone, "{:#?}", job.steps);
}

#[test]
fn a_conversion_goes_on_after_a_stop() {
    let s = with_addon();
    let order = convert::Start { copy_databases: vec![("bob_shop".into(), "shop".into())], ..order() };
    let done = converted(&s, order);
    assert_eq!(done.stage, convert::Stage::Done);
    let filled = |s: &Server| {
        let all = serde_json::to_value(&s.panel.lock().store.state).unwrap();
        ["domains", "mail", "db"].map(|p| all[p].clone())
    };
    let before = filled(&s);
    // As if the panel had stopped before the settings came: the same steps again change nothing.
    let mail = s.panel.lock().store.state.mail.accounts["newbie"].clone();
    s.panel.stop_conversion_after_the_account();
    assert_ne!(before, filled(&s));
    s.panel.recover_conversions();
    assert!(s.panel.convert_next());
    assert_eq!(before, filled(&s));
    assert_eq!(mail, s.panel.lock().store.state.mail.accounts["newbie"]);
}
