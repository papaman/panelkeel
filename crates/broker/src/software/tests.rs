use super::*;
use crate::store::Store;
use crate::{FakeSystem, every};
use panelkeel_proto::{Auth, Request};

struct Server {
    panel: Panel<FakeSystem>,
    fake: Fake,
    _dir: tempfile::TempDir,
}

fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let system = FakeSystem::default();
    let fake = system.software.clone();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    Server { panel: Panel::new(store, system), fake, _dir: dir }
}

impl Server {
    fn root(&self, op: AnyOp) -> Outcome {
        self.panel.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn ask(&self, op: Op) -> Result<Reply, String> {
        match self.root(AnyOp::Software(op)) {
            Ok(AnyReply::Software(r)) => Ok(r),
            Ok(other) => panic!("{other:?}"),
            Err(Failure::Rejected(why)) => Err(why),
            Err(e) => panic!("{e:?}"),
        }
    }

    fn start(&self, work: Work) -> Result<(u32, bool), String> {
        self.ask(Op::Start(work)).map(|r| match r {
            Reply::Started { id, new, .. } => (id, new),
            other => panic!("{other:?}"),
        })
    }

    fn php(&self, version: &str) -> Php {
        let Ok(Reply::Php(all)) = self.ask(Op::Php) else { panic!() };
        all.into_iter().find(|p| p.version == version).unwrap()
    }

    fn prefer(&self, panel: Frequency, system: Frequency) {
        self.ask(Op::SetPreferences { panel: Some(panel), system: Some(system), tier: None }).unwrap();
    }
}

fn install(names: &[&str]) -> Work {
    Work::Change(Change { install: names.iter().map(|n| n.to_string()).collect(), ..Change::default() })
}

fn remove(names: &[&str]) -> Work {
    Work::Change(Change { remove: names.iter().map(|n| n.to_string()).collect(), ..Change::default() })
}

#[test]
fn versions_of_php_and_their_extensions() {
    let s = server();
    s.root(every::create("bob")).unwrap();
    let own = s.php("8.3");
    assert!(own.installed && own.default && own.fixed && !own.new_source);
    assert_eq!(own.websites, 1);
    let names: Vec<_> = own.extensions.iter().map(|e| (e.name.as_str(), e.installed, e.fixed)).collect();
    assert_eq!(names, [("gd", true, true), ("imagick", false, false)]);
    let other = s.php("8.1");
    assert!(other.installed && !other.default && !other.fixed);
    assert_eq!(other.extensions.len(), 1, "development files are no extension");
    let new = s.php("8.4");
    assert!(!new.installed && new.new_source && new.extensions.is_empty());
}

#[test]
fn a_new_version_is_hidden_until_it_is_complete() {
    let s = server();
    let why = s.start(install(&["php8.4-gd"])).unwrap_err();
    assert!(why.contains("php8.4-fpm"), "{why}");
    let (id, _) = s.start(install(&["php8.4-fpm", "php8.4-gd"])).unwrap();
    assert_eq!(s.fake.now().held, ["8.4"]);
    let why = s.start(install(&["cowsay"])).unwrap_err();
    assert!(why.contains(&format!("Job {id}")), "{why}");
    assert!(s.panel.tend_software());
    s.fake.end(true, "");
    // The files are there, but websites cannot use them yet.
    let Ok(Reply::Job(job)) = s.ask(Op::Job { id }) else { panic!() };
    assert!(job.is_active());
    assert!(!s.panel.tend_software());
    assert!(s.fake.now().held.is_empty());
    let Ok(Reply::Job(job)) = s.ask(Op::Job { id }) else { panic!() };
    assert_eq!(job.ok, Some(true));
}

#[test]
fn a_version_in_use_stays() {
    let s = server();
    let why = s.start(remove(&["php8.3-fpm"])).unwrap_err();
    assert!(why.contains("default"), "{why}");
    s.root(every::create("bob")).unwrap();
    let choose = |version: Option<&str>| {
        let version = Some(panelkeel_proto::web::Choice::from(version.map(str::to_owned)));
        s.root(AnyOp::Web(panelkeel_proto::web::Op::Choose {
            account: None,
            sites: vec!["bob.example".into()],
            version,
            pool: None,
        }))
        .unwrap();
    };
    choose(Some("8.1"));
    let why = s.start(remove(&["php8.1-fpm"])).unwrap_err();
    assert!(why.contains("1 website"), "{why}");
    assert!(s.fake.now().held.is_empty() && s.fake.now().jobs.is_empty());
    choose(None);
    s.start(remove(&["php8.1-fpm"])).unwrap();
    assert_eq!(s.fake.now().held, ["8.1"]);
}

#[test]
fn names_and_needless_work_are_refused() {
    let s = server();
    for bad in ["-y", "--force", "a b", "x;y", "exim4-", "nginx+", "../x"] {
        let why = s.start(install(&[bad])).unwrap_err();
        assert!(why.contains("not the name of a package"), "{why}");
        assert!(s.ask(Op::Describe { packages: vec![bad.into()] }).is_err());
    }
    assert!(s.start(install(&[])).is_err());
    assert!(s.start(install(&["htop"])).unwrap_err().contains("nothing to do"));
    assert!(s.start(install(&["unheard-of"])).unwrap_err().contains("unheard-of"));
    assert!(s.start(remove(&["apache2"])).is_err());
    let both = Change { install: vec!["cowsay".into()], remove: vec!["cowsay".into()], ..Change::default() };
    assert!(s.start(Work::Change(both)).is_err());
    assert!(s.fake.now().jobs.is_empty());
}

#[test]
fn lists_of_packages() {
    let s = server();
    let list = |state| match s.ask(Op::Packages { state }) {
        Ok(Reply::Packages(all)) => all,
        other => panic!("{other:?}"),
    };
    assert_eq!(list(Filter::Updatable), ["htop"]);
    assert!(list(Filter::NotInstalled).contains(&"cowsay".into()));
    assert!(!list(Filter::NotInstalled).contains(&"htop".into()));
    assert!(list(Filter::Any).len() > list(Filter::Installed).len());
    s.fake.now().offered.insert("nftables".into());
    let Ok(Reply::Packages(missing)) = s.ask(Op::Missing) else { panic!() };
    assert_eq!(missing, ["nftables"]);
}

#[test]
fn the_panel_updates_only_where_it_can() {
    let s = server();
    let update = || Work::UpdatePanel { tier: Tier::Release };
    assert!(s.start(update()).unwrap_err().contains("panelkeel update"));
    s.fake.now().can_update = true;
    s.prefer(Frequency::Never, Frequency::Never);
    assert!(s.start(update()).unwrap_err().contains("switched off"));
    assert!(s.start(Work::Upgrade { only_ours: false, kernel: false }).is_err());
    s.prefer(Frequency::Manual, Frequency::Manual);
    assert_eq!(s.start(update()).unwrap(), (1, true));
    assert_eq!(s.start(update()).unwrap(), (1, false));
    assert!(s.start(Work::Refresh).is_err());
}

#[test]
fn nights() {
    let s = server();
    s.fake.now().can_update = true;
    let begin = night_minute(&s.panel.lock().store.state.verify_secret);
    assert!((60..240).contains(&begin));
    let night = |day: u32, minute: u32| {
        let state = s.panel.lock().store.state.software.clone();
        let day = chrono::NaiveDate::from_ymd_opt(2026, 1, day).unwrap();
        s.panel.start_nightly(&s.fake, &state, day.and_hms_opt(minute / 60, minute % 60, 0).unwrap());
        s.fake.now().jobs.len()
    };
    assert_eq!(night(1, begin), 0, "nothing happens before somebody wants it");
    s.prefer(Frequency::Daily, Frequency::Daily);
    assert_eq!(night(1, begin - 1), 0);
    assert_eq!(night(1, begin + 1), 1);
    s.fake.end(true, "");
    assert_eq!(night(1, begin + 2), 2, "the panel comes after the system");
    s.fake.end(false, "no space");
    assert_eq!(night(1, begin + 3), 2);
    assert_eq!(s.panel.lock().store.state.software.nightly, Some(2));
    s.panel.tend_software();
    assert_eq!(s.panel.lock().store.state.software.nightly, None);
    assert_eq!(night(2, begin + 59), 3);
}

#[test]
fn profiles_are_files_with_plain_names() {
    let s = server();
    let save = |file: &str, overwrite| {
        let profile = Profile { name: "Mine".into(), pkgs: vec!["ea-php83".into()], ..Profile::default() };
        s.ask(Op::SaveProfile { file: file.into(), profile, overwrite })
    };
    for bad in ["", "../x", ".x", "-x", "a/b", "a b"] {
        assert!(save(bad, true).is_err(), "{bad}");
    }
    assert!(matches!(save("mine", false), Ok(Reply::Saved { already: false, .. })));
    assert!(matches!(save("mine.json", false), Ok(Reply::Saved { already: true, .. })));
    assert!(matches!(save("mine.json", true), Ok(Reply::Saved { already: false, .. })));
}
