use super::*;
use crate::server::machine::Unit;
use crate::{FakeSystem, store::Store};
use panelkeel_proto::{Auth, Reply as AnyReply, Request, features, server as srv};

fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let system = FakeSystem::default();
    let unit = |id: &str| Unit { id: format!("{id}.service"), state: "active".into(), enabled: true };
    let more = ["panelkeel-ftp", "panelkeel-webmail", "pdns", "spamd"].map(unit);
    system.server.now.lock().unwrap().units.extend(more);
    system.server.now.lock().unwrap().units.push(Unit { id: PLAIN.into(), state: "inactive".into(), enabled: false });
    let p = Panel::new(Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap(), system);
    any(&p, crate::every::create("bob")).unwrap();
    (p, dir)
}

fn any(p: &Panel<FakeSystem>, op: AnyOp) -> Result<AnyReply, String> {
    match p.handle(Request { auth: Auth::LocalRoot, op }, true) {
        Ok(r) => Ok(r),
        Err(Failure::Rejected(why)) => Err(why),
        Err(e) => panic!("{e:?}"),
    }
}

/// Activates a profile and returns why it did not work.
fn activate(p: &Panel<FakeSystem>, profile: Profile, optional: &[(Role, bool)]) -> Result<String, String> {
    any(p, AnyOp::Profile(Op::Activate { profile, optional: optional.iter().copied().collect() }))?;
    p.activate_next(Duration::ZERO);
    match any(p, AnyOp::Profile(Op::Progress { id: None }))? {
        AnyReply::Profile(Reply::Progress { problem, running: false, .. }) => Ok(problem),
        other => panic!("{other:?}"),
    }
}

fn runs(p: &Panel<FakeSystem>, unit: &str) -> bool {
    let now = p.lock().system.server.now.clone();
    let now = now.lock().unwrap();
    now.units.iter().any(|u| u.id == format!("{unit}.service") && u.enabled && u.state == "active")
}

fn feature(p: &Panel<FakeSystem>, name: &str) -> bool {
    crate::features::has(&p.lock().store.state, "bob", name)
}

#[test]
fn services_follow_the_profile_and_come_back() {
    let (p, _dir) = panel();
    // Off before, for a reason of the administrator.
    let off = srv::Op::Configure { name: "spamd".into(), enabled: Some(false), monitored: None };
    any(&p, AnyOp::Server(off)).unwrap();
    assert_eq!(activate(&p, Profile::Mail, &[]).unwrap(), "");
    for unit in ["apache2", "panelkeel-ftp", "pdns", "mariadb", "spamd"] {
        assert!(!runs(&p, unit), "{unit}");
    }
    assert!(runs(&p, "exim4") && runs(&p, "dovecot") && runs(&p, "panelkeel-plain"));
    assert!(feature(&p, "popaccts") && !feature(&p, "ftpaccts") && !feature(&p, "filemanager"));
    // An update starts what it knows.
    p.lock().system.server.now.lock().unwrap().units.iter_mut().for_each(|u| {
        u.enabled = true;
        u.state = "active".into();
    });
    p.settle_profile();
    assert!(!runs(&p, "apache2") && runs(&p, "panelkeel-plain"));
    let on = srv::Op::Configure { name: "httpd".into(), enabled: Some(true), monitored: None };
    assert!(any(&p, AnyOp::Server(on)).is_err());

    assert_eq!(activate(&p, Profile::Standard, &[]).unwrap(), "");
    for unit in ["apache2", "panelkeel-ftp", "pdns", "mariadb"] {
        assert!(runs(&p, unit), "{unit}");
    }
    assert!(!runs(&p, "panelkeel-plain") && feature(&p, "ftpaccts"));
}

#[test]
fn a_service_that_does_not_start_changes_nothing() {
    let (p, _dir) = panel();
    activate(&p, Profile::Dns, &[(Role::MySql, true)]).unwrap();
    assert!(runs(&p, "mariadb"));
    p.lock().system.server.now.lock().unwrap().bad_configuration = true;
    let why = activate(&p, Profile::Standard, &[]).unwrap();
    assert!(why.contains("not changed"), "{why}");
    assert!(!runs(&p, "apache2") && runs(&p, "panelkeel-plain") && runs(&p, "mariadb"));
    assert_eq!(p.lock().store.state.profile.current(), Profile::Dns);
    p.lock().system.server.now.lock().unwrap().bad_configuration = false;
    assert_eq!(activate(&p, Profile::Standard, &[]).unwrap(), "");
    assert!(runs(&p, "apache2"));
}

#[test]
fn mail_from_outside_ends_with_its_role() {
    let (p, _dir) = panel();
    let outside = |p: &Panel<FakeSystem>| {
        let files = p.lock().system.mailserver.files.clone();
        !format!("{files:?}").contains("O_HERE_ONLY")
    };
    p.refresh_mail_server();
    assert!(outside(&p));
    activate(&p, Profile::Dns, &[]).unwrap();
    assert!(!outside(&p));
    activate(&p, Profile::Mail, &[]).unwrap();
    assert!(outside(&p));
}

#[test]
fn databases_keep_their_server() {
    let (p, _dir) = panel();
    let new = panelkeel_proto::db::Op::CreateDatabase { account: "bob".into(), name: "bob_x".into(), prefix_size: 16 };
    any(&p, AnyOp::Db(new)).unwrap();
    assert!(activate(&p, Profile::Dns, &[]).unwrap_err().contains("databases"));
    assert_eq!(activate(&p, Profile::Dns, &[(Role::MySql, true)]).unwrap(), "");
    assert!(activate(&p, Profile::Dns, &[(Role::Ftp, true)]).unwrap_err().contains("optional"));
}

#[test]
fn every_feature_that_needs_a_role_exists() {
    let (p, _dir) = panel();
    let AnyReply::Features(features::Reply::Known(known)) = any(&p, AnyOp::Features(features::Op::Known)).unwrap()
    else {
        panic!()
    };
    let known: Vec<String> = known.into_iter().map(|f| f.id).collect();
    for name in &known {
        // Those that no role has are for the account itself, its certificates and its backups.
        if needs(name).is_empty() {
            println!("{name}");
        }
    }
    for name in ["popaccts", "ftpaccts", "webdisk", "caldavcarddav", "filemanager", "mysql", "zoneedit", "multiphp"] {
        assert!(known.contains(&name.to_owned()) && !needs(name).is_empty(), "{name}");
    }
}
