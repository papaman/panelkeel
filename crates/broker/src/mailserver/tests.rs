use super::*;
use crate::{Panel, store::Store};
use panelkeel_proto::{Auth, Op as AnyOp, Reply as AnyReply, Request, settings};

type Test = Panel<FakeSystem>;

fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    (Panel::new(store, FakeSystem::default()), dir)
}

fn ask(p: &Test, op: Op) -> Result<Reply, String> {
    match p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::MailServer(op) }, true) {
        Ok(AnyReply::MailServer(r)) => Ok(r),
        Err(Failure::Rejected(m)) => Err(m),
        other => panic!("{other:?}"),
    }
}

fn set(p: &Test, values: &[(&str, &str)], password: Option<&str>) -> Result<Reply, String> {
    let values = values.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    ask(p, Op::SetOptions { values, password: password.map(|p| Secret(p.into())) })
}

fn exim(p: &Test) -> String {
    p.lock().system.mailserver.files.exim.clone()
}

#[test]
fn options_reach_the_servers_or_nothing_changes() {
    let (p, _dir) = panel();
    set(&p, &[("max_recipients", "20"), ("full_mailbox_waits", "1"), ("expunge_trash_days", "30")], None).unwrap();
    assert!(exim(&p).contains("O_RECIPIENTS = 20\n") && exim(&p).contains("O_FULL = defer\n"));
    let dovecot = p.lock().system.mailserver.files.dovecot.clone();
    assert!(dovecot.contains("mailbox Trash {\n        autoexpunge = 30d") && dovecot.contains("quota_full_tempfail"));

    for bad in [("max_recipients", "0"), ("nothing", "1"), ("relay_user", "a b"), ("dns_blocklists", "x\ny.z\"")] {
        assert!(set(&p, &[("max_recipients", "30"), bad], None).is_err(), "{bad:?}");
    }
    assert!(set(&p, &[("verify_sender", "0"), ("verify_sender_by_asking", "1")], None).is_err());
    p.with_system(|s| s.mailserver.fault = Some(Fault { line: None, message: "no".into() }));
    assert_eq!(set(&p, &[("max_recipients", "30")], None).unwrap_err(), "The mail server does not accept this: no");
    p.with_system(|s| s.mailserver.fault = None);
    let Reply::Options { options, .. } = ask(&p, Op::Options).unwrap() else { panic!() };
    assert_eq!(options.iter().find(|o| o.key == "max_recipients").unwrap().value, "20");
    ask(&p, Op::ResetOptions).unwrap();
    assert!(exim(&p).contains("O_RECIPIENTS = 500\n"));
}

#[test]
fn the_password_is_kept_apart() {
    let (p, _dir) = panel();
    assert!(set(&p, &[("relay_host", "relay.example"), ("relay_user", "me")], None).is_err(), "no password");
    let reply = set(&p, &[("relay_host", "relay.example"), ("relay_user", "me")], Some("p:w^1")).unwrap();
    assert!(matches!(reply, Reply::Options { password_set: true, .. }));
    assert!(!format!("{reply:?}").contains("p:w"));
    assert!(exim(&p).contains("O_RELAY = relay.example::587\nO_LOGIN = me\n") && !exim(&p).contains("p:w"));
    assert_eq!(p.lock().system.mailserver.files.password, "p:w^1");
    assert!(set(&p, &[], Some("two\nlines")).is_err());
    assert!(set(&p, &[], Some("")).is_err(), "a user without a password");
    set(&p, &[("relay_user", "")], Some("")).unwrap();
    assert!(exim(&p).contains("O_RELAY") && !exim(&p).contains("O_LOGIN"));
}

#[test]
fn countries_and_domains_are_blocked() {
    let (p, _dir) = panel();
    let block = |what, names: &[&str], on| {
        ask(&p, Op::Block { what, names: names.iter().map(|n| n.to_string()).collect(), on })
    };
    assert!(matches!(block(Blocked::Country, &["gr", "CY"], true), Ok(Reply::Updated(true))));
    assert!(matches!(block(Blocked::Country, &["GR"], true), Ok(Reply::Updated(false))));
    assert_eq!(p.lock().system.mailserver.files.blocked_networks["192"], "\"192.0.2.0/24\": 1\n");
    assert!(block(Blocked::Country, &["DE", "XX"], true).is_err());
    assert!(matches!(block(Blocked::Country, &["GR"], false), Ok(Reply::Updated(true))));
    assert!(p.lock().system.mailserver.files.blocked_networks.is_empty());
    assert!(block(Blocked::Domain, &["spam.example", "*"], true).is_err());
    assert!(matches!(block(Blocked::Domain, &["*.Spam.example"], true), Ok(Reply::Updated(true))));
    assert_eq!(p.lock().system.mailserver.files.blocked_domains, "^.+\\.spam\\.example$ 1\n");
    let Reply::Blocks { countries, domains, known, .. } = ask(&p, Op::Blocks).unwrap() else { panic!() };
    assert_eq!((countries, domains), (vec!["CY".to_owned()], vec!["*.spam.example".to_owned()]));
    assert!(known.len() > 240);
    // Options are not blocks.
    ask(&p, Op::ResetOptions).unwrap();
    assert!(!p.lock().system.mailserver.files.blocked_domains.is_empty());
}

#[test]
fn the_spam_filters_service() {
    let (p, _dir) = panel();
    let new = SpamFilter { children: Some(3), ..SpamFilter::default() };
    ask(&p, Op::SetSpamFilter(new)).unwrap();
    ask(&p, Op::SetSpamFilter(SpamFilter { tcp_timeout: Some(9), ..SpamFilter::default() })).unwrap();
    let Reply::SpamFilter(now) = ask(&p, Op::SpamFilter).unwrap() else { panic!() };
    assert_eq!((now.children, now.connections, now.tcp_timeout), (Some(3), Some(200), Some(9)));
    assert!(p.lock().system.mailserver.files.spamd.contains("--max-children 3 --max-conn-per-child 200"));
    assert!(ask(&p, Op::SetSpamFilter(SpamFilter { children: Some(0), ..SpamFilter::default() })).is_err());
}

#[test]
fn only_the_server_sends() {
    let (p, _dir) = panel();
    p.refresh_mail_server();
    assert!(p.lock().system.mailserver.firewall.as_ref().unwrap().contains("dport 25"));
    let (module, key) = (settings::Module::Mail, "smtpmailgidonly".to_owned());
    let op = AnyOp::Settings(settings::Op::Set { module, key, value: "0".into() });
    p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
    assert_eq!(p.lock().system.mailserver.firewall, None);
}

#[test]
fn a_token_with_some_rights_is_not_enough() {
    let (p, _dir) = panel();
    let acls = ["track-email".to_owned(), "mailcheck".into()].into();
    let op = AnyOp::CreateToken { name: "some".into(), acls, expires_at: None, allowed_ips: vec![] };
    let Ok(AnyReply::Token { token, .. }) = p.handle(Request { auth: Auth::LocalRoot, op }, true) else { panic!() };
    for op in [Op::Options, Op::Text, Op::Check { repair: true }, Op::Try("x".into()), Op::Blocks, Op::ResetOptions] {
        let auth = Auth::Token { user: "root".into(), token: token.0.clone(), ip: "192.0.2.9".parse().unwrap() };
        let r = p.handle(Request { auth, op: AnyOp::MailServer(op) }, false);
        assert_eq!(r.unwrap_err(), Failure::MissingPrivilege("all".into()));
    }
}
