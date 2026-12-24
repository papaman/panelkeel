use super::*;
use crate::{Panel, store::Store};
use panelkeel_proto::{Auth, Reply as AnyReply, Request, domains, mail};

type Test = Panel<FakeSystem>;

/// bob forwards `fw@` to eve's mailbox and to `out@far.example`. eve forwards `ch@` to a secret address.
fn panel(log: &str) -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let p = Panel::new(store, FakeSystem::default());
    for user in ["bob", "eve"] {
        any(&p, crate::every::create(user));
    }
    let forward = |account: &str, address: &str, to: &[&str]| {
        let to = to.iter().map(|t| mail::Target::Address((*t).into())).collect();
        any(&p, AnyOp::Mail(mail::Op::AddForwarders { account: account.into(), address: address.into(), to }));
    };
    forward("bob", "fw@bob.example", &["box@eve.example", "out@far.example", "ch@eve.example"]);
    forward("eve", "ch@eve.example", &["secret@far.example"]);
    // As if all had been here for long.
    let _ = p.lock().store.update(|s| {
        s.accounts.values_mut().for_each(|a| a.created_at = 0);
        s.mail.domains_since.values_mut().for_each(|t| *t = 0);
    });
    p.with_system(|s| s.delivery.log = lines(log));
    (p, dir)
}

/// Puts a time that is not long ago before each line.
fn lines(log: &str) -> String {
    let start = now() - 3600;
    let at =
        |i: usize| chrono::DateTime::from_timestamp(start + i as i64, 0).unwrap().format("%Y-%m-%d %H:%M:%S +0000");
    log.lines().enumerate().map(|(i, l)| format!("{} {l}\n", at(i))).collect()
}

fn any(p: &Test, op: AnyOp) -> AnyReply {
    p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap()
}

fn root(p: &Test, op: Op) -> Reply {
    let AnyReply::Delivery(r) = any(p, AnyOp::Delivery(op)) else { panic!() };
    r
}

fn as_user(p: &Test, user: &str, op: Op) -> Result<Reply, Failure> {
    let uid = p.lock().store.state.accounts[user].uid;
    match p.handle_local_user(Request { auth: Auth::LocalUser, op: AnyOp::Delivery(op) }, uid)? {
        AnyReply::Delivery(r) => Ok(r),
        other => panic!("{other:?}"),
    }
}

fn rows(reply: Reply) -> Vec<String> {
    let Reply::Found { rows, .. } = reply else { panic!("{reply:?}") };
    let row = |d: &Delivery| {
        let place = format!("{}{} {}", d.host, if d.remote { " remote" } else { "" }, d.message);
        format!(
            "{} {}<{}>{} {} [{}] {} | {place}",
            d.kind.name(),
            d.user,
            d.sender,
            d.sign_in,
            d.recipient,
            d.delivered_to,
            d.delivery_user
        )
    };
    rows.iter().map(row).collect()
}

fn see(p: &Test, user: &str, filter: Filter) -> Vec<String> {
    rows(as_user(p, user, Op::Search { account: Some(user.into()), filter }).unwrap())
}

const LOG: &str = "1xgVS3-000000001hY-2ATk <= x@out.example H=mail.out.example [192.0.2.7] P=esmtp S=300 for fw@bob.example
1xgVS3-000000001hY-2ATk => box <fw@bob.example> R=mailbox T=mailbox C=\"250 <box@eve.example> Saved\"
1xgVS3-000000001hY-2ATk => out@far.example <fw@bob.example> R=elsewhere T=remote_smtp H=mx.far.example [192.0.2.9] C=\"250 ok\"
1xgVS3-000000001hY-2ATk ** secret@far.example <fw@bob.example> R=elsewhere T=remote_smtp H=mx.far.example [192.0.2.9]: 550 no secret@far.example
1xgVS3-000000001hY-2ATk Completed QT=2s
1xgVS4-000000001hY-2ATk <= info@bob.example H=(pc) [192.0.2.8] P=esmtpsa A=plain:info@bob.example S=100 for box@eve.example x@far.example late@far.example
1xgVS4-000000001hY-2ATk => box <box@eve.example> R=mailbox T=mailbox C=\"250 <box@eve.example> Saved\"
1xgVS4-000000001hY-2ATk == x@far.example R=elsewhere T=remote_smtp defer (-44) H=mx.far.example [192.0.2.9]: 451 later
1xgVS5-000000001hY-2ATk <= eve@server.example.com U=eve P=local S=50 for x@far.example
1xgVS5-000000001hY-2ATk => x@far.example R=elsewhere T=remote_smtp H=mx.far.example [192.0.2.9] C=\"250 ok\"
1xgVS5-000000001hY-2ATk Completed QT=0s
H=(pc) [192.0.2.8] F=<info@bob.example> A=plain:info@bob.example rejected RCPT <y@far.example>: This account has reached its limit of messages per hour.
H=evil [192.0.2.66] F=<z@out.example> rejected RCPT <nobody@eve.example>: Unknown address";

#[test]
fn each_account_sees_its_own_side() {
    let (p, _dir) = panel(LOG);
    assert_eq!(
        see(&p, "bob", Filter::default()),
        [
            "success <x@out.example> fw@bob.example [box@eve.example] bob |  250 <box@eve.example> Saved",
            "success <x@out.example> fw@bob.example [out@far.example] bob | mx.far.example remote 250 ok",
            // Where eve's forwarder leads is not told.
            "failure <x@out.example> fw@bob.example [fw@bob.example] bob |  ",
            "inprogress bob<info@bob.example>info@bob.example late@far.example [late@far.example]  |  ",
            "success bob<info@bob.example>info@bob.example box@eve.example [box@eve.example] eve |  250 <box@eve.example> Saved",
            "defer bob<info@bob.example>info@bob.example x@far.example [x@far.example]  | mx.far.example remote 451 later",
            "failure bob<info@bob.example>info@bob.example y@far.example [y@far.example]  |  This account has reached its limit of messages per hour.",
        ]
    );
    assert_eq!(
        see(&p, "eve", Filter::default()),
        [
            "success <x@out.example> fw@bob.example [box@eve.example]  |  250 <box@eve.example> Saved",
            // Whose sign-in it was is not told.
            "success <info@bob.example> box@eve.example [box@eve.example] eve |  250 <box@eve.example> Saved",
            "success eve<eve@server.example.com>eve x@far.example [x@far.example]  | mx.far.example remote 250 ok",
            "failure <z@out.example> nobody@eve.example [nobody@eve.example] eve |  Unknown address",
        ]
    );
    let all = rows(root(&p, Op::Search { account: None, filter: Filter::default() }));
    assert_eq!(all.len(), 9);
    assert!(all[2].contains("[secret@far.example]"), "{all:?}");
}

#[test]
fn a_search_tells_nothing_that_the_row_hides() {
    let (p, _dir) = panel(LOG);
    let find = |f: Filter| see(&p, "bob", f).len();
    assert_eq!(find(Filter { recipient: "secret".into(), ..Filter::default() }), 0);
    assert_eq!(find(Filter { recipient: "OUT@".into(), ..Filter::default() }), 1);
    assert_eq!(find(Filter { host: "192.0.2.9".into(), kinds: vec![Kind::Failure], ..Filter::default() }), 0);
    assert_eq!(find(Filter { user: "eve".into(), ..Filter::default() }), 1);
    assert_eq!(find(Filter { place: Where::Remote, ..Filter::default() }), 2);
    assert_eq!(find(Filter { place: Where::RemoteOrFailed, ..Filter::default() }), 4);
    assert_eq!(find(Filter { end: 1, ..Filter::default() }), 0);
    let newest = see(&p, "bob", Filter { most: 1, kinds: vec![Kind::Success], ..Filter::default() });
    assert!(newest.len() == 1 && newest[0].contains(" box@eve.example"), "{newest:?}");
    // Nor does another account's name help.
    assert_eq!(
        as_user(&p, "bob", Op::Search { account: Some("eve".into()), filter: Filter::default() }).unwrap_err(),
        Failure::MissingPrivilege("cpanel-api".into())
    );
    for op in [
        Op::Search { account: None, filter: Filter::default() },
        Op::Senders { account: None, filter: Filter::default() },
        Op::Pairs { start: 0, end: 0 },
        Op::Summary { start: 0, end: 0 },
        Op::Recipients { account: "bob".into(), start: 0, end: 0 },
        Op::Trace { account: None, address: "x@far.example".into() },
    ] {
        assert!(matches!(as_user(&p, "bob", op), Err(Failure::MissingPrivilege(_))));
    }
}

#[test]
fn a_new_owner_does_not_see_what_was_before() {
    let (p, _dir) = panel(LOG);
    let remove = |user: &str| any(&p, AnyOp::RemoveAccount { user: user.into(), keep_dns: false });
    remove("bob");
    any(&p, crate::every::create("bob"));
    assert_eq!(see(&p, "bob", Filter::default()), [""; 0]);
    // The same for a domain that another account gets.
    remove("bob");
    let _ = p.lock().store.update(|s| s.accounts.get_mut("eve").unwrap().limits.parked_domains = None);
    let add = domains::Op::AddAlias { account: "eve".into(), domain: "bob.example".into(), on: None };
    any(&p, AnyOp::Domains(add));
    assert_eq!(see(&p, "eve", Filter::default()).len(), 4);
}

#[test]
fn messages_are_counted_once_and_attempts_each() {
    let (p, _dir) = panel(LOG);
    let Reply::Senders(all) = root(&p, Op::Senders { account: None, filter: Filter::default() }) else { panic!() };
    let of = |user: &str| all.iter().find(|s| s.user == user).unwrap().clone();
    let bob = of("bob");
    assert_eq!(
        (&*bob.domain, &*bob.main_domain, &*bob.owner, bob.reached_limit),
        ("bob.example", "bob.example", "root", true)
    );
    assert_eq!(bob.counts, Counts { sent: 1, success: 1, defer: 1, failure: 1, in_progress: 1, bytes: 100 });
    assert_eq!(of("eve").counts, Counts { sent: 1, success: 1, bytes: 50, ..Counts::default() });
    assert_eq!(of("eve").domain, "server.example.com");
    assert_eq!(all.iter().filter(|s| s.user.is_empty()).map(|s| s.counts.sent).sum::<u64>(), 1);
    // To other servers only: eve's message, and bob's that waits.
    let filter = Filter { place: Where::Remote, ..Filter::default() };
    let Reply::Senders(mine) = as_user(&p, "bob", Op::Senders { account: Some("bob".into()), filter }).unwrap() else {
        panic!()
    };
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].counts, Counts { sent: 1, defer: 1, bytes: 100, ..Counts::default() });

    let numbers = |op| match root(&p, op) {
        Reply::Numbers(all) => all,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        numbers(Op::Recipients { account: "bob".into(), start: 0, end: 0 }),
        [("info@bob.example".to_owned(), 3)]
    );
    assert_eq!(numbers(Op::Pairs { start: 0, end: 0 }), [("bob".to_owned(), 3), ("eve".to_owned(), 1)]);
}

#[test]
fn the_summary_is_about_the_whole_server() {
    let (p, _dir) = panel(LOG);
    let Reply::Summary(s) = root(&p, Op::Summary { start: 0, end: 0 }) else { panic!() };
    assert_eq!(s.received, Counts { sent: 3, success: 4, defer: 1, failure: 1, in_progress: 1, bytes: 450 });
    assert_eq!((s.refused, s.waiting[0].1, s.hours.iter().map(|h| h.0).sum::<u64>()), (2, 2, 3));
    assert_eq!(s.transports, [("mailbox".to_owned(), 2, 400), ("remote_smtp".to_owned(), 2, 350)]);
    assert_eq!(s.sending_hosts, [("mail.out.example [192.0.2.7]".to_owned(), 1, 300)]);
}

#[test]
fn the_way_of_an_address_ends_at_another_account() {
    let (p, _dir) = panel("");
    p.with_system(|s| {
        s.delivery.routes.insert("fw@bob.example".into(), "secret@far.example\n    <-- ch@eve.example\n    <-- fw@bob.example\n  router = elsewhere, transport = remote_smtp\n  host mx [192.0.2.9] MX=1\n".into());
    });
    let ask = |user: &str, address: &str| match as_user(
        &p,
        user,
        Op::Trace { account: Some(user.into()), address: address.into() },
    ) {
        Ok(Reply::Route(step)) => format!("{:?}", step.to),
        other => format!("{other:?}"),
    };
    let private = "[Address(Step { address: \"ch@eve.example\", to: [Private] })]";
    assert_eq!(ask("bob", "fw@bob.example"), private);
    assert_eq!(ask("bob", "ch@eve.example"), "[Private]");
    assert_eq!(ask("bob", "eve@server.example.com"), "[Private]");
    assert!(ask("bob", "x\n@far.example").contains("not a complete"));
    let Reply::Route(all) = root(&p, Op::Trace { account: None, address: "fw@bob.example".into() }) else { panic!() };
    assert!(
        format!("{all:?}").contains("secret@far.example\", to: [Servers([(\"mx\", \"192.0.2.9\", Some(1))"),
        "{all:?}"
    );
}

#[test]
fn what_a_list_passes_on_is_its_accounts() {
    let (p, _dir) = panel(
        "1xgVS4-000000001hY-2ATk <= news-bounces@bob.example H=(x) [127.0.0.1] P=esmtpa A=plain:panelkeel-lists S=100 for x@far.example",
    );
    let bob = "inprogress bob<news-bounces@bob.example>panelkeel-lists x@far.example [x@far.example]  |  ";
    assert_eq!(see(&p, "bob", Filter::default()), [bob]);
    assert_eq!(see(&p, "eve", Filter::default()), [""; 0]);
}
