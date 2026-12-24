use super::*;
use crate::FakeSystem;
use crate::server::Fake;
use crate::store::Store;
use panelkeel_proto::{Auth, Request};
use panelkeel_proto::{dns as dns_ops, settings as settings_ops};

struct Server {
    panel: Panel<FakeSystem>,
    fake: Fake,
    _dir: tempfile::TempDir,
}

fn v6(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let system = FakeSystem::default();
        let fake = system.server.clone();
        let s = Self { panel: Panel::new(store, system), fake, _dir: dir };
        for user in ["alice", "bob"] {
            s.root(AnyOp::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: None,
                contact_email: String::new(),
                package: "default".into(),
            })
            .unwrap();
        }
        s
    }
    fn root(&self, op: AnyOp) -> Result<AnyReply, String> {
        self.panel.handle(Request { auth: Auth::LocalRoot, op }, true).map_err(|e| match e {
            Failure::Rejected(m) => m,
            e => format!("{e:?}"),
        })
    }
    fn run(&self, op: Op) -> Result<Reply, String> {
        let AnyReply::Ipv6(reply) = self.root(AnyOp::Ipv6(op))? else { panic!("another kind of reply") };
        Ok(reply)
    }
    fn range(&self, name: &str, range: &str, available: bool) -> Result<Reply, String> {
        self.run(Op::AddRange { name: name.into(), range: range.into(), available, note: String::new() })
    }
    /// The address, or why there is none.
    fn enable(&self, user: &str, range: &str) -> Result<Ipv6Addr, String> {
        let op = Op::Enable { users: vec![user.into()], range: range.into() };
        let Reply::Enabled { addresses, failures, .. } = self.run(op)? else { panic!() };
        addresses.get(user).copied().ok_or_else(|| failures[user].clone())
    }
    fn disable(&self, user: &str) -> Result<(), String> {
        let Reply::Disabled { failures } = self.run(Op::Disable { users: vec![user.into()] })? else { panic!() };
        failures.get(user).map_or(Ok(()), |f| Err(f.clone()))
    }
    fn usage(&self, name: &str) -> (u64, u64, u64) {
        let Reply::Usage(u) = self.run(Op::Usage { name: name.into() }).unwrap() else { panic!() };
        (u.used, u.forbidden, u.free)
    }
    fn set(&self, key: &Key, value: &str) -> Result<(), String> {
        let (module, key, value) = (key.module, key.name.into(), value.into());
        self.root(AnyOp::Settings(settings_ops::Op::Set { module, key, value })).map(drop)
    }
    fn has(&self, address: &str) -> bool {
        let address: IpAddr = address.parse().unwrap();
        locked(&self.fake.now).addresses.iter().any(|f| f.address == address)
    }
    fn adds(&self, zone: &str, name: &str, kind: &str, data: &str) {
        let add = vec![dns_ops::Record {
            line_index: None,
            dname: name.into(),
            ttl: 60,
            record_type: kind.into(),
            data: vec![data.into()],
        }];
        let op =
            dns_ops::Op::EditZone { account: None, zone: zone.into(), serial: None, add, edit: vec![], remove: vec![] };
        self.root(AnyOp::Dns(op)).unwrap();
    }
    /// The names of this zone that lead to an IPv6 address, with it.
    fn aaaa(&self, zone: &str) -> Vec<(String, String)> {
        let op = dns_ops::Op::Records { account: None, zone: zone.into(), only_mx: false };
        let AnyReply::Dns(dns_ops::Reply::Records { records, .. }) = self.root(AnyOp::Dns(op)).unwrap() else {
            panic!()
        };
        let mut found: Vec<_> =
            records.iter().filter(|r| r.record_type == "AAAA").map(|r| (r.name.clone(), r.data[0].clone())).collect();
        found.sort();
        found
    }
}

fn state(ranges: &[(&str, &str, bool)]) -> store::State {
    let mut state = store::State::default();
    for (name, net, available) in ranges {
        let (net, note) = (net.parse().unwrap(), String::new());
        let new = Stored { net, available: *available, note, latest: None, reclaimed: BTreeSet::new() };
        state.ipv6.ranges.insert((*name).into(), new);
    }
    state
}

#[test]
fn addresses_are_chosen_around_what_is_forbidden() {
    let mut s = state(&[("web", "2001:db8:1::/120", true), ("routers", "2001:db8:1::/126", false)]);
    s.ipv6.ranges.get_mut("web").unwrap().latest = Some(v6("2001:db8:1::fe"));
    let web = s.ipv6.ranges["web"].clone();
    let forbidden = Forbidden::new(&s, &[v6("2001:db8:1::4"), v6("2001:db8:1::1"), v6("2001:db8:2::1")]);
    // The reserved range, the first address in it already, and one more.
    assert_eq!(forbidden.count(&web.net), 5);
    let mut used = BTreeSet::new();
    assert_eq!(forbidden.choose(&web, &used), Some(v6("2001:db8:1::ff")));
    used.insert(v6("2001:db8:1::ff"));
    // At the end it starts again with what became free.
    assert_eq!(forbidden.choose(&web, &used), Some(v6("2001:db8:1::5")));

    // Nothing is left, at the very end of the numbers too, and in a range that is wholly reserved.
    for net in ["2001:db8::1/128", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"] {
        let s = state(&[("web", net, true)]);
        let web = &s.ipv6.ranges["web"];
        let forbidden = Forbidden::new(&s, &[]);
        assert_eq!(forbidden.choose(web, &BTreeSet::new()), Some(web.net.addr()));
        assert_eq!(forbidden.choose(web, &[web.net.addr()].into()), None);
    }
    let s = state(&[("web", "2001:db8::/64", true), ("all", "2001:db8::/48", false)]);
    let web = &s.ipv6.ranges["web"];
    let forbidden = Forbidden::new(&s, &[]);
    assert_eq!((forbidden.choose(web, &BTreeSet::new()), forbidden.count(&web.net)), (None, 1 << 64));
}

#[test]
fn ranges_are_checked() {
    let s = Server::new();
    s.set(&ADDRESS, "2001:db8::5").unwrap();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    let bad = [
        ("web", "2001:db8:2::/64"),
        ("shared", "2001:db8:2::/64"),
        ("", "2001:db8:2::/64"),
        (" x", "2001:db8:2::/64"),
        ("a\nb", "2001:db8:2::/64"),
        ("x", "2001:db8:1:0:1::/80"),
        ("x", "2001:db8::/47"),
        ("x", "2001:db8::/64"),
        ("x", "2001:db8:2::1/64"),
        ("x", "2001:db8:2::"),
        ("x", "2001::/16"),
        ("x", "fe80::/64"),
        ("x", "::/64"),
        ("x", "::ffff:192.0.2.0/120"),
        ("x", "ff02::/64"),
        ("x", "192.0.2.0/24"),
        ("x", "2001:db8:2::/64; reboot"),
    ];
    for (name, range) in bad {
        assert!(s.range(name, range, true).is_err(), "{name:?} {range}");
    }
    s.range("private", "fd00:1::/64", true).unwrap();
    s.range("routers", "2001:db8:1::/124", false).unwrap();
    assert!(s.range("more", "2001:db8:1::8/125", false).is_err());
    let edit = |name: &str, new: &str| {
        s.run(Op::EditRange { name: name.into(), new_name: Some(new.into()), note: Some("rack 4".into()) })
    };
    assert!(edit("web", "private").is_err() && edit("nothing", "x").is_err() && edit("SHARED", "x").is_err());
    edit("web", "main").unwrap();
    let Reply::Ranges(all) = s.run(Op::Ranges).unwrap() else { panic!() };
    let names: Vec<_> = all.iter().map(|r| (r.name.as_str(), r.note.as_str())).collect();
    assert_eq!(names, [("SHARED", ""), ("main", "rack 4"), ("private", ""), ("routers", "")]);
}

#[test]
fn an_account_gets_an_address_and_gives_it_back() {
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    s.range("routers", "2001:db8:1::/126", false).unwrap();
    locked(&s.fake.now).gateways = vec![v6("2001:db8:1::4"), v6("fe80::1")];
    assert_eq!(s.enable("alice", "web"), Ok(v6("2001:db8:1::5")));
    assert!(s.has("2001:db8:1::5"));
    // Asking again changes nothing.
    assert_eq!(s.enable("alice", "web"), Ok(v6("2001:db8:1::5")));
    assert_eq!(s.enable("bob", "web"), Ok(v6("2001:db8:1::6")));
    let (used, forbidden, _) = s.usage("web");
    assert_eq!((used, forbidden), (2, 5));
    let busy = s.run(Op::RemoveRange { name: "web".into() }).unwrap_err();
    assert!(busy.contains("alice, bob"), "{busy}");
    s.run(Op::RemoveRange { name: "routers".into() }).unwrap();

    s.disable("alice").unwrap();
    assert!(!s.has("2001:db8:1::5") && s.has("2001:db8:1::6") && s.has("2001:db8::5"));
    assert!(s.disable("alice").is_err() && s.disable("carol").is_err() && s.enable("carol", "web").is_err());
    // Documented: another one than before.
    assert_eq!(s.enable("alice", "web"), Ok(v6("2001:db8:1::7")));

    s.root(AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
    assert!(!s.has("2001:db8:1::6"));
    let Reply::Ranges(all) = s.run(Op::Ranges).unwrap() else { panic!() };
    assert_eq!(
        (&all[0].users[..], &all[0].reclaimed[..]),
        (&["alice".to_owned()][..], &[v6("2001:db8:1::5"), v6("2001:db8:1::6")][..])
    );
    assert!(s.panel.lock().store.state.ipv6.bound.len() == 1);
}

#[test]
fn only_free_addresses_are_given() {
    let s = Server::new();
    s.range("two", "2001:db8:1::a/127", true).unwrap();
    locked(&s.fake.now).gateways = vec![v6("2001:db8:1::a")];
    assert_eq!(s.enable("bob", "two"), Ok(v6("2001:db8:1::b")));
    assert!(s.enable("alice", "two").unwrap_err().contains("no free address"));
    assert_eq!(s.usage("two"), (1, 1, 0));
    assert!(s.enable("alice", "nothing").is_err() && s.enable("alice", "SHARED").is_err());
    s.range("off", "2001:db8:3::/64", false).unwrap();
    assert!(s.enable("alice", "off").is_err());
    // The server's own address is in this range, and stays its own.
    s.range("own", "2001:db8::4/126", true).unwrap();
    assert_eq!(s.enable("alice", "own"), Ok(v6("2001:db8::6")));
}

#[test]
fn nothing_changes_if_the_system_refuses() {
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    locked(&s.fake.now).refuse_addresses = true;
    assert!(s.enable("alice", "web").is_err());
    assert!(of(&s.panel.lock().store.state, "alice").is_none() && s.aaaa("alice.example").is_empty());
    locked(&s.fake.now).refuse_addresses = false;
    // The next check clears up what could not be removed at once.
    s.panel.check_server();
    assert!(s.panel.lock().store.state.ipv6.bound.is_empty());
    locked(&s.fake.now).addresses.retain(|f| f.address.is_ipv4());
    let none = s.enable("alice", "web").unwrap_err();
    assert!(none.contains("has no IPv6"), "{none}");
}

#[test]
fn names_lead_to_the_address() {
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    s.adds("alice.example", "elsewhere", "A", "198.51.100.7");
    s.adds("alice.example", "own", "A", "192.0.2.1");
    s.adds("alice.example", "own", "AAAA", "2001:db8:9::9");
    let before = s.aaaa("alice.example");
    assert_eq!(before.len(), 1, "{before:?}");
    s.enable("alice", "web").unwrap();
    let with = s.aaaa("alice.example");
    let at = |name: &str| with.iter().find(|(n, _)| n == name).map(|(_, a)| a.as_str());
    let new = Some("2001:db8:1::1");
    assert_eq!((at("alice.example."), at("webmail.alice.example.")), (new, new), "{with:?}");
    assert_eq!((at("own.alice.example."), at("elsewhere.alice.example.")), (Some("2001:db8:9::9"), None));
    assert!(s.aaaa("bob.example").is_empty());

    // A new zone of the account has it from the beginning, and a reset brings it back.
    let new = dns_ops::Op::AddZone {
        zone: "second.example".into(),
        ip: "192.0.2.1".into(),
        ipv6: None,
        template: dns_ops::Template::Standard,
        owner: Some("alice".into()),
    };
    s.root(AnyOp::Dns(new)).unwrap();
    s.root(AnyOp::Dns(dns_ops::Op::ResetZone { zone: Some("alice.example".into()), owner: None })).unwrap();
    assert!(s.aaaa("alice.example").iter().any(|(n, _)| n == "alice.example."));
    s.disable("alice").unwrap();
    assert!(s.aaaa("alice.example").iter().all(|(_, a)| a != "2001:db8:1::1"));
    assert!(s.aaaa("second.example").is_empty());
}

/// The next owner of the address must not get the visitors of an account that is gone.
#[test]
fn zones_that_stay_forget_the_address() {
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    s.enable("alice", "web").unwrap();
    s.adds("alice.example", "own", "AAAA", "2001:db8:9::9");
    s.root(AnyOp::RemoveAccount { user: "alice".into(), keep_dns: true }).unwrap();
    assert_eq!(s.aaaa("alice.example"), [("own.alice.example.".to_owned(), "2001:db8:9::9".to_owned())]);
    s.root(AnyOp::Dns(dns_ops::Op::ResetZone { zone: Some("alice.example".into()), owner: None })).unwrap();
    assert!(s.aaaa("alice.example").is_empty());
}

#[test]
fn a_dynamic_name_gets_no_address_of_the_account() {
    use panelkeel_proto::dynamic;
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    let (domain, description) = ("home.alice.example".to_owned(), String::new());
    let make = dynamic::Op::Create { account: "alice".into(), domain, description };
    s.root(AnyOp::Dns(dns_ops::Op::Dynamic(make))).unwrap();
    s.adds("alice.example", "home", "A", "192.0.2.1");
    s.enable("alice", "web").unwrap();
    let with = s.aaaa("alice.example");
    assert!(!with.is_empty() && !with.iter().any(|(n, _)| n == "home.alice.example."), "{with:?}");
}

#[test]
fn accounts_follow_the_shared_address() {
    let s = Server::new();
    s.range("web", "2001:db8:1::/64", true).unwrap();
    for bad in ["2001:db8::77", "fe80::1", "192.0.2.1", "2001:db8:1::1", "x"] {
        assert!(s.set(&ADDRESS, bad).is_err(), "{bad}");
    }
    s.set(&ADDRESS, "2001:DB8:0::5").unwrap();
    assert_eq!(s.enable("alice", "SHARED"), Ok(v6("2001:db8::5")));
    assert_eq!(s.enable("bob", "SHARED"), Ok(v6("2001:db8::5")));
    assert!(s.set(&ADDRESS, "").unwrap_err().contains("alice, bob"));
    let mut other = locked(&s.fake.now).addresses[2].clone();
    other.address = "2001:db8::8".parse().unwrap();
    locked(&s.fake.now).addresses.push(other);
    s.set(&ADDRESS, "2001:db8::8").unwrap();
    assert_eq!(s.enable("bob", "SHARED"), Ok(v6("2001:db8::8")));
    assert!(s.aaaa("bob.example").iter().all(|(_, a)| a == "2001:db8::8") && !s.aaaa("bob.example").is_empty());
    s.disable("alice").unwrap();
    s.disable("bob").unwrap();
    // The server's own address never goes.
    assert!(s.has("2001:db8::8"));
    s.set(&ADDRESS, "").unwrap();
}

#[test]
fn the_panel_answers_over_ipv6_when_asked() {
    let s = Server::new();
    s.set(&LISTEN, "1").unwrap();
    assert!(locked(&s.fake.now).panel_over_ipv6);
    s.set(&LISTEN, "0").unwrap();
    assert!(!locked(&s.fake.now).panel_over_ipv6);
    locked(&s.fake.now).addresses.retain(|f| f.address.is_ipv4());
    assert!(s.set(&LISTEN, "1").is_err());
}
