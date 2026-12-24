//! Names whose address follows a home or office connection: a device there
//! calls a secret web address, and the name then points to where it called from.

use super::{Zones, change, find, holding, today, zone_of};
use crate::session::How;
use crate::{Caller, Inner, domains, features, internal, now, random_text, reject, store, system, validate};
use panelkeel_proto::dns::{Record, Reply as DnsReply, StoredRecord};
use panelkeel_proto::dynamic::{Name, Op, Reply};
use panelkeel_proto::{Failure, Secret};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub(crate) const FEATURE: &str = "dynamicdns";
const MOST: usize = 100;
/// The calls that are remembered for each name.
const CALLS: usize = 10;
/// Short, because the address can change at any time.
const TTL: u32 = 60;
/// Seconds between two changes of one name. Each one rewrites the zone.
const PAUSE: i64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    /// Stored as it is, because the customer's list shows it.
    pub id: Secret,
    pub account: String,
    pub domain: String,
    pub description: String,
    pub created: i64,
    #[serde(default)]
    pub calls: Vec<i64>,
    #[serde(default)]
    pub changed: Option<i64>,
}

/// A name goes with its zone.
pub(super) fn prune(names: &mut Vec<Stored>, zones: &Zones) {
    names.retain(|n| {
        zones.iter().any(|(zone, z)| z.owner == n.account && (n.domain == *zone || domains::below(&n.domain, zone)))
    });
}

/// Follows zones that get another name.
pub(super) fn rename(names: &mut [Stored], zones: &Zones, domains: &BTreeMap<String, String>) {
    for n in names {
        let holds = |zone: &&String| n.domain == **zone || domains::below(&n.domain, zone);
        let zone = zones.keys().filter(holds).max_by_key(|z| z.len());
        if let Some((from, to)) = zone.and_then(|z| domains.get_key_value(z)) {
            n.domain = format!("{}{to}", &n.domain[..n.domain.len() - from.len()]);
        }
    }
}

/// Whose name this secret moves. Nobody's if the account is suspended or has no such names any more.
pub(crate) fn owner(state: &store::State, id: &Secret) -> Option<String> {
    let found = state.dns.dynamic.iter().find(|n| crate::hash(&n.id.0) == crate::hash(&id.0))?;
    state.accounts.get(&found.account).filter(|a| a.suspension.is_none())?;
    features::has(state, &found.account, FEATURE).then(|| found.account.clone())
}

fn new_id() -> Result<Secret, Failure> {
    random_text(32, b"abcdefghijklmnopqrstuvwxyz").map(Secret).map_err(internal("make the address"))
}

fn text(description: &str) -> Result<String, Failure> {
    validate::line("description", description, 200).map_err(Failure::Rejected)?;
    Ok(description.trim().into())
}

fn address(r: &StoredRecord, name: &str) -> Option<IpAddr> {
    let here = matches!(r.record_type.as_str(), "A" | "AAAA") && r.name.strip_suffix('.') == Some(name);
    here.then(|| r.data.first()?.parse().ok()).flatten()
}

fn addresses<S: system::System>(p: &Inner<S>, account: &str, domain: &str) -> Result<Vec<IpAddr>, Failure> {
    let Some(zone) = zone_of(p, account, domain) else { return Ok(vec![]) };
    Ok(find(p, Some(account), &zone)?.2.stored().iter().filter_map(|r| address(r, domain)).collect())
}

/// Gives the name one address of this kind, or without one takes all of its addresses away.
fn point<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    domain: &str,
    to: Option<IpAddr>,
) -> Result<(bool, bool), Failure> {
    let Some(zone) = zone_of(p, account, domain) else {
        return reject("The account has no DNS zone for this name any more.");
    };
    let (zone, stored, old) = find(p, Some(account), &zone)?;
    let there = old.stored();
    let same_kind = |ip: &IpAddr| to.is_none_or(|t| t.is_ipv4() == ip.is_ipv4());
    let there: Vec<(u32, IpAddr)> =
        there.iter().filter_map(|r| address(r, domain).filter(same_kind).map(|ip| (r.line_index, ip))).collect();
    let right = match to {
        Some(ip) => matches!(there[..], [(_, one)] if one == ip),
        None => there.is_empty(),
    };
    if right {
        return Ok((false, p.system.serves_dns()));
    }
    let add: Vec<Record> = to
        .iter()
        .map(|ip| Record {
            line_index: None,
            dname: format!("{domain}."),
            ttl: TTL,
            record_type: if ip.is_ipv4() { "A" } else { "AAAA" }.into(),
            data: vec![ip.to_string()],
        })
        .collect();
    let lines: Vec<u32> = there.iter().map(|(line, _)| *line).collect();
    let new = old.edit(&add, &[], &lines, today()).map_err(Failure::Rejected)?;
    match change(p, zone, stored, &new)? {
        DnsReply::Changed { served, .. } => Ok((true, served)),
        _ => Ok((true, false)),
    }
}

/// Refuses a name that something else needs.
fn free<S: system::System>(p: &Inner<S>, account: &str, domain: &str) -> Result<(), Failure> {
    let state = &p.store.state;
    if state.dns.dynamic.iter().any(|n| n.domain == domain) {
        return reject(format!("“{domain}” is a dynamic name already."));
    }
    let mut sites = domains::names(state, account);
    sites.extend(sites.clone().iter().map(|n| format!("www.{n}")));
    if sites.iter().any(|n| n == domain) {
        return reject(format!("“{domain}” belongs to a website here, so its address cannot change."));
    }
    // The nearest zone of anybody: a part of the domain can be a zone of its own.
    let Some(zone) = zone_of(p, account, domain).filter(|z| holding(state, domain).is_some_and(|(n, _)| n == z)) else {
        return reject(format!("The account has no DNS zone for “{domain}”."));
    };
    let records = find(p, Some(account), &zone)?.2.stored();
    let mut kinds = records.iter().filter(|r| r.name.strip_suffix('.') == Some(domain)).map(|r| &*r.record_type);
    if let Some(kind) = kinds.find(|k| matches!(*k, "CNAME" | "NS")) {
        return reject(format!("“{domain}” has a {kind} record. Remove it first."));
    }
    Ok(())
}

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let account = match &op {
        Op::List { account }
        | Op::Create { account, .. }
        | Op::Delete { account, .. }
        | Op::Renew { account, .. }
        | Op::Describe { account, .. } => {
            caller.may_use(account)?;
            p.account(account)?;
            account.clone()
        }
        Op::Call => caller.user.clone(),
    };
    let at = |p: &Inner<S>, id: &Secret| {
        let mut all = p.store.state.dns.dynamic.iter();
        all.position(|n| n.account == account && crate::hash(&n.id.0) == crate::hash(&id.0))
    };
    let missing = || Failure::Rejected("The account has no dynamic name with this ID.".into());
    match op {
        Op::List { .. } => {
            let mine = p.store.state.dns.dynamic.iter().filter(|n| n.account == account);
            let read = |n: &Stored| -> Result<Name, Failure> {
                Ok(Name {
                    addresses: addresses(p, &account, &n.domain)?,
                    id: n.id.clone(),
                    domain: n.domain.clone(),
                    description: n.description.clone(),
                    created: n.created,
                    calls: n.calls.clone(),
                    changed: n.changed,
                })
            };
            mine.map(read).collect::<Result<_, _>>().map(Reply::Names)
        }
        Op::Create { domain, description, .. } => {
            let domain = validate::domain(domain.strip_suffix('.').unwrap_or(&domain)).map_err(Failure::Rejected)?;
            let description = text(&description)?;
            free(p, &account, &domain)?;
            if p.store.state.dns.dynamic.iter().filter(|n| n.account == account).count() >= MOST {
                return reject(format!("An account can have {MOST} dynamic names."));
            }
            let (id, created) = (new_id()?, now());
            let replaces = addresses(p, &account, &domain)?;
            let new = Stored { id: id.clone(), account, domain, description, created, calls: vec![], changed: None };
            p.save(|s| s.dns.dynamic.push(new))?;
            Ok(Reply::Made { id, created, replaces })
        }
        Op::Delete { id, .. } => {
            let Some(i) = at(p, &id) else { return Ok(Reply::Deleted(false)) };
            let domain = p.store.state.dns.dynamic[i].domain.clone();
            // The secret goes first: if the rest fails, nobody can move the name any more.
            p.save(|s| drop(s.dns.dynamic.remove(i)))?;
            point(p, &account, &domain, None)?;
            Ok(Reply::Deleted(true))
        }
        Op::Renew { id, .. } => {
            let i = at(p, &id).ok_or_else(missing)?;
            let id = new_id()?;
            p.save(|s| s.dns.dynamic[i].id = id.clone())?;
            Ok(Reply::Renewed { id })
        }
        Op::Describe { id, description, .. } => {
            let i = at(p, &id).ok_or_else(missing)?;
            let description = text(&description)?;
            p.save(|s| s.dns.dynamic[i].description = description)?;
            Ok(Reply::Described)
        }
        Op::Call => {
            let How::WebCall(id, ip) = &caller.how else { return Err(Failure::AccessDenied) };
            let i = at(p, id).ok_or(Failure::AccessDenied)?;
            let ip = ip.to_canonical();
            let local = match ip {
                IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
                IpAddr::V6(v6) => v6.is_unicast_link_local(),
            };
            if local || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return reject("The call comes from an address that nobody else can reach.");
            }
            // Only in memory, and on disk with the next change: whoever has the
            // secret could otherwise make the server write all the time.
            let calls = &mut p.store.state.dns.dynamic[i].calls;
            calls.insert(0, now());
            calls.truncate(CALLS);
            let Stored { domain, changed: last, .. } = p.store.state.dns.dynamic[i].clone();
            let (there, wait) = (addresses(p, &account, &domain)?, last.map_or(0, |t| t + PAUSE - now()));
            let same: Vec<_> = there.iter().filter(|a| a.is_ipv4() == ip.is_ipv4()).collect();
            if same != [&ip] && (1..=PAUSE).contains(&wait) {
                return reject(format!("The address changed a moment ago. Call again in {wait} seconds."));
            }
            let (changed, served) = point(p, &account, &domain, Some(ip))?;
            if changed {
                p.save(|s| s.dns.dynamic[i].changed = Some(now()))?;
            }
            Ok(Reply::Called { domain, address: ip, changed, served })
        }
    }
}

/// The names in a zone, for an account that gets it.
pub(crate) fn of_zone<S: system::System>(p: &Inner<S>, zone: &str) -> Vec<Stored> {
    let inside = |n: &&Stored| n.domain == zone || domains::below(&n.domain, zone);
    p.store.state.dns.dynamic.iter().filter(inside).cloned().collect()
}

/// They keep their secret addresses, so the devices need no change. Their records are in the zone.
pub(crate) fn adopt<S: system::System>(p: &mut Inner<S>, account: &str, names: &[Stored]) -> Result<(), Failure> {
    if names.is_empty() {
        return Ok(());
    }
    p.save(|s| {
        s.dns.dynamic.retain(|n| !names.iter().any(|m| m.id.0 == n.id.0));
        s.dns.dynamic.extend(names.iter().map(|n| Stored { account: account.into(), ..n.clone() }));
        prune(&mut s.dns.dynamic, &s.dns.zones);
    })
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeSystem, Panel, store::Store};
    use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, dns};

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        for user in ["bob", "eve"] {
            let (user, domain, package) = (user.to_owned(), format!("{user}.example"), "default".into());
            let op = AnyOp::CreateAccount { user, domain, password: None, contact_email: String::new(), package };
            ask(&p, Auth::LocalRoot, op).unwrap();
        }
        (p, dir)
    }

    fn ask(p: &Panel<FakeSystem>, auth: Auth, op: AnyOp) -> Outcome {
        p.handle(Request { auth, op }, true)
    }

    fn own(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
        match ask(p, Auth::LocalRoot, AnyOp::Dns(dns::Op::Dynamic(op))) {
            Ok(AnyReply::Dns(dns::Reply::Dynamic(r))) => Ok(r),
            Err(Failure::Rejected(m)) => Err(m),
            other => panic!("{other:?}"),
        }
    }

    fn create(p: &Panel<FakeSystem>, account: &str, domain: &str) -> Result<Secret, String> {
        match own(p, Op::Create { account: account.into(), domain: domain.into(), description: String::new() })? {
            Reply::Made { id, .. } => Ok(id),
            other => panic!("{other:?}"),
        }
    }

    fn call(p: &Panel<FakeSystem>, id: &Secret, ip: &str) -> Outcome {
        let auth = Auth::WebCall { id: id.clone(), ip: ip.parse().unwrap() };
        ask(p, auth, AnyOp::Dns(dns::Op::Dynamic(Op::Call)))
    }

    /// As if the last change was long ago.
    fn rest(p: &Panel<FakeSystem>) {
        for n in &mut p.lock().store.state.dns.dynamic {
            n.changed = n.changed.map(|t| t - PAUSE);
        }
    }

    fn all(p: &Panel<FakeSystem>, account: &str) -> Vec<Name> {
        match own(p, Op::List { account: account.into() }) {
            Ok(Reply::Names(names)) => names,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_name_follows_whoever_has_its_secret() {
        let (p, _d) = panel();
        let id = create(&p, "bob", "Home.bob.example").unwrap();
        assert_eq!(id.0.len(), 32);
        assert!(all(&p, "bob")[0].addresses.is_empty());
        let is = |want: &[&str]| {
            let found: Vec<_> = all(&p, "bob")[0].addresses.iter().map(ToString::to_string).collect();
            assert_eq!(found, want);
        };
        assert!(call(&p, &id, "198.51.100.7").is_ok());
        is(&["198.51.100.7"]);
        // The other kind of address has its own record, and an IPv4 address in IPv6 form is IPv4.
        rest(&p);
        assert!(call(&p, &id, "2001:db8::7").is_ok());
        is(&["198.51.100.7", "2001:db8::7"]);
        rest(&p);
        assert!(call(&p, &id, "::ffff:198.51.100.8").is_ok());
        assert!(all(&p, "bob")[0].addresses.contains(&"198.51.100.8".parse().unwrap()));
        // At once again only if nothing changes.
        assert!(call(&p, &id, "198.51.100.8").is_ok());
        assert!(matches!(call(&p, &id, "198.51.100.9"), Err(Failure::Rejected(_))));
        rest(&p);
        for bad in ["127.0.0.1", "::1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "fe80::1"] {
            assert!(matches!(call(&p, &id, bad), Err(Failure::Rejected(_))), "{bad}");
        }
        assert!(all(&p, "bob")[0].calls.len() > 3 && all(&p, "bob")[0].changed.is_some());

        let Ok(Reply::Renewed { id: new }) = own(&p, Op::Renew { account: "bob".into(), id: id.clone() }) else {
            panic!()
        };
        assert!(matches!(call(&p, &id, "198.51.100.9"), Err(Failure::AccessDenied)));
        assert!(call(&p, &new, "198.51.100.9").is_ok());
        own(&p, Op::Delete { account: "bob".into(), id: new.clone() }).unwrap();
        assert!(matches!(call(&p, &new, "198.51.100.9"), Err(Failure::AccessDenied)));
        let zone = p.lock().store.state.dns.zones["bob.example"].text.clone();
        assert!(!zone.contains("198.51.100") && !zone.contains("2001:db8::7"), "{zone}");
    }

    #[test]
    fn only_free_names_of_the_account() {
        let (p, _d) = panel();
        for bad in ["home.eve.example", "bob.example", "www.bob.example", "home.nobody.example", "-", "a b.bob.example"]
        {
            assert!(create(&p, "bob", bad).is_err(), "{bad}");
        }
        let id = create(&p, "bob", "home.bob.example").unwrap();
        assert!(create(&p, "bob", "home.bob.example").is_err());
        assert!(own(&p, Op::Renew { account: "eve".into(), id: id.clone() }).is_err());
        let gone = own(&p, Op::Delete { account: "eve".into(), id });
        assert!(matches!(gone, Ok(Reply::Deleted(false))));
        assert_eq!((all(&p, "bob").len(), all(&p, "eve").len()), (1, 0));
    }

    #[test]
    fn a_secret_opens_nothing_else_and_ends_with_the_account() {
        let (p, _d) = panel();
        let id = create(&p, "bob", "home.bob.example").unwrap();
        let auth = || Auth::WebCall { id: id.clone(), ip: "198.51.100.7".parse().unwrap() };
        for op in [Op::List { account: "bob".into() }, Op::Delete { account: "bob".into(), id: id.clone() }] {
            let answer = ask(&p, auth(), AnyOp::Dns(dns::Op::Dynamic(op)));
            assert!(matches!(answer, Err(Failure::AccessDenied)), "{answer:?}");
        }
        let answer = ask(&p, auth(), AnyOp::ListAccounts { search: None });
        assert!(matches!(answer, Err(Failure::AccessDenied)), "{answer:?}");
        // Nor can somebody who is signed in otherwise make such a call.
        let answer = ask(&p, Auth::LocalRoot, AnyOp::Dns(dns::Op::Dynamic(Op::Call)));
        assert!(matches!(answer, Err(Failure::AccessDenied)), "{answer:?}");

        ask(
            &p,
            Auth::LocalRoot,
            AnyOp::SuspendAccount { user: "bob".into(), reason: String::new(), lock: false, leave_ftp: false },
        )
        .unwrap();
        assert!(matches!(call(&p, &id, "198.51.100.7"), Err(Failure::AccessDenied)));
        ask(&p, Auth::LocalRoot, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
        assert!(p.lock().store.state.dns.dynamic.is_empty());
    }
}
