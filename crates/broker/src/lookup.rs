//! Questions to public DNS, for people. Nothing here decides what anyone may
//! do: the proof that a domain belongs to somebody is in `domains`, and asks
//! more carefully. The helper with the network does the asking, and the state
//! is not locked meanwhile.

use crate::server::machine::Machine;
use crate::{Caller, Failure, Panel, domains, mail, reject, resellers, session, system, validate};
use panelkeel_proto::lookup::{NotOurs, Op, Pointer, PointerCheck, Reply};
use panelkeel_proto::watch::{Answer, Kind, Looked, MOST_NAMES, Question, Wanted};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ADDRESSES: &[Kind] = &[Kind::Ipv4, Kind::Ipv6];
const MOST_DOMAINS: usize = 100;
/// More names than this for one address say nothing, and each costs a lookup.
const MOST_POINTERS: usize = 10;
/// No further questions are asked after this time.
const PATIENCE: Duration = Duration::from_secs(40);

/// The helper has a limited number of places, and DNS needs them too.
struct Place;

const MOST_ROUTES: usize = 3;
static ROUTES: AtomicUsize = AtomicUsize::new(0);

impl Place {
    fn take() -> Result<Self, Failure> {
        // Made first, so that it gives the number back in both cases.
        let place = Self;
        if ROUTES.fetch_add(1, Ordering::Relaxed) >= MOST_ROUTES {
            return reject("Others are doing the same at the moment. Please try again in a few seconds.");
        }
        Ok(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        ROUTES.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Asks for one request, which has an end.
struct Asker<'a> {
    machine: &'a dyn Machine,
    /// This server's addresses: what the internet sees, and the one it really has.
    own: Vec<(IpAddr, IpAddr)>,
    end: Instant,
}

impl Asker<'_> {
    /// In the order of the names. Nothing where no answer came.
    fn ask(&self, names: &[String], kinds: &[Kind]) -> Result<Vec<Option<Looked>>, Failure> {
        let mut all = vec![];
        for part in names.chunks(MOST_NAMES) {
            if Instant::now() >= self.end {
                break;
            }
            let names = part.iter().map(|name| Wanted { name: name.clone(), kinds: kinds.into() }).collect();
            match self.machine.ask(&Question::Lookup { names, own: self.own.clone() }) {
                Ok(Answer::Lookup(found)) if found.len() == part.len() => all.extend(found),
                Ok(_) => return reject("The helper that asks name servers gave no useful answer."),
                Err(e) => return Err(crate::internal("ask name servers")(e)),
            }
        }
        all.resize(names.len(), None);
        Ok(all)
    }

    fn is_ours(&self, address: &IpAddr) -> bool {
        self.own.iter().any(|(public, local)| public == address || local == address)
    }
}

fn no_answer(name: &str) -> String {
    format!("The name servers for “{name}” gave no answer. Please try again in a moment.")
}

fn names(domains: &[String]) -> Result<Vec<String>, Failure> {
    if domains.is_empty() || domains.len() > MOST_DOMAINS {
        return reject(format!("Name 1 to {MOST_DOMAINS} domains."));
    }
    domains.iter().map(|d| name(d)).collect()
}

fn name(text: &str) -> Result<String, Failure> {
    validate::domain(text.strip_suffix('.').unwrap_or(text)).map_err(Failure::Rejected)
}

/// The name under which DNS keeps the name of an address.
fn arpa(address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let digits = a.octets().into_iter().rev().map(|o| format!("{:x}.{:x}.", o & 15, o >> 4));
            digits.collect::<String>() + "ip6.arpa"
        }
    }
}

/// The internet cannot reach it, so nobody there gave it a name.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            let shared = first == 100 && (64..128).contains(&second);
            a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || shared
        }
        IpAddr::V6(a) => a.segments()[0] & 0xe000 != 0x2000,
    }
}

fn list(addresses: &[IpAddr]) -> String {
    addresses.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")
}

impl<S: system::System> Panel<S> {
    pub(crate) fn look_up(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let machine = self.lock().system.machine();
        let mut all = self.addresses(&*machine)?;
        all.retain(|a| !a.address.is_loopback());
        let own = all.iter().map(|a| (a.public, a.address)).collect();
        let asker = Asker { machine: &*machine, own, end: Instant::now() + PATIENCE };
        match op {
            Op::Route { account } => {
                caller.may_use(&account)?;
                let to = match &caller.how {
                    session::How::Session(key) => self.lock().live.place(key),
                    _ => None,
                };
                let Some(to) = to else {
                    return reject("The way can only be shown to somebody who is signed in with a browser.");
                };
                let _place = Place::take()?;
                match asker.machine.ask(&Question::Route(to)) {
                    Ok(Answer::Route(hops, reached)) => Ok(Reply::Route { to, hops, reached }),
                    Ok(_) => reject("The helper with the network gave no useful answer."),
                    Err(e) => Err(crate::internal("follow the way to an address")(e)),
                }
            }
            Op::Name { name: wanted, mail } => {
                let wanted = [name(&wanted)?];
                let kinds: &[Kind] = if mail { &[Kind::Ipv4, Kind::Ipv6, Kind::Mail] } else { ADDRESSES };
                match asker.ask(&wanted, kinds)?.pop().flatten() {
                    Some(found) => Ok(Reply::Name(found)),
                    None => reject(no_answer(&wanted[0])),
                }
            }
            Op::Local { account, domains } => {
                caller.may_use(&account)?;
                let domains = names(&domains)?;
                let mut asker = asker;
                // Those that the panel knows count too, also while they are not active.
                asker.own.extend(domains::our_addresses(&self.lock().store.state).into_iter().map(|a| (a, a)));
                let found = asker.ask(&domains, ADDRESSES)?;
                let judge = |(domain, found): (&String, Option<Looked>)| {
                    let Some(found) = found else { return Some(no_answer(domain)) };
                    let mut others = found.addresses.clone();
                    others.retain(|a| !asker.is_ours(a));
                    if found.addresses.is_empty() {
                        Some(format!("“{domain}” has no address in public DNS."))
                    } else if others.is_empty() {
                        None
                    } else {
                        Some(format!("“{domain}” leads to {}, which is not this server.", list(&others)))
                    }
                };
                Ok(Reply::Local(domains.iter().zip(found).map(judge).collect()))
            }
            Op::NameServers { account, domains } => {
                caller.may_use(&account)?;
                let domains = names(&domains)?;
                let ours: Vec<String> = {
                    let state = &self.lock().store.state;
                    resellers::name_servers(state, &account).iter().map(|n| n.to_ascii_lowercase()).collect()
                };
                let found = asker.ask(&domains, &[])?;
                let judge = |(domain, found): (&String, Option<Looked>)| {
                    // Documented: without a sure answer for every domain, the whole call fails.
                    let Some(found) = found else { return reject(no_answer(domain)) };
                    // The zone above answers for a name that nobody registered.
                    let registered = psl::domain_str(domain).is_some_and(|d| {
                        let zone = found.zone.to_ascii_lowercase();
                        zone == d || zone.ends_with(&format!(".{d}"))
                    });
                    let named = found.nameservers.iter().any(|n| ours.contains(&n.to_ascii_lowercase()));
                    if !registered && found.silent {
                        return reject(no_answer(domain));
                    }
                    Ok(if !registered || (found.nameserver_addresses.is_empty() && !named) {
                        let message = format!("“{domain}” has no name servers in public DNS, so nobody registered it.");
                        Some(NotOurs { unregistered: true, message })
                    } else if named || found.nameserver_addresses.iter().any(|a| asker.is_ours(a)) {
                        None
                    } else {
                        let others = found.nameservers.join(", ");
                        let message =
                            format!("“{domain}” uses the name servers {others}, which are not this server's.");
                        Some(NotOurs { unregistered: false, message })
                    })
                };
                Ok(Reply::NameServers(domains.iter().zip(found).map(judge).collect::<Result<_, _>>()?))
            }
            Op::Pointers { account, domains } => {
                match &account {
                    Some(account) => caller.may_use(account)?,
                    // The public chart does not list the function, so only full administrators may call it.
                    None => caller.need("all")?,
                }
                let (domains, helo, main) = {
                    let inner = self.lock();
                    let domains = mail::named(&inner, account.as_deref(), names(&domains)?)?;
                    (domains, inner.system.hostname(), inner.store.state.shared_ip.clone())
                };
                // Mail leaves from the main address, whatever address the account
                // has, and over IPv6 where the server has that. The system chooses
                // among several; the first is the usual one.
                let outward = all.iter().find(|a| a.address.is_ipv6() && a.up && !is_private(a.public));
                let from: Vec<IpAddr> = main.parse().into_iter().chain(outward.map(|a| a.public)).collect();
                let checks = pointers(&asker, &from, &helo)?;
                let of = |d: String| checks.iter().map(move |c| PointerCheck { domain: d.clone(), ..c.clone() });
                Ok(Reply::Pointers(domains.into_iter().flat_map(of).collect()))
            }
            Op::RememberPointers => {
                caller.need("all")?;
                let public: Vec<_> = all.iter().filter(|a| !is_private(a.public)).collect();
                let wanted: Vec<String> = public.iter().map(|a| arpa(a.public)).collect();
                let found = asker.ask(&wanted, &[Kind::Pointer])?;
                let mut inner = self.lock();
                let before = &inner.store.state.server.names;
                let (mut now, mut missing) = (BTreeMap::new(), vec![]);
                for (a, found) in public.iter().zip(found) {
                    let name = match found {
                        Some(found) => found.pointers.into_iter().next(),
                        None => {
                            missing.push(a.public);
                            before.get(&a.address).cloned()
                        }
                    };
                    now.extend(name.map(|n| (a.address, n)));
                }
                inner.save(|s| s.server.names = now)?;
                if missing.is_empty() {
                    return Ok(Reply::Remembered);
                }
                reject(format!("The name servers gave no answer for {}. The others are up to date.", list(&missing)))
            }
            Op::Obstacles => {
                caller.need("all")?;
                match machine.ask(&Question::Obstacles) {
                    Ok(Answer::Obstacles { ipv6, udp }) => Ok(Reply::Obstacles { ipv6, udp }),
                    Ok(_) => reject("The helper that asks name servers gave no useful answer."),
                    Err(e) => Err(crate::internal("ask name servers")(e)),
                }
            }
        }
    }
}

/// What each address is called, and whether those names lead back to it.
fn pointers(asker: &Asker, from: &[IpAddr], helo: &str) -> Result<Vec<PointerCheck>, Failure> {
    let wanted: Vec<IpAddr> = from.iter().copied().filter(|a| !is_private(*a)).collect();
    let names: Vec<String> = wanted.iter().map(|a| arpa(*a)).collect();
    let mut found: BTreeMap<_, _> = wanted.iter().copied().zip(asker.ask(&names, &[Kind::Pointer])?).collect();
    let all: HashSet<String> =
        found.values().flatten().flat_map(|f| f.pointers.iter().take(MOST_POINTERS).cloned()).collect();
    // A stranger can write anything there. What is no host name has no address.
    let all: Vec<String> = all.into_iter().filter(|n| name(n).is_ok()).collect();
    let addresses: BTreeMap<_, _> = all.iter().cloned().zip(asker.ask(&all, ADDRESSES)?).collect();
    let check = |address: IpAddr| {
        let mut check = PointerCheck {
            domain: String::new(),
            helo: helo.into(),
            address,
            private: is_private(address),
            arpa: arpa(address),
            nameservers: vec![],
            pointers: vec![],
            error: None,
        };
        if check.private {
            return check;
        }
        let Some(found) = found.remove(&address).flatten() else {
            check.error = Some(no_answer(&check.arpa));
            return check;
        };
        check.nameservers = found.nameservers;
        for name in found.pointers.into_iter().take(MOST_POINTERS) {
            let addresses = match addresses.get(&name) {
                Some(Some(found)) => found.addresses.clone(),
                Some(None) => {
                    check.error = Some(no_answer(&name));
                    vec![]
                }
                None => vec![],
            };
            check.pointers.push(Pointer { name, addresses });
        }
        check
    };
    Ok(from.iter().copied().map(check).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_become_names() {
        assert_eq!(arpa("192.0.2.17".parse().unwrap()), "17.2.0.192.in-addr.arpa");
        let six = "2001:db8:85a3::8a2e:370:7334".parse().unwrap();
        assert_eq!(arpa(six), "4.3.3.7.0.7.3.0.e.2.a.8.0.0.0.0.0.0.0.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa");
    }

    #[test]
    fn private_addresses_are_known() {
        for a in ["10.0.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "fe80::1", "fd00::1", "::1"] {
            assert!(is_private(a.parse().unwrap()), "{a}");
        }
        for a in ["192.0.2.1", "100.128.0.1", "2001:db8::1"] {
            assert!(!is_private(a.parse().unwrap()), "{a}");
        }
    }
}
