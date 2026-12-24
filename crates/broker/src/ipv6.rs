//! IPv6: ranges of addresses, and one address for each account that wants one.
//!
//! This looks at the network, so like the rest of the work on the server it
//! runs without the lock on the panel's state, and takes that only for moments.

use crate::server::machine::{Added, Machine};
use crate::server::{every, found_addresses, locked};
use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, Panel, access, dns, internal, reject, session, store, system};
use ipnet::Ipv6Net;
use panelkeel_proto::ipv6::{Op, Range, Reply, SHARED, Usage};
use panelkeel_proto::settings::Module;
use panelkeel_proto::watch::{Answer, Found, Question};
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Reply as AnyReply};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr};

/// The address that accounts share. The name is the one in the documented file of basic settings.
const ADDRESS: Key = Key {
    module: Module::Basic,
    name: "ADDR6",
    kind: KeyKind::Text(shared_address),
    default: "",
    part: "the IPv6 address that accounts share",
};
/// Whether the panel itself answers over IPv6.
const LISTEN: Key = Key::main("ipv6_listen", KeyKind::Flag, "0", "the panel's own ports");

pub const SETTINGS: &[Key] = &[ADDRESS, LISTEN];

/// No provider gives a server more, and nobody needs a range that large.
const SHORTEST_PREFIX: u8 = 32;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    ranges: BTreeMap<String, Stored>,
    accounts: BTreeMap<String, Given>,
    /// The addresses that this server has for accounts. Written before the system changes, so
    /// that `settle` finds the ones that nobody needs, also after an interruption.
    pub bound: BTreeMap<Ipv6Addr, Added>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    net: Ipv6Net,
    /// Two ranges that are both available, or both not, never overlap.
    available: bool,
    note: String,
    latest: Option<Ipv6Addr>,
    reclaimed: BTreeSet<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Given {
    address: Ipv6Addr,
    shared: bool,
}

/// The address of an account.
pub(crate) fn of(state: &store::State, user: &str) -> Option<Ipv6Addr> {
    state.ipv6.accounts.get(user).map(|g| g.address)
}

/// Every address that an account has, each once.
pub(crate) fn addresses(state: &store::State) -> BTreeSet<Ipv6Addr> {
    state.ipv6.accounts.values().map(|g| g.address).collect()
}

pub(crate) fn users(state: &store::State, address: Ipv6Addr) -> Vec<String> {
    state.ipv6.accounts.iter().filter(|(_, g)| g.address == address).map(|(u, _)| u.clone()).collect()
}

/// Addresses on the internet, and those of private networks, which work like them.
fn is_usable(a: Ipv6Addr) -> bool {
    let first = a.segments()[0];
    first & 0xe000 == 0x2000 || first & 0xfe00 == 0xfc00
}

fn shared_address(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    match text.parse::<Ipv6Addr>() {
        Ok(a) if is_usable(a) => Ok(a.to_string()),
        _ => Err("“ADDR6” must be an IPv6 address that others can reach, or empty.".into()),
    }
}

fn shared(state: &store::State) -> Option<Ipv6Addr> {
    state.settings.text(&ADDRESS).parse().ok()
}

fn last(net: &Ipv6Net) -> Ipv6Addr {
    net.broadcast()
}

fn size(net: &Ipv6Net) -> u128 {
    // A range has at least `SHORTEST_PREFIX`, so this cannot overflow.
    1 << (128 - net.prefix_len())
}

/// The addresses that no account may get.
struct Forbidden {
    ranges: Vec<Ipv6Net>,
    single: BTreeSet<Ipv6Addr>,
}

impl Forbidden {
    /// `taken` are those of the server itself and of its gateways.
    fn new(state: &store::State, taken: &[Ipv6Addr]) -> Self {
        let ranges = state.ipv6.ranges.values().filter(|r| !r.available).map(|r| r.net).collect();
        // Every router of a network answers to its first address (RFC 4291, 2.6.1).
        let networks = state.ipv6.ranges.values().filter(|r| r.net.prefix_len() < 127).map(|r| r.net.network());
        Self { ranges, single: taken.iter().copied().chain(shared(state)).chain(networks).collect() }
    }

    /// Their number in this range.
    fn count(&self, net: &Ipv6Net) -> u128 {
        if self.ranges.iter().any(|r| r.contains(net)) {
            return size(net);
        }
        let ranges: u128 = self.ranges.iter().filter(|r| net.contains(*r)).map(size).sum();
        let alone = |a: &&Ipv6Addr| net.contains(*a) && !self.ranges.iter().any(|r| r.contains(*a));
        ranges + self.single.iter().filter(alone).count() as u128
    }

    /// The first address from `at` on that is free. Steps over whole ranges, so it ends soon in large ones.
    fn next(&self, net: &Ipv6Net, mut at: Ipv6Addr, used: &BTreeSet<Ipv6Addr>) -> Option<Ipv6Addr> {
        let after = |a: Ipv6Addr| a.to_bits().checked_add(1).map(Ipv6Addr::from_bits);
        while net.contains(&at) {
            if let Some(range) = self.ranges.iter().find(|r| r.contains(&at)) {
                at = after(last(range))?;
            } else if self.single.contains(&at) || used.contains(&at) {
                at = after(at)?;
            } else {
                return Some(at);
            }
        }
        None
    }

    /// Documented: an account that gets IPv6 again gets another address. So those
    /// that others had come last, when the range has no more.
    fn choose(&self, range: &Stored, used: &BTreeSet<Ipv6Addr>) -> Option<Ipv6Addr> {
        let first = range.net.network();
        let further = range.latest.and_then(|a| a.to_bits().checked_add(1)).map_or(first, Ipv6Addr::from_bits);
        self.next(&range.net, further, used).or_else(|| self.next(&range.net, first, used))
    }
}

fn check_name(name: &str) -> Result<(), Failure> {
    if name.eq_ignore_ascii_case(SHARED) {
        return reject("“SHARED” stands for the server's shared IPv6 address, which is the setting “ADDR6”.");
    }
    let good = !name.trim().is_empty() && name.trim() == name && !name.contains(char::is_control);
    if !good || name.chars().count() > 64 {
        return reject("The name of a range must have 1 to 64 characters, without spaces at its ends.");
    }
    Ok(())
}

fn check_note(note: &str) -> Result<(), Failure> {
    if note.contains(char::is_control) || note.chars().count() > 256 {
        return reject("The note must be one line of at most 256 characters.");
    }
    Ok(())
}

fn check_range(text: &str) -> Result<Ipv6Net, Failure> {
    let Ok(net) = text.trim().parse::<Ipv6Net>() else {
        return reject("The range must be written like 2001:db8:1::/64.");
    };
    if net.addr() != net.network() {
        return reject(format!("The range must begin with its first address: {}.", net.trunc()));
    }
    if net.prefix_len() < SHORTEST_PREFIX {
        return reject(format!("The range is too large. The largest is /{SHORTEST_PREFIX}."));
    }
    if !is_usable(net.network()) {
        return reject("These are not addresses that websites can have.");
    }
    Ok(net)
}

fn no_range<T>(name: &str) -> Result<T, Failure> {
    reject(format!("There is no IPv6 range “{}”.", name.escape_debug()))
}

fn ranges(state: &store::State) -> Vec<Range> {
    let shared = shared(state).map(|a| Range {
        name: SHARED.into(),
        range: format!("{a}/128"),
        first: a,
        last: a,
        available: true,
        note: String::new(),
        latest: Some(a),
        users: users(state, a),
        reclaimed: vec![],
    });
    let one = |(name, r): (&String, &Stored)| Range {
        name: name.clone(),
        range: r.net.to_string(),
        first: r.net.network(),
        last: last(&r.net),
        available: r.available,
        note: r.note.clone(),
        latest: r.latest,
        users: range_users(state, r),
        reclaimed: r.reclaimed.iter().copied().collect(),
    };
    shared.into_iter().chain(state.ipv6.ranges.iter().map(one)).collect()
}

/// A reserved range has no users: they have their addresses from another one.
fn range_users(state: &store::State, range: &Stored) -> Vec<String> {
    let given = state.ipv6.accounts.iter().filter(|(_, g)| range.available && range.net.contains(&g.address));
    given.map(|(u, _)| u.clone()).collect()
}

fn add_range<S: system::System>(
    p: &mut Inner<S>,
    name: String,
    range: &str,
    available: bool,
    note: String,
) -> Result<(), Failure> {
    check_name(&name)?;
    check_note(&note)?;
    let net = check_range(range)?;
    let state = &p.store.state;
    if state.ipv6.ranges.contains_key(&name) {
        return reject(format!("There is already an IPv6 range “{}”.", name.escape_debug()));
    }
    if let Some(a) = shared(state).filter(|a| net.contains(a)) {
        return reject(format!("The range contains {a}, the server's shared IPv6 address."));
    }
    let overlaps = |r: &Stored| r.available == available && (r.net.contains(&net) || net.contains(&r.net));
    // Undocumented: an available and a reserved range may overlap, as the documentation advises
    // for gateways. Two of a kind would only make it unclear whose an address is.
    if let Some((other, _)) = state.ipv6.ranges.iter().find(|(_, r)| overlaps(r)) {
        return reject(format!("The range overlaps with “{}”.", other.escape_debug()));
    }
    let new = Stored { net, available, note, latest: None, reclaimed: BTreeSet::new() };
    p.save(|s| drop(s.ipv6.ranges.insert(name, new))).map(drop)
}

fn edit_range<S: system::System>(
    p: &mut Inner<S>,
    name: &str,
    new_name: Option<String>,
    note: Option<String>,
) -> Result<(), Failure> {
    let new_name = new_name.unwrap_or_else(|| name.into());
    check_name(name)?;
    check_name(&new_name)?;
    note.as_deref().map_or(Ok(()), check_note)?;
    let ranges = &p.store.state.ipv6.ranges;
    let Some(old) = ranges.get(name) else { return no_range(name) };
    if name != new_name && ranges.contains_key(&new_name) {
        return reject(format!("There is already an IPv6 range “{}”.", new_name.escape_debug()));
    }
    let new = Stored { note: note.unwrap_or_else(|| old.note.clone()), ..old.clone() };
    let change = |s: &mut store::State| {
        s.ipv6.ranges.remove(name);
        s.ipv6.ranges.insert(new_name, new);
    };
    p.save(change).map(drop)
}

fn remove_range<S: system::System>(p: &mut Inner<S>, name: &str) -> Result<(), Failure> {
    check_name(name)?;
    let state = &p.store.state;
    let Some(range) = state.ipv6.ranges.get(name) else { return no_range(name) };
    let users = range_users(state, range);
    if !users.is_empty() {
        return reject(format!("The range is used by: {}. Take IPv6 from these accounts first.", users.join(", ")));
    }
    p.save(|s| drop(s.ipv6.ranges.remove(name))).map(drop)
}

fn usage(state: &store::State, name: &str, taken: &[Ipv6Addr]) -> Result<Usage, Failure> {
    let few = |n: u128| n.min(i64::MAX as u128) as u64;
    if name == SHARED
        && let Some(a) = shared(state)
    {
        return Ok(Usage { used: u64::from(!users(state, a).is_empty()), forbidden: 1, free: 0 });
    }
    let Some(range) = state.ipv6.ranges.get(name) else { return no_range(name) };
    let used = addresses(state).iter().filter(|a| range.net.contains(*a)).count() as u128;
    let forbidden = Forbidden::new(state, taken).count(&range.net);
    // Documented: an address that is both used and forbidden counts twice, so there can be more free ones.
    let free = size(&range.net).saturating_sub(used + forbidden);
    Ok(Usage { used: few(used), forbidden: few(forbidden), free: few(free) })
}

/// Written into the account's zones and the state, or nowhere.
fn give<S: system::System>(p: &mut Inner<S>, user: &str, given: Given) -> Result<(), Failure> {
    // Both can have changed since the plan was made.
    p.account(user)?;
    if of(&p.store.state, user).is_some() {
        return reject("The account has an IPv6 address already.");
    }
    replace(p, user, Some(given))
}

/// Changes the zones first, because they can fail, and puts them back if the state cannot be saved.
fn replace<S: system::System>(p: &mut Inner<S>, user: &str, new: Option<Given>) -> Result<(), Failure> {
    let old = p.store.state.ipv6.accounts.get(user).copied();
    let (from, to) = (old.map(|g| g.address), new.map(|g| g.address));
    dns::readdress6(p, user, from, to)?;
    let saved = p.save(|s| match new {
        Some(g) => take(&mut s.ipv6, user, g),
        None => release(&mut s.ipv6, user),
    });
    if saved.is_err()
        && let Err(undo) = dns::readdress6(p, user, to, from)
    {
        panelkeel_log::error!("could not undo the change of {user}'s DNS: {undo:?}");
    }
    saved.map(drop)
}

fn take(state: &mut State, user: &str, given: Given) {
    state.accounts.insert(user.into(), given);
    if let Some(r) = state.ranges.values_mut().find(|r| r.available && r.net.contains(&given.address)) {
        r.latest = Some(given.address);
        r.reclaimed.remove(&given.address);
    }
}

fn release(state: &mut State, user: &str) {
    let Some(given) = state.accounts.remove(user) else { return };
    if let Some(r) = state.ranges.values_mut().find(|r| r.available && r.net.contains(&given.address)) {
        r.reclaimed.insert(given.address);
    }
}

/// Runs before the system user goes, when its zones are gone. The server gives up the address in `settle`.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if of(&p.store.state, user).is_none() {
        return Ok(());
    }
    p.store.update(|s| release(&mut s.ipv6, user))
}

/// Looks at a new value of a setting, before it is saved.
pub(crate) fn check_setting<S: system::System>(p: &Inner<S>, key: &Key, value: &str) -> Result<(), Failure> {
    let state = &p.store.state;
    let machine = p.system.machine();
    let found = || found_addresses(&*machine).map_err(internal("read the server's addresses"));
    if key.name == LISTEN.name && value == "1" && !found()?.iter().any(|f| f.address.is_ipv6()) {
        return reject("IPv6 is switched off in this server's system, so the panel cannot answer over it.");
    }
    if key.name != ADDRESS.name {
        return Ok(());
    }
    let Ok(new) = value.parse::<Ipv6Addr>() else {
        let users = shared(state).map(|a| users(state, a)).unwrap_or_default();
        if users.is_empty() {
            return Ok(());
        }
        return reject(format!("The address is used by: {}. Take IPv6 from these accounts first.", users.join(", ")));
    };
    if let Some((name, _)) = state.ipv6.ranges.iter().find(|(_, r)| r.net.contains(&new)) {
        return reject(format!("{new} is in the IPv6 range “{}”, so it cannot be shared.", name.escape_debug()));
    }
    if !found()?.iter().any(|f| f.address == new) {
        return reject(format!("{new} is not an address of this server. Add it in the settings of the system first."));
    }
    Ok(())
}

/// Accounts follow a new shared address. Also runs with the old value, after an error.
pub(crate) fn setting_changed<S: system::System>(p: &mut Inner<S>, key: &Key) -> io::Result<()> {
    if key.name == LISTEN.name {
        return p.system.machine().answer_over_ipv6(p.store.state.settings.flag(&LISTEN));
    }
    let Some(address) = shared(&p.store.state) else { return Ok(()) };
    let accounts = p.store.state.ipv6.accounts.iter();
    let other: Vec<_> =
        accounts.filter(|(_, g)| g.shared && g.address != address).map(|(user, _)| user.clone()).collect();
    for user in other {
        replace(p, &user, Some(Given { address, shared: true }))
            .map_err(|e| io::Error::other(format!("{user}: {e:?}")))?;
    }
    Ok(())
}

/// Each name once, in the order of the call.
fn once(users: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    users.into_iter().filter(|u| seen.insert(u.clone())).collect()
}

/// For the list of accounts that failed.
fn why(user: &str, e: Failure) -> String {
    match e {
        Failure::Rejected(m) => m,
        e => {
            panelkeel_log::error!("{user}: {e:?}");
            "This failed. The reason is in the panel's log.".into()
        }
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn run_ipv6(&self, caller: &Caller, op: Op) -> Outcome {
        let op = AnyOp::Ipv6(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        caller.need("all")?;
        let AnyOp::Ipv6(op) = op else { return Err(Failure::AccessDenied) };
        if let Op::Ranges = op {
            return Ok(AnyReply::Ipv6(Reply::Ranges(ranges(&self.lock().store.state))));
        }
        let machine = self.machine();
        let m = &*machine;
        if let Op::Usage { name } = op {
            let found = found_addresses(m).map_err(internal("read the server's addresses"))?;
            let taken = self.taken(m, &found)?;
            return Ok(AnyReply::Ipv6(Reply::Usage(usage(&self.lock().store.state, &name, &taken)?)));
        }
        let _busy = locked(&self.server.busy);
        Ok(AnyReply::Ipv6(match op {
            Op::AddRange { name, range, available, note } => {
                add_range(&mut self.lock(), name, &range, available, note)?;
                Reply::Done
            }
            Op::EditRange { name, new_name, note } => {
                edit_range(&mut self.lock(), &name, new_name, note)?;
                Reply::Done
            }
            Op::RemoveRange { name } => {
                remove_range(&mut self.lock(), &name)?;
                Reply::Done
            }
            Op::Enable { users, range } => self.enable(m, once(users), &range)?,
            Op::Disable { users } => self.disable(m, once(users))?,
            Op::Ranges | Op::Usage { .. } => return Err(Failure::AccessDenied),
        }))
    }

    /// The server's own addresses and those of its gateways.
    fn taken(&self, m: &dyn Machine, found: &[Found]) -> Result<Vec<Ipv6Addr>, Failure> {
        // Without them an account could get the gateway's address, and nothing would reach the server any more.
        let mut taken = match m.ask(&Question::Gateways) {
            Ok(Answer::Gateways(all)) => all,
            Ok(_) => return Err(internal("read the gateways")(io::Error::other("an unexpected answer"))),
            Err(e) => return Err(internal("read the gateways")(e)),
        };
        let bound = self.lock().store.state.ipv6.bound.clone();
        let own = found.iter().filter_map(|f| if let IpAddr::V6(a) = f.address { Some(a) } else { None });
        taken.extend(own.filter(|a| !bound.contains_key(a)));
        Ok(taken)
    }

    fn enable(&self, m: &dyn Machine, wanted: Vec<String>, name: &str) -> Result<Reply, Failure> {
        if wanted.is_empty() {
            return reject("Name an account.");
        }
        let found = found_addresses(m).map_err(internal("read the server's addresses"))?;
        let taken = self.taken(m, &found)?;
        let (mut addresses, mut kept, mut failures) = (BTreeMap::new(), vec![], BTreeMap::new());
        let mut plan: Vec<(String, Given)> = vec![];
        {
            let p = self.lock();
            let state = &p.store.state;
            let mut range = state.ipv6.ranges.get(name).cloned();
            let shared = if name == SHARED {
                let Some(a) = shared(state) else {
                    return reject("The server has no shared IPv6 address. Set “ADDR6” in the basic settings first.");
                };
                if !found.iter().any(|f| f.address == a) {
                    return reject(format!("{a}, the shared IPv6 address, is not an address of this server now."));
                }
                Some(a)
            } else {
                match &range {
                    None => return no_range(name),
                    Some(r) if !r.available => return reject("The range is reserved, so accounts cannot have it."),
                    Some(_) => None,
                }
            };
            let forbidden = Forbidden::new(state, &taken);
            let mut used = self::addresses(state);
            for user in wanted {
                if !state.accounts.contains_key(&user) {
                    let text = format!("There is no account “{}”.", user.escape_debug());
                    failures.insert(user, text);
                } else if let Some(address) = of(state, &user) {
                    addresses.insert(user.clone(), address);
                    kept.push(user);
                } else if let Some(address) = shared {
                    plan.push((user, Given { address, shared: true }));
                } else if let Some(r) = &mut range
                    && let Some(address) = forbidden.choose(r, &used)
                {
                    used.insert(address);
                    r.latest = Some(address);
                    plan.push((user, Given { address, shared: false }));
                } else {
                    failures.insert(user, "The range has no free address left.".into());
                }
            }
        }
        self.bind(m, &found, &plan)?;
        for (user, given) in plan {
            let done = give(&mut self.lock(), &user, given);
            match done {
                Ok(()) => drop(addresses.insert(user, given.address)),
                Err(e) => {
                    let text = why(&user, e);
                    failures.insert(user, text);
                }
            }
        }
        self.settle(m);
        Ok(Reply::Enabled { addresses, kept, failures })
    }

    fn disable(&self, m: &dyn Machine, users: Vec<String>) -> Result<Reply, Failure> {
        if users.is_empty() {
            return reject("Name an account.");
        }
        let mut failures = BTreeMap::new();
        for user in users {
            let mut p = self.lock();
            let done = if !p.store.state.accounts.contains_key(&user) {
                reject(format!("There is no account “{}”.", user.escape_debug()))
            } else if of(&p.store.state, &user).is_none() {
                reject("The account has no IPv6 address.")
            } else {
                replace(&mut p, &user, None)
            };
            if let Err(e) = done {
                let text = why(&user, e);
                failures.insert(user, text);
            }
        }
        self.settle(m);
        Ok(Reply::Disabled { failures })
    }

    /// Gives the server the new addresses, all or none.
    fn bind(&self, m: &dyn Machine, found: &[Found], plan: &[(String, Given)]) -> Result<(), Failure> {
        let new: Vec<Ipv6Addr> = plan.iter().filter(|(_, g)| !g.shared).map(|(_, g)| g.address).collect();
        if new.is_empty() {
            return Ok(());
        }
        // Without a local address on it, IPv6 is switched off there.
        let Some(way) = found.iter().find(|f| f.outward && f.address.is_ipv6()) else {
            return reject(
                "The network interface that leads to the internet has no IPv6. Set it up in the system first, as your provider describes.",
            );
        };
        // Alone, so that the kernel does not look for the rest of the range on this network.
        let added = Added { prefix: 128, interface: way.interface.clone() };
        self.lock().save(|s| s.ipv6.bound.extend(new.iter().map(|a| (*a, added.clone()))))?;
        let apply = || -> io::Result<()> {
            let all = every(&self.lock().store.state);
            m.set_addresses(&all, &[])?;
            let after = found_addresses(m)?;
            match new.iter().find(|a| !after.iter().any(|f| f.address == **a)) {
                Some(missing) => Err(io::Error::other(format!("{missing} did not become active"))),
                None => Ok(()),
            }
        };
        apply().map_err(|e| {
            self.settle(m);
            internal("add the IPv6 addresses")(e)
        })
    }

    /// Takes the addresses from the server that no account has any more. What
    /// fails here is tried again with the next check. The caller holds `busy`.
    pub(crate) fn settle(&self, m: &dyn Machine) {
        let (all, gone) = {
            let state = &self.lock().store.state;
            let used = addresses(state);
            let gone: Vec<_> = state.ipv6.bound.iter().filter(|(a, _)| !used.contains(a)).collect();
            let gone: Vec<_> = gone.into_iter().map(|(a, x)| (IpAddr::V6(*a), x.clone())).collect();
            let mut all = every(state);
            all.retain(|a, _| !gone.iter().any(|(g, _)| g == a));
            (all, gone)
        };
        if gone.is_empty() {
            return;
        }
        let work = || -> io::Result<()> {
            m.set_addresses(&all, &gone)?;
            let after = found_addresses(m)?;
            if let Some((a, _)) = gone.iter().find(|(a, _)| after.iter().any(|f| f.address == *a)) {
                return Err(io::Error::other(format!("{a} is still active")));
            }
            self.lock().store.update(|s| s.ipv6.bound.retain(|a, _| !gone.iter().any(|(g, _)| *g == IpAddr::V6(*a))))
        };
        if let Err(e) = work() {
            panelkeel_log::error!("addresses that no account has could not be removed: {e}");
        }
    }

    /// After an account was removed. If the server is being changed, the next check does it.
    pub(crate) fn settle_soon(&self) {
        let bound = !self.lock().store.state.ipv6.bound.is_empty();
        if bound && let Ok(_busy) = self.server.busy.try_lock() {
            self.settle(&*self.machine());
        }
    }
}

#[cfg(test)]
mod tests;
