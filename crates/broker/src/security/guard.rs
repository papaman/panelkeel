//! Counts wrong passwords and stops whoever guesses them.
//!
//! Failures and blocks live in memory only: a restart of the broker forgets
//! them, and no customer can cause one. Lists and settings are in the state file.

use super::addresses::{self, Range};
use crate::{Caller, Inner, internal, now, reject, system};
use ipnet::IpNet;
use panelkeel_proto::security::{Attempt, GuardOp, GuardSettings, History, List, Reply, Service};
use panelkeel_proto::{Failure, Op as AnyOp, Outcome, Request};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv6Addr};

const DAY: i64 = 24 * 60 * 60;
/// Enough for every window, and few enough to look through for each sign-in.
const MOST_FAILURES: usize = 20_000;
const MOST_BLOCKS: usize = 10_000;
const MOST_RECORDS: usize = 5_000;
/// Ports of the panel, mail and FTP. Never 22: with a key, or on the console,
/// an administrator always gets in. Never 25, 80 or 443, which are for everyone.
const PORTS: &str =
    "21, 110, 143, 465, 587, 993, 995, 2077, 2078, 2079, 2080, 2082, 2083, 2085, 2086, 2087, 2095, 2096";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    settings: GuardSettings,
    allow: BTreeMap<Range, String>,
    deny: BTreeMap<Range, String>,
}

impl State {
    pub(super) fn is_on(&self) -> bool {
        self.settings.enabled && (self.settings.by_user || self.settings.by_address)
    }
}

/// An attempt that failed, or that has not succeeded yet.
struct Failed {
    id: u64,
    at: i64,
    service: Service,
    /// Lowercase, as it was typed. Shown only if there is such a user.
    user: String,
    ip: IpAddr,
    local: bool,
    /// The same password again counts once: a mail program repeats its own.
    key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Whom {
    Address(IpAddr),
    Day(IpAddr),
    /// A user name, for attempts from this server or from elsewhere.
    User(String, bool),
}

struct Block {
    since: i64,
    until: i64,
    service: Service,
    ip: IpAddr,
    /// The attempt that caused it. If that one succeeds after all, the block goes.
    cause: u64,
}

pub struct Live {
    salt: [u8; 32],
    last: u64,
    failed: VecDeque<Failed>,
    blocks: HashMap<Whom, Block>,
    /// Where each user signed in with the right password before.
    known: HashMap<String, Vec<IpAddr>>,
}

impl Default for Live {
    fn default() -> Self {
        let mut salt = [0; 32];
        // Without it, equal passwords would still only be recognised, never shown.
        let _ = getrandom::fill(&mut salt);
        Self { salt, last: 0, failed: VecDeque::new(), blocks: HashMap::new(), known: HashMap::new() }
    }
}

/// An IPv6 customer controls a whole /64, so that counts as one address.
pub(crate) fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}

/// Mail programs send names in any case. A very long one could fill the memory.
fn name(user: &str) -> String {
    if user.len() <= 255 { user.to_lowercase() } else { crate::hash(user) }
}

fn network(source: IpAddr) -> IpNet {
    let length = if source.is_ipv4() { 32 } else { 64 };
    IpNet::new(source, length).unwrap_or_else(|_| source.into())
}

impl Live {
    fn key(&self, user: &str, ip: IpAddr, password: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.salt);
        for part in [user, &ip.to_string(), password] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        hash.finalize().into()
    }

    fn blocked(&self, whom: &Whom) -> bool {
        self.blocks.get(whom).is_some_and(|b| now() < b.until)
    }

    fn tidy(&mut self, s: &GuardSettings) {
        let longest = s.history_minutes.max(s.user_minutes).max(s.address_minutes);
        let oldest = now() - i64::from(longest) * 60;
        while self.failed.front().is_some_and(|f| f.at <= oldest) || self.failed.len() > MOST_FAILURES {
            self.failed.pop_front();
        }
        if self.blocks.len() > MOST_BLOCKS {
            self.blocks.retain(|_, b| now() < b.until);
        }
        while self.blocks.len() > MOST_BLOCKS {
            let soonest = self.blocks.iter().min_by_key(|(_, b)| b.until).map(|(w, _)| w.clone());
            let Some(soonest) = soonest else { break };
            self.blocks.remove(&soonest);
        }
    }

    fn count(&self, minutes: u32, which: impl Fn(&Failed) -> bool) -> usize {
        let since = now() - i64::from(minutes) * 60;
        self.failed.iter().rev().take_while(|f| f.at > since).filter(|f| which(f)).count()
    }

    pub(super) fn forget_user(&mut self, user: &str) {
        self.known.remove(user);
    }
}

/// How the settings and lists treat an attempt, before anything is counted.
struct Place {
    user: String,
    source: IpAddr,
    local: bool,
    by_user: bool,
}

impl<S: system::System> Inner<S> {
    fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback()
            || ip.is_unspecified()
            || self.store.state.shared_ip.parse() == Ok(ip)
            || self.system.own_addresses().contains(&ip)
    }

    fn origin(&self, user: &str, ip: IpAddr) -> Place {
        let s = &self.store.state.security.guard.settings;
        let (user, source, local) = (name(user), source(ip), self.is_local(ip));
        // Every customer can reach root's sign-in from here, and root has the
        // console, so attempts from here always count for root.
        let by_user = s.by_user && (local || !s.local_only && (user != "root" || s.root));
        Place { user, source, local, by_user }
    }

    fn refused(&self, p: &Place, ip: IpAddr) -> bool {
        let State { settings: s, allow, deny } = &self.store.state.security.guard;
        let listed = |list: &BTreeMap<Range, String>| list.keys().any(|r| r.contains(ip));
        if !s.enabled || listed(allow) {
            return false;
        }
        if listed(deny) && !p.local {
            return true;
        }
        let live = &self.live.guard;
        // Many customers share the server's own addresses, so one of them must
        // not be able to block an address for all.
        if s.by_address && !p.local {
            let blocked = |whom| live.blocked(&whom);
            if s.address_failures == 0 || blocked(Whom::Address(p.source)) || blocked(Whom::Day(p.source)) {
                return true;
            }
        }
        // A stranger's guesses must not lock out the places a customer already used.
        let known = !p.local && live.known.get(&p.user).is_some_and(|k| k.contains(&p.source));
        p.by_user && !known && (s.user_failures == 0 || live.blocked(&Whom::User(p.user.clone(), p.local)))
    }

    fn block(&mut self, whom: Whom, seconds: i64, cause: u64, service: Service, ip: IpAddr) {
        if self.live.guard.blocked(&whom) {
            return;
        }
        let s = &self.store.state.security.guard.settings;
        let by_firewall = match &whom {
            Whom::Address(_) => s.firewall,
            Whom::Day(_) => s.firewall_day,
            Whom::User(..) => false,
        };
        match &whom {
            Whom::Address(ip) => panelkeel_log::warn!("too many wrong passwords: {ip} is blocked for a while"),
            Whom::Day(ip) => panelkeel_log::warn!("too many wrong passwords: {ip} is blocked for a day"),
            // Without the name: some people type their password there.
            Whom::User(user, _) if self.is_user(user) => {
                panelkeel_log::warn!("too many wrong passwords for {user}, the last from {ip}")
            }
            Whom::User(..) => panelkeel_log::warn!("too many wrong passwords for an unknown name, the last from {ip}"),
        }
        self.live.guard.blocks.insert(whom, Block { since: now(), until: now() + seconds, service, ip, cause });
        if by_firewall && let Err(e) = self.system.firewall_add(network(ip), seconds) {
            panelkeel_log::error!("the firewall does not block {ip}: {e}");
        }
    }

    fn is_user(&self, user: &str) -> bool {
        let state = &self.store.state;
        let owner = user.rsplit_once('@').map_or(user, |(_, domain)| domain);
        user == "root"
            || state.accounts.contains_key(user)
            || user.contains('@') && (state.accounts.values().any(|a| a.domain == owner) || state.domains.has(owner))
    }
}

/// Counts an attempt as failed until [`succeeded`] follows, so that many at
/// once do not get around the limits. `false` refuses it. A refused attempt
/// counts too, but not towards the short blocks, which would never end.
pub(crate) fn begin<S: system::System>(
    inner: &mut Inner<S>,
    service: Service,
    user: &str,
    ip: IpAddr,
    password: &str,
) -> bool {
    let s = inner.store.state.security.guard.settings.clone();
    if !s.enabled {
        return true;
    }
    inner.live.guard.tidy(&s);
    let p = inner.origin(user, ip);
    let refused = inner.refused(&p, ip);
    let key = inner.live.guard.key(&p.user, p.source, password);
    let live = &mut inner.live.guard;
    if live.failed.iter().any(|f| f.key == key) {
        return !refused;
    }
    live.last += 1;
    let id = live.last;
    let user = p.user.clone();
    live.failed.push_back(Failed { id, at: now(), service, user, ip: p.source, local: p.local, key });
    let allowed = inner.store.state.security.guard.allow.keys().any(|r| r.contains(ip));
    if s.by_address && !p.local && !allowed {
        let here = |f: &Failed| f.ip == p.source;
        if inner.live.guard.count(s.history_minutes, here) >= s.day_failures as usize {
            inner.block(Whom::Day(p.source), DAY, id, service, p.source);
        } else if !refused && inner.live.guard.count(s.address_minutes, here) >= s.address_failures as usize {
            inner.block(Whom::Address(p.source), i64::from(s.address_minutes) * 60, id, service, p.source);
        }
    }
    if p.by_user && !refused && !allowed {
        let same = |f: &Failed| f.user == p.user && f.local == p.local;
        if inner.live.guard.count(s.user_minutes, same) >= s.user_failures as usize {
            // Documented: one minute for each attempt that is allowed.
            let seconds = i64::from(s.user_failures) * 60;
            inner.block(Whom::User(p.user.clone(), p.local), seconds, id, service, p.source);
        }
    }
    !refused
}

/// For a sign-in without a password: whether one would be refused now, whatever it is.
pub(crate) fn is_refused<S: system::System>(inner: &Inner<S>, user: &str, ip: IpAddr) -> bool {
    inner.refused(&inner.origin(user, ip), ip)
}

/// The attempt that began last was right.
pub(crate) fn succeeded<S: system::System>(inner: &mut Inner<S>, service: Service, user: &str, ip: IpAddr) {
    let (user, source) = (name(user), source(ip));
    let live = &mut inner.live.guard;
    let known = live.known.entry(user.clone()).or_default();
    if !known.contains(&source) {
        known.insert(0, source);
        known.truncate(10);
    }
    let last = live.failed.iter().rposition(|f| f.service == service && f.user == user && f.ip == source);
    let Some(gone) = last.and_then(|n| live.failed.remove(n)) else { return };
    let before = live.blocks.len();
    live.blocks.retain(|_, b| b.cause != gone.id);
    if live.blocks.len() != before {
        renew_or_log(inner);
    }
}

/// Everything the firewall should do, as one change that happens completely or not at all.
fn firewall<S: system::System>(inner: &Inner<S>) -> Option<String> {
    let State { settings: s, allow, .. } = &inner.store.state.security.guard;
    if !s.enabled || !s.by_address || !(s.firewall || s.firewall_day) {
        return None;
    }
    let mut blocked: BTreeMap<IpNet, i64> = BTreeMap::new();
    for (whom, b) in &inner.live.guard.blocks {
        let ip = match whom {
            Whom::Address(ip) if s.firewall => ip,
            Whom::Day(ip) if s.firewall_day => ip,
            _ => continue,
        };
        let left = blocked.entry(network(*ip)).or_default();
        *left = (*left).max(b.until - now());
    }
    let blocked = blocked.iter().filter(|(_, left)| **left > 0).map(|(n, left)| (*n, format!("{n} timeout {left}s")));
    let blocked: Vec<(IpNet, String)> = blocked.collect();
    let allowed: Vec<(IpNet, String)> = allow.keys().flat_map(Range::nets).map(|n| (n, n.to_string())).collect();
    let set = |name: &str, family: &str, flags: &str, all: &[(IpNet, String)]| {
        let six = family == "ipv6_addr";
        let mine: Vec<&str> = all.iter().filter(|(n, _)| n.addr().is_ipv6() == six).map(|(_, t)| t.as_str()).collect();
        let elements = if mine.is_empty() { String::new() } else { format!("elements = {{ {} }}", mine.join(", ")) };
        format!("set {name} {{\ntype {family}\nflags {flags}\nauto-merge\n{elements}\n}}\n")
    };
    Some(format!(
        "table inet {TABLE} {{\n{}{}{}{}chain input {{\ntype filter hook input priority -10; policy accept;\n\
         tcp dport != {{ {PORTS} }} accept\nct state established,related accept\niif lo accept\n\
         ip saddr @allow4 accept\nip6 saddr @allow6 accept\nip saddr @blocked4 drop\nip6 saddr @blocked6 drop\n}}\n}}\n",
        set("allow4", "ipv4_addr", "interval", &allowed),
        set("allow6", "ipv6_addr", "interval", &allowed),
        // Without merging, which would lose the times.
        set("blocked4", "ipv4_addr", "interval,timeout", &blocked).replace("auto-merge\n", ""),
        set("blocked6", "ipv6_addr", "interval,timeout", &blocked).replace("auto-merge\n", ""),
    ))
}

pub(super) const TABLE: &str = "panelkeel_guard";

/// Makes the firewall match the lists, settings and blocks.
pub(crate) fn renew<S: system::System>(inner: &mut Inner<S>) -> io::Result<()> {
    let rules = firewall(inner);
    inner.system.firewall(rules.as_deref())
}

fn renew_or_log<S: system::System>(inner: &mut Inner<S>) {
    if let Err(e) = renew(inner) {
        panelkeel_log::error!("the firewall was not changed: {e}");
    }
}

fn check(s: &GuardSettings) -> Result<(), Failure> {
    let minutes = [s.user_minutes, s.address_minutes];
    if minutes.iter().any(|m| !(1..=1440).contains(m)) || s.history_minutes > 1440 {
        return reject("The time must be between 1 minute and 1440 minutes, which is a day.");
    }
    if [s.user_failures, s.address_failures, s.day_failures].iter().any(|n| *n > 1000) {
        return reject("At most 1000 attempts can be allowed.");
    }
    if s.day_failures == 0 {
        return reject("One wrong password at least must be allowed before an address is blocked for a day.");
    }
    Ok(())
}

pub(crate) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: GuardOp) -> Result<Reply, Failure> {
    caller.need("all")?;
    match op {
        GuardOp::Read { from } => {
            let State { settings, allow, deny } = &inner.store.state.security.guard;
            let texts = |l: &BTreeMap<Range, String>| l.iter().map(|(r, c)| (r.to_string(), c.clone())).collect();
            Ok(Reply::Guard {
                settings: settings.clone(),
                firewall_works: inner.system.firewall_works(),
                allow: texts(allow),
                deny: texts(deny),
                from_allowed: from.is_some_and(|ip| allow.keys().any(|r| r.contains(ip))),
            })
        }
        GuardOp::Save { settings, from } => {
            check(&settings)?;
            let guard = &inner.store.state.security.guard;
            // Zero refuses everyone who is not on the list.
            let closed = settings.by_address && settings.address_failures == 0
                || settings.by_user && settings.user_failures == 0;
            let allowed = from.is_none_or(|ip| guard.allow.keys().any(|r| r.contains(ip)));
            if settings.enabled && closed && !allowed {
                return reject(
                    "Zero attempts refuses everyone who is not on the list of allowed addresses, and you are not on it.",
                );
            }
            let before = guard.settings.clone();
            inner.save(|s| s.security.guard.settings = settings)?;
            if let Err(e) = renew(inner) {
                inner.save(|s| s.security.guard.settings = before)?;
                renew_or_log(inner);
                return Err(internal("change the firewall")(e));
            }
            if !inner.store.state.security.guard.settings.enabled {
                inner.live.guard.failed.clear();
                inner.live.guard.blocks.clear();
            }
            Ok(Reply::Done)
        }
        GuardOp::AddRecords { list, records, from } => add(inner, list, records, from),
        GuardOp::RemoveRecords { list, records } => {
            let (mut done, mut gone, mut failed) = (Vec::new(), Vec::new(), BTreeMap::new());
            let guard = &inner.store.state.security.guard;
            let mine = if list == List::Allow { &guard.allow } else { &guard.deny };
            for text in records {
                match addresses::parse(&text) {
                    Ok(r) if mine.contains_key(&r) => {
                        done.push(text);
                        gone.push(r);
                    }
                    Ok(_) => _ = failed.insert(text, "This address or range is not on the list.".into()),
                    Err(why) => _ = failed.insert(text, why),
                }
            }
            inner.save(|s| {
                let guard = &mut s.security.guard;
                let mine = if list == List::Allow { &mut guard.allow } else { &mut guard.deny };
                mine.retain(|r, _| !gone.contains(r));
            })?;
            renew_or_log(inner);
            Ok(Reply::Records { done, failed, lifted: 0 })
        }
        GuardOp::History => Ok(Reply::History(history(inner))),
        GuardOp::Forget { addresses } => {
            let ranges = addresses.map(|all| all.iter().map(|t| addresses::parse(t)).collect::<Result<Vec<_>, _>>());
            let ranges = ranges.transpose().map_err(Failure::Rejected)?;
            let (failures, firewall) = forget(inner, ranges.as_deref());
            Ok(Reply::Forgotten { failures, firewall })
        }
        // For `Panel::handle_guard` only.
        GuardOp::Begin { .. } | GuardOp::Succeeded { .. } => Err(Failure::AccessDenied),
    }
}

/// Returns how many failures were forgotten, and how many blocks the firewall lifted.
fn forget<S: system::System>(inner: &mut Inner<S>, ranges: Option<&[Range]>) -> (u64, u64) {
    let hit = |ip: IpAddr| ranges.is_none_or(|all| all.iter().any(|r| r.meets(&network(ip))));
    let settings = inner.store.state.security.guard.settings.clone();
    let live = &mut inner.live.guard;
    let before = live.failed.len();
    live.failed.retain(|f| !hit(f.ip));
    let mut firewall = 0;
    live.blocks.retain(|whom, b| {
        let gone = hit(b.ip);
        let by_firewall = match whom {
            Whom::Address(_) => settings.firewall,
            Whom::Day(_) => settings.firewall_day,
            Whom::User(..) => false,
        };
        firewall += u64::from(gone && by_firewall && now() < b.until);
        !gone
    });
    let failures = (before - live.failed.len()) as u64;
    renew_or_log(inner);
    (failures, firewall)
}

fn add<S: system::System>(
    inner: &mut Inner<S>,
    list: List,
    records: Vec<(String, String)>,
    from: Option<IpAddr>,
) -> Result<Reply, Failure> {
    let (mut done, mut good, mut failed) = (Vec::new(), Vec::new(), BTreeMap::new());
    let mut own = inner.system.own_addresses();
    own.extend(
        ["127.0.0.1".parse::<IpAddr>(), "::1".parse(), inner.store.state.shared_ip.parse()].into_iter().flatten(),
    );
    for (text, comment) in records {
        let why = match addresses::parse(&text) {
            Err(why) => why,
            Ok(_) if comment.chars().count() > 255 || comment.contains(char::is_control) => {
                "A comment can have at most 255 characters, on one line.".into()
            }
            // The list of allowed addresses wins, so somebody on it is safe.
            Ok(r) if list == List::Deny && from.is_some_and(|ip| r.contains(ip)) => {
                "This is your own address. You would lock yourself out.".into()
            }
            Ok(r) if list == List::Deny && own.iter().any(|ip| r.contains(*ip)) => {
                "This is an address of this server.".into()
            }
            Ok(r) => {
                done.push(r.to_string());
                good.push((r, comment));
                continue;
            }
        };
        failed.insert(text, why);
    }
    let guard = &inner.store.state.security.guard;
    if guard.allow.len() + guard.deny.len() + good.len() > MOST_RECORDS {
        return reject(format!("The lists can have at most {MOST_RECORDS} records. Use ranges."));
    }
    let ranges: Vec<Range> = good.iter().map(|(r, _)| *r).collect();
    inner.save(|s| {
        let guard = &mut s.security.guard;
        let (mine, other) =
            if list == List::Allow { (&mut guard.allow, &mut guard.deny) } else { (&mut guard.deny, &mut guard.allow) };
        for (range, comment) in good {
            other.remove(&range);
            mine.insert(range, comment);
        }
    })?;
    let lifted = if list == List::Allow { forget(inner, Some(&ranges)).1 } else { 0 };
    renew_or_log(inner);
    Ok(Reply::Records { done, failed, lifted })
}

fn history<S: system::System>(inner: &Inner<S>) -> History {
    let live = &inner.live.guard;
    let minutes = i64::from(inner.store.state.security.guard.settings.history_minutes);
    let shown_name = |user: &str| if inner.is_user(user) { user.to_owned() } else { String::new() };
    let shown = |f: &Failed| Attempt {
        user: shown_name(&f.user),
        ip: f.ip.to_string(),
        service: f.service,
        at: f.at,
        until: f.at + minutes * 60,
    };
    let mut all = History { failures: live.failed.iter().rev().take(1000).map(shown).collect(), ..Default::default() };
    for (whom, b) in live.blocks.iter().filter(|(_, b)| now() < b.until) {
        let user = if let Whom::User(user, _) = whom { shown_name(user) } else { String::new() };
        let entry = Attempt { user, ip: b.ip.to_string(), service: b.service, at: b.since, until: b.until };
        match whom {
            Whom::Address(_) => all.addresses.push(entry),
            Whom::Day(_) => all.days.push(entry),
            Whom::User(..) => all.users.push(entry),
        }
    }
    for list in [&mut all.addresses, &mut all.days, &mut all.users] {
        list.sort_by_key(|a| -a.at);
    }
    all
}

/// What `panelkeel-login-guard` may ask, on its own socket. The caller must
/// have made sure that the peer is root or that program's user.
pub(crate) fn from_service<S: system::System>(inner: &mut Inner<S>, request: Request) -> Outcome {
    use panelkeel_proto::security::Op;
    let AnyOp::Security(Op::Guard(op)) = request.op else { return Err(Failure::AccessDenied) };
    let reply = match op {
        // The panel counts its own, and must not be spoken for.
        GuardOp::Begin { service, user, ip, password } if service != Service::Panel => {
            Reply::MayTry(begin(inner, service, &user, ip, &password.0))
        }
        GuardOp::Succeeded { service, user, ip } if service != Service::Panel => {
            succeeded(inner, service, &user, ip);
            Reply::Done
        }
        _ => return Err(Failure::AccessDenied),
    };
    Ok(panelkeel_proto::Reply::Security(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeSystem, Panel, store::Store};
    use panelkeel_proto::security::Op;
    use panelkeel_proto::{Auth, Reply as Any};

    const AWAY: &str = "198.51.100.7";

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        (Panel::new(store, FakeSystem::default()), dir)
    }

    fn ask(p: &Panel<FakeSystem>, op: GuardOp) -> Result<Reply, Failure> {
        match p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Security(Op::Guard(op)) }, true)? {
            Any::Security(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn attempt(p: &Panel<FakeSystem>, user: &str, from: &str, password: &str) -> bool {
        begin(&mut p.lock(), Service::Mail, user, ip(from), password)
    }

    /// Different wrong passwords, and how many of them were checked.
    fn guess(p: &Panel<FakeSystem>, user: &str, from: &str, times: usize) -> usize {
        let first = p.lock().live.guard.last;
        (0..times).filter(|n| attempt(p, user, from, &format!("guess {first} {n}"))).count()
    }

    fn history(p: &Panel<FakeSystem>) -> History {
        match ask(p, GuardOp::History) {
            Ok(Reply::History(h)) => h,
            other => panic!("{other:?}"),
        }
    }

    fn firewall(p: &Panel<FakeSystem>) -> String {
        p.lock().system.security.firewall.clone().unwrap_or_default()
    }

    fn save(p: &Panel<FakeSystem>, change: impl FnOnce(&mut GuardSettings)) {
        let mut settings = GuardSettings::default();
        change(&mut settings);
        ask(p, GuardOp::Save { settings, from: None }).unwrap();
    }

    #[test]
    fn an_address_is_blocked_and_then_for_a_day() {
        let (p, _dir) = panel();
        assert_eq!(guess(&p, "root", AWAY, 7), 5);
        assert!(!attempt(&p, "root", AWAY, "the right one"), "not even the right password is checked");
        assert!(attempt(&p, "root", "198.51.100.8", "x"), "others are not affected");
        assert_eq!((history(&p).addresses.len(), history(&p).days.len()), (1, 0));
        assert!(p.lock().system.security.blocked.is_empty(), "the firewall is only for a day's block");
        guess(&p, "root", AWAY, 30);
        assert_eq!(history(&p).days[0].ip, AWAY);
        assert_eq!(p.lock().system.security.blocked, ["198.51.100.7/32".parse().unwrap()]);
        // A new version of the rules keeps the block.
        renew(&mut p.lock()).unwrap();
        assert!(firewall(&p).contains("198.51.100.7/32 timeout 86"));
        assert!(!firewall(&p).contains(" 22"), "SSH stays open in the firewall");
        let Ok(Reply::Forgotten { failures, firewall: lifted }) =
            ask(&p, GuardOp::Forget { addresses: Some(vec![AWAY.into()]) })
        else {
            panic!()
        };
        assert!(failures >= 30 && lifted == 1);
        assert!(!firewall(&p).contains(AWAY));
        assert!(attempt(&p, "root", AWAY, "the right one"));
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let (p, _dir) = panel();
        let checked = (1..=9).filter(|n| attempt(&p, "root", &format!("2001:db8:1:2::{n}"), &format!("g{n}"))).count();
        assert_eq!(checked, 5);
        assert!(attempt(&p, "root", "2001:db8:1:3::1", "x"));
        assert!(!attempt(&p, "root", "2001:db8:1:2:ffff::1", "x"));
    }

    #[test]
    fn the_same_wrong_password_counts_once_and_right_ones_not_at_all() {
        let (p, _dir) = panel();
        assert!((0..50).all(|_| attempt(&p, "bob@bob.example", AWAY, "old password")));
        for n in 0..50 {
            assert!(attempt(&p, "bob", AWAY, "right"), "{n}");
            succeeded(&mut p.lock(), Service::Mail, "BOB", ip(AWAY));
        }
        assert_eq!(history(&p).failures.len(), 1);
        // The fifth attempt blocks at once, so that many at the same time do
        // not get through, and the block goes if it was the right password.
        guess(&p, "bob", AWAY, 3);
        assert!(attempt(&p, "bob", AWAY, "right"));
        assert_eq!(history(&p).addresses.len(), 1);
        succeeded(&mut p.lock(), Service::Mail, "bob", ip(AWAY));
        assert_eq!(history(&p).addresses.len(), 0);
    }

    #[test]
    fn customers_cannot_block_the_servers_own_addresses() {
        let (p, _dir) = panel();
        for from in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "192.0.2.1", "192.0.2.2"] {
            for user in ["a", "b", "c", "d"] {
                guess(&p, user, from, 10);
            }
        }
        assert!(attempt(&p, "bob", "127.0.0.1", "x"));
        let h = history(&p);
        assert!(h.addresses.is_empty() && h.days.is_empty());
        // One name is blocked for attempts from here, and only from here.
        assert!(!attempt(&p, "a", "127.0.0.1", "x"));
        assert!(attempt(&p, "a", AWAY, "x"));
        assert_eq!(guess(&p, "root", "127.0.0.1", 30), 15, "also root, whom every customer could try");
        assert!(attempt(&p, "root", AWAY, "x"));
    }

    #[test]
    fn a_user_name_counts_over_all_addresses_if_wanted() {
        let (p, _dir) = panel();
        let far = |p: &Panel<FakeSystem>, user: &str| {
            (1..=40).filter(|n| attempt(p, user, &format!("203.0.113.{n}"), &format!("g{n}"))).count()
        };
        assert_eq!(far(&p, "bob"), 40, "documented: by default only for attempts from this server");
        ask(&p, GuardOp::Forget { addresses: None }).unwrap();
        save(&p, |s| s.local_only = false);
        attempt(&p, "bob", AWAY, "right");
        succeeded(&mut p.lock(), Service::Mail, "bob", ip(AWAY));
        assert_eq!((far(&p, "bob"), far(&p, "root")), (15, 40));
        assert!(attempt(&p, "bob", AWAY, "right"), "where the customer was before");
        save(&p, |s| (s.local_only, s.root) = (false, true));
        assert_eq!(guess(&p, "root", "203.0.113.200", 3), 1, "the first one brings the block");
    }

    #[test]
    fn lists_win_and_nobody_locks_themselves_out() {
        let (p, _dir) = panel();
        let add = |list, text: &str, from: Option<&str>| {
            let records = vec![(text.to_owned(), "why".to_owned())];
            match ask(&p, GuardOp::AddRecords { list, records, from: from.map(ip) }).unwrap() {
                Reply::Records { done, failed, lifted, .. } => (done.len(), failed.into_values().next(), lifted),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(add(List::Deny, "198.51.100.0/24", None).0, 1);
        assert!(!attempt(&p, "bob", AWAY, "x"));
        assert_eq!(guess(&p, "bob", "203.0.113.5", 40), 5);
        assert_eq!(add(List::Allow, "203.0.113.5", None).2, 1, "a new record lifts the block");
        assert_eq!(guess(&p, "bob", "203.0.113.5", 40), 40);
        assert_eq!(add(List::Allow, AWAY, None).0, 1);
        assert!(attempt(&p, "bob", AWAY, "x"), "allowed wins over refused");
        assert!(add(List::Deny, "203.0.113.0-50", Some("203.0.113.9")).1.unwrap().contains("own address"));
        for own in ["127.0.0.1", "0.0.0.0/0", "192.0.2.2", "::/0"] {
            assert!(add(List::Deny, own, None).1.unwrap().contains("this server"), "{own}");
        }
        assert!(add(List::Allow, "nonsense", None).1.is_some());
        let zero = GuardSettings { address_failures: 0, ..Default::default() };
        assert!(ask(&p, GuardOp::Save { settings: zero.clone(), from: Some(ip("203.0.113.9")) }).is_err());
        ask(&p, GuardOp::Save { settings: zero, from: Some(ip(AWAY)) }).unwrap();
        assert!(attempt(&p, "bob", AWAY, "x") && !attempt(&p, "bob", "203.0.113.9", "x"));
        save(&p, |s| s.enabled = false);
        assert!(attempt(&p, "bob", "203.0.113.9", "x"));
        assert_eq!(firewall(&p), "");
    }

    #[test]
    fn a_failing_firewall_changes_nothing() {
        let (p, _dir) = panel();
        p.with_system(|s| s.security.fail_firewall = true);
        let settings = GuardSettings { firewall: true, ..Default::default() };
        assert!(ask(&p, GuardOp::Save { settings, from: None }).is_err());
        assert!(!p.lock().store.state.security.guard.settings.firewall);
        assert_eq!(guess(&p, "root", AWAY, 40), 5, "the panel itself still refuses");
    }

    #[test]
    fn names_that_nobody_has_are_not_shown() {
        let (p, _dir) = panel();
        attempt(&p, "my secret password", AWAY, "x");
        attempt(&p, "root", AWAY, "x");
        let names: Vec<String> = history(&p).failures.into_iter().map(|f| f.user).collect();
        assert_eq!(names, ["root", ""]);
        attempt(&p, &"x".repeat(100_000), AWAY, "x");
        assert!(p.lock().live.guard.failed.iter().all(|f| f.user.len() < 256));
    }

    #[test]
    fn the_memory_is_bounded() {
        let (p, _dir) = panel();
        save(&p, |s| s.address_failures = 1);
        let mut inner = p.lock();
        for n in 0..(MOST_FAILURES as u32 / 2 + 3000) {
            let from = IpAddr::from((0x0b00_0000 + n).to_be_bytes());
            inner.live.guard.failed.truncate(100);
            begin(&mut inner, Service::Mail, "root", from, "x");
        }
        assert!(inner.live.guard.blocks.len() <= MOST_BLOCKS + 1);
    }

    #[test]
    fn the_guard_program_can_ask_nothing_else() {
        let (p, _dir) = panel();
        let ask = |auth, op| p.handle_guard(Request { auth, op: AnyOp::Security(Op::Guard(op)) });
        let begin = |service| GuardOp::Begin {
            service,
            user: "root".into(),
            ip: ip(AWAY),
            password: panelkeel_proto::Secret("x".into()),
        };
        assert!(ask(Auth::LoginGuard, begin(Service::Ssh)).is_ok());
        for (auth, op) in [
            (Auth::LoginGuard, begin(Service::Panel)),
            (Auth::LoginGuard, GuardOp::Read { from: None }),
            (Auth::LoginGuard, GuardOp::Forget { addresses: None }),
            (Auth::LocalRoot, begin(Service::Ssh)),
        ] {
            assert!(ask(auth, op).is_err());
        }
        assert!(p.handle_guard(Request { auth: Auth::LoginGuard, op: AnyOp::ServerInfo }).is_err());
        assert!(p.handle(Request { auth: Auth::LoginGuard, op: AnyOp::ServerInfo }, true).is_err());
    }
}
