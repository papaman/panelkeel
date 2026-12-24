//! A small DNS resolver for proof of domain ownership. It starts at the root
//! servers and follows the delegation down, so it learns what the public
//! hierarchy says, never what this server's own name server was told to say.
//!
//! It never reads `/etc/resolv.conf` and never sends a packet to a non-public
//! address (a stranger's glue could point at our own network). It also does not
//! read record data from this server's own addresses, so a zone made here
//! cannot prove itself. The only exception is a switch that the tests set.
//!
//! `look_up` is for people who want to know what a name leads to. It proves
//! nothing, so there this server's own name server may answer too.

use panelkeel_proto::watch::{Kind, Looked, MOST_NAMES, Records, Wanted};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// How long to wait for one server to answer.
const PATIENCE: Duration = Duration::from_secs(4);
/// A whole resolution, across every query it needs, may take this many messages.
const BUDGET: usize = 80;
/// And no longer than this in wall-clock time, so a slow or lying chain of
/// servers cannot hold the broker past its own deadline. Must stay well under
/// the broker's 20s call timeout and the helper's 30s service timeout.
const OVERALL: Duration = Duration::from_secs(15);

const A: u16 = 1;
const NS: u16 = 2;
const CNAME: u16 = 5;
const PTR: u16 = 12;
const MX: u16 = 15;
const TXT: u16 = 16;
const AAAA: u16 = 28;

/// The root name servers (a, b, c, d, f, k, l, m), the way in.
const ROOTS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)),
    IpAddr::V4(Ipv4Addr::new(170, 247, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(192, 33, 4, 12)),
    IpAddr::V4(Ipv4Addr::new(199, 7, 91, 13)),
    IpAddr::V4(Ipv4Addr::new(192, 5, 5, 241)),
    IpAddr::V4(Ipv4Addr::new(193, 0, 14, 129)),
    IpAddr::V4(Ipv4Addr::new(199, 7, 83, 42)),
    IpAddr::V4(Ipv4Addr::new(202, 12, 27, 33)),
];

/// What public DNS holds for one name, or `None` if it could not be resolved
/// from the root. `ours` are this server's own addresses, which record data is
/// never read from.
pub fn records(name: &str, server_addresses: &[IpAddr]) -> Option<Records> {
    let mut r = Resolver::new(server_addresses);
    let roots: Vec<IpAddr> = r.roots();
    let found = r.delegation(name, &roots)?;
    // The name servers are the domain's own only when the parent delegates the
    // name itself. For a name that does not exist, the deepest referral stops at
    // an ancestor (the registry), so the list stays empty and the domain reads
    // as unregistered.
    let nameservers = if same_name(&found.owner, name) { found.nameservers } else { Vec::new() };
    let mut addresses = r.data(name, A, &found.servers);
    addresses.extend(r.data(name, AAAA, &found.servers));
    let txt = r.text(name, &found.servers);
    Some(Records { addresses, nameservers, txt })
}

/// What public DNS says about each name, side by side. This server's own name
/// server is asked too where the internet would ask it.
pub fn look_up(names: &[Wanted], own: &[(IpAddr, IpAddr)]) -> Vec<Option<Looked>> {
    let own: HashMap<IpAddr, IpAddr> = own.iter().map(|(public, local)| (public.to_canonical(), *local)).collect();
    std::thread::scope(|scope| {
        let one = |w| {
            let mut r = Resolver { own: Some(own.clone()), ..Resolver::new(&[]) };
            r.ours.clear();
            scope.spawn(move || r.look_up(w))
        };
        let all: Vec<_> = names.iter().take(MOST_NAMES).map(one).collect();
        all.into_iter().map(|t| t.join().unwrap_or_default()).collect()
    })
}

/// Whether there is no IPv6 here, and whether no server at the top of DNS answers over UDP.
pub fn obstacles() -> (bool, bool) {
    let mut r = Resolver::new(&[]);
    let roots = r.roots();
    (UdpSocket::bind("[::]:0").is_err(), r.ask(&roots, "", NS).is_none())
}

struct Resolver {
    ours: HashSet<IpAddr>,
    /// Set for lookups, never for proofs: this server's addresses as the internet
    /// sees them, and where each is reached from here.
    own: Option<HashMap<IpAddr, IpAddr>>,
    allow_private: bool,
    budget: usize,
    /// No query may start after this moment.
    deadline: Instant,
}

impl Resolver {
    fn new(server_addresses: &[IpAddr]) -> Self {
        // Addresses are held and compared in canonical form, so an
        // IPv4-mapped IPv6 address (::ffff:a.b.c.d) cannot slip past as if it
        // were a different, "other" address.
        let mut ours: HashSet<IpAddr> = server_addresses.iter().map(|a| a.to_canonical()).collect();
        // Behind NAT a public address is on no interface, so the caller sends
        // those along; the ones on the interfaces are added here.
        if let Ok(found) = crate::addresses() {
            ours.extend(found.into_iter().map(|f| f.address.to_canonical()));
        }
        // Tests point the resolver at a stand-in on the loopback. A request can
        // never set this; only the test harness does.
        let allow_private = std::env::var_os("PANELKEEL_DNS_ALLOW_PRIVATE").is_some();
        Self { ours, own: None, allow_private, budget: BUDGET, deadline: Instant::now() + OVERALL }
    }

    /// In a test the stand-in root is given; otherwise the real roots.
    fn roots(&self) -> Vec<IpAddr> {
        if let Some(list) = std::env::var_os("PANELKEEL_DNS_ROOTS") {
            return list.to_string_lossy().split(',').filter_map(|s| s.trim().parse().ok()).collect();
        }
        ROOTS.to_vec()
    }

    /// May a packet go to this address? Strangers' glue must not reach our own
    /// or any private network.
    fn reachable(&self, ip: IpAddr) -> bool {
        if self.allow_private {
            return true;
        }
        // An IPv4-mapped IPv6 address names a v4 host; judge it as that host, so
        // ::ffff:127.0.0.1 is refused like 127.0.0.1.
        match ip.to_canonical() {
            IpAddr::V4(a) => {
                let o = a.octets();
                !a.is_private()
                    && !a.is_loopback()
                    && !a.is_link_local()
                    && !a.is_broadcast()
                    && !a.is_documentation()
                    && !a.is_unspecified()
                    && !a.is_multicast()
                    && o[0] != 0
                    // Carrier-grade NAT 100.64.0.0/10.
                    && !(o[0] == 100 && (o[1] & 0xc0) == 64)
                    // IETF protocol assignments 192.0.0.0/24.
                    && !(o[0] == 192 && o[1] == 0 && o[2] == 0)
                    // Benchmarking 198.18.0.0/15.
                    && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    // Reserved (class E) 240.0.0.0/4, broadcast included.
                    && o[0] < 240
            }
            // Only global unicast, which IANA allocates from 2000::/3, minus the
            // two carve-outs inside it: 6to4 (2002::/16), which embeds a v4
            // address we do not want to reach that way, and documentation
            // (2001:db8::/32). Everything else (loopback, link-local,
            // unique-local, NAT64 at 64:ff9b::, multicast) falls outside 2000::/3.
            IpAddr::V6(a) => {
                let s = a.segments();
                (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0x0db8)
            }
        }
    }

    /// Where a packet for this address goes, if one may go there.
    fn way_to(&self, ip: IpAddr) -> Option<IpAddr> {
        self.own.as_ref().and_then(|o| o.get(&ip.to_canonical()).copied()).or_else(|| self.reachable(ip).then_some(ip))
    }

    fn look_up(&mut self, wanted: &Wanted) -> Option<Looked> {
        let roots = self.roots();
        let mut found = Looked::default();
        let mut name = wanted.name.clone();
        // An alias of an alias is unusual, and more of them are a circle.
        for step in 0..8 {
            let place = self.delegation(&name, &roots)?;
            if step == 0 {
                found.zone = place.owner;
                found.nameservers = place.nameservers;
                found.nameserver_addresses = place.servers.clone();
                found.silent = place.silent;
            }
            let mut alias = None;
            for kind in &wanted.kinds {
                let rtype = match kind {
                    Kind::Ipv4 => A,
                    Kind::Ipv6 => AAAA,
                    Kind::Mail => MX,
                    Kind::Pointer => PTR,
                };
                let message = self.ask(&place.servers, &name, rtype)?;
                let mine: Vec<&Record> = message.answer.iter().filter(|r| same_name(&r.name, &name)).collect();
                alias = mine.iter().find(|r| r.rtype == CNAME).and_then(|r| r.name_data());
                if alias.is_some() {
                    break;
                }
                for r in mine.iter().filter(|r| r.rtype == rtype) {
                    match kind {
                        Kind::Ipv4 | Kind::Ipv6 => found.addresses.extend(r.ip_data()),
                        Kind::Pointer => found.pointers.extend(r.name_data()),
                        Kind::Mail => found.mail.extend(r.mail_data()),
                    }
                }
            }
            let Some(next) = alias else { return Some(found) };
            found.aliases.push(next.clone());
            name = next;
        }
        None
    }

    /// Follows the delegation for `name` from the given servers to the servers
    /// that are authoritative for it. `owner` is the zone the deepest referral
    /// (or apex answer) names, so the caller can tell a real delegation of the
    /// name from a stop at an ancestor.
    fn delegation(&mut self, name: &str, from: &[IpAddr]) -> Option<Delegation> {
        let mut servers: Vec<IpAddr> = from.to_vec();
        let mut owner = String::new();
        let mut nameservers: Vec<String> = Vec::new();
        for _ in 0..24 {
            let Some(message) = self.ask(&servers, name, NS) else {
                // A lookup may still say who should have answered. For a proof this is no answer.
                let known = self.own.is_some() && !owner.is_empty();
                return known.then_some(Delegation { owner, nameservers, servers, silent: true });
            };
            // A referral: NS records for a zone below where we are now.
            let referral: Vec<(String, String)> = message
                .authority
                .iter()
                .filter(|r| r.rtype == NS)
                .filter_map(|r| Some((r.name.clone(), r.name_data()?)))
                .filter(|(zone, _)| zone.len() > owner.len() && is_below(name, zone))
                .collect();
            if referral.is_empty() {
                // No deeper delegation: the servers we just reached are the
                // authoritative ones, so the data is read from them. The name
                // servers stay the ones the parent delegated; the zone's own
                // apex NS answer is not trusted here, because a stranger's zone
                // could claim our name server names and so fake "points here".
                return Some(Delegation { owner, nameservers, servers, silent: false });
            }
            owner = referral[0].0.clone();
            nameservers = referral.iter().map(|(_, n)| n.clone()).collect();
            let next = self.addresses_of(&nameservers, &message);
            if next.is_empty() {
                return Some(Delegation { owner, nameservers, servers: Vec::new(), silent: true });
            }
            servers = next;
        }
        Some(Delegation { owner, nameservers, servers: Vec::new(), silent: true })
    }

    /// The reachable addresses of these name servers: glue from the message
    /// first, then resolved from the root. Our own addresses are left out, so
    /// record data is never read from this server.
    fn addresses_of(&mut self, names: &[String], message: &Message) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for ns in names {
            let glue: Vec<IpAddr> = message
                .additional
                .iter()
                .filter(|r| (r.rtype == A || r.rtype == AAAA) && r.name.eq_ignore_ascii_case(ns))
                .filter_map(|r| r.ip_data())
                .collect();
            let found = if glue.is_empty() { self.resolve_address(ns) } else { glue };
            for ip in found {
                if !self.ours.contains(&ip.to_canonical()) && self.way_to(ip).is_some() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Resolves a name server's own address from the root (used when there is no
    /// glue). Bounded by the shared budget so it cannot run away.
    fn resolve_address(&mut self, name: &str) -> Vec<IpAddr> {
        if self.budget < 8 {
            return Vec::new();
        }
        let roots = self.roots();
        let Some(found) = self.delegation(name, &roots) else { return Vec::new() };
        self.data(name, A, &found.servers)
    }

    /// The A or AAAA data for a name from its authoritative servers.
    fn data(&mut self, name: &str, rtype: u16, servers: &[IpAddr]) -> Vec<IpAddr> {
        let Some(message) = self.ask(servers, name, rtype) else { return Vec::new() };
        message.answer.iter().filter(|r| r.rtype == rtype).filter_map(|r| r.ip_data()).collect()
    }

    /// The TXT strings for a name from its authoritative servers.
    fn text(&mut self, name: &str, servers: &[IpAddr]) -> Vec<String> {
        let Some(message) = self.ask(servers, name, TXT) else { return Vec::new() };
        message.answer.iter().filter(|r| r.rtype == TXT).filter_map(|r| r.txt_data()).collect()
    }

    /// Asks each server in turn until one gives a usable answer within the
    /// budget and the overall deadline. Only NOERROR (the name may exist) and
    /// NXDOMAIN (the name is definitely absent) are usable; SERVFAIL, REFUSED
    /// and the rest mean "this server could not answer", so we move on, and if
    /// no server answers we return None. That None fails closed at the broker,
    /// so a broken resolver is never read as "the domain is unregistered".
    fn ask(&mut self, servers: &[IpAddr], name: &str, rtype: u16) -> Option<Message> {
        for &ip in servers {
            if self.budget == 0 || Instant::now() >= self.deadline {
                return None;
            }
            let Some(way) = self.way_to(ip) else { continue };
            self.budget -= 1;
            if let Some(message) = query(way, name, rtype, self.deadline)
                && (message.rcode == 0 || message.rcode == 3)
            {
                return Some(message);
            }
        }
        None
    }
}

/// Where the delegation for a name ended.
struct Delegation {
    /// The zone the deepest referral or apex answer named.
    owner: String,
    /// That zone's name servers, as the parent gives them.
    nameservers: Vec<String>,
    /// Their reachable addresses, our own left out.
    servers: Vec<IpAddr>,
    /// None of them answered.
    silent: bool,
}

/// Whether `name` is at or below `zone`, by labels.
fn is_below(name: &str, zone: &str) -> bool {
    let (name, zone) =
        (name.trim_end_matches('.').to_ascii_lowercase(), zone.trim_end_matches('.').to_ascii_lowercase());
    name == zone || zone.is_empty() || name.ends_with(&format!(".{zone}"))
}

/// Whether two names are the same, ignoring a trailing dot and case.
fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// One parsed answer, only the parts this resolver uses.
#[derive(Clone)]
struct Record {
    name: String,
    rtype: u16,
    rdata: Vec<u8>,
    /// Set for the record types whose data is a name, resolved past compression.
    name_rdata: Option<String>,
}

impl Record {
    fn ip_data(&self) -> Option<IpAddr> {
        match (self.rtype, self.rdata.len()) {
            (A, 4) => Some(IpAddr::V4(Ipv4Addr::new(self.rdata[0], self.rdata[1], self.rdata[2], self.rdata[3]))),
            (AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&self.rdata);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        }
    }

    fn name_data(&self) -> Option<String> {
        self.name_rdata.clone()
    }

    fn mail_data(&self) -> Option<(u16, String)> {
        Some((u16::from_be_bytes([*self.rdata.first()?, *self.rdata.get(1)?]), self.name_data()?))
    }

    fn txt_data(&self) -> Option<String> {
        // One or more <length><bytes> strings, joined as sent.
        let mut out = String::new();
        let mut at = 0;
        while at < self.rdata.len() {
            let len = self.rdata[at] as usize;
            at += 1;
            let end = at.checked_add(len)?;
            out.push_str(&String::from_utf8_lossy(self.rdata.get(at..end)?));
            at = end;
        }
        Some(out)
    }
}

#[derive(Default)]
struct Message {
    /// The response code: 0 NOERROR, 3 NXDOMAIN, and the failures 2 SERVFAIL,
    /// 5 REFUSED and the rest.
    rcode: u8,
    answer: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

/// Sends one question and parses the answer. UDP first, then TCP if the server
/// says the answer was cut short. Nothing is read until the deadline.
///
/// An off-path attacker who knows when the lookup runs (a customer starts it)
/// could try to race a forged UDP answer in. Three things make that hard: the
/// socket is `connect`ed, so the kernel drops any packet not from the server we
/// asked; the query carries a random id and random letter case in its name,
/// which the real answer echoes and a blind forger must guess; and a packet
/// that does not match is ignored while we keep waiting, so one wrong guess does
/// not end the wait.
fn query(server: IpAddr, name: &str, rtype: u16, deadline: Instant) -> Option<Message> {
    if Instant::now() >= deadline {
        return None;
    }
    // No usable randomness, no query: a guessable id would weaken the forgery
    // check, so fail closed rather than fall back to the clock.
    let bytes = entropy(2 + name.len())?;
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let name = mix_case(name, &bytes[2..]);
    let packet = build(id, &name, rtype);
    // The question as we sent it: everything after the two-byte length prefix
    // and the twelve-byte header. The answer must echo it, case and all.
    let question = &packet[2 + 12..];
    let to = SocketAddr::new(server, 53);
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(to).ok()?;
    socket.set_write_timeout(Some(PATIENCE)).ok()?;
    socket.send(&packet[2..]).ok()?; // UDP has no length prefix.
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(left.min(PATIENCE))).ok()?;
        let Ok(n) = socket.recv(&mut buf) else { return None };
        if !answers(&buf[..n], id, question) {
            continue; // A stray or forged packet; keep waiting for the real one.
        }
        let (truncated, message) = parse(&buf[..n])?;
        if !truncated {
            return Some(message);
        }
        break;
    }
    // Truncated: ask again over TCP, which is length-prefixed and, being a
    // stream from the server we connected to, not open to a blind forgery.
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&to, left.min(PATIENCE)).ok()?;
    stream.set_write_timeout(Some(PATIENCE)).ok()?;
    stream.write_all(&packet).ok()?;
    let mut head = [0u8; 2];
    read_within(&mut stream, &mut head, deadline)?;
    let len = usize::from(u16::from_be_bytes(head));
    let mut body = vec![0u8; len];
    read_within(&mut stream, &mut body, deadline)?;
    if !answers(&body, id, question) {
        return None;
    }
    Some(parse(&body)?.1)
}

/// Fills `buf` from the stream, but never past the deadline, no matter how
/// slowly the bytes come: `read_exact` would start its timeout afresh on every
/// byte, so a server dripping one byte at a time could hold the helper open far
/// longer than the whole resolution is allowed.
fn read_within(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Option<()> {
    let mut got = 0;
    while got < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(&mut buf[got..]) {
            Ok(0) => return None, // the peer closed before sending it all
            Ok(n) => got += n,
            Err(_) => return None, // a timeout (the deadline) or an error
        }
    }
    Some(())
}

/// Whether a response is the one we asked for: it is a response (not our own
/// question echoed), has the same id, and the same question bytes (name with our
/// random case, type and class). This is the check that a forged or stray packet
/// fails.
fn answers(msg: &[u8], id: u16, question: &[u8]) -> bool {
    msg.len() >= 12 + question.len()
        && msg[2] & 0x80 != 0
        && msg[0..2] == id.to_be_bytes()
        && &msg[12..12 + question.len()] == question
}

/// Random bytes, for the query id and the letter-case mix, from `/dev/urandom`
/// (no extra dependency). None if it cannot be read: the clock would be a
/// guessable fallback, so the caller fails the query closed instead.
fn entropy(n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).ok()?;
    Some(buf)
}

/// Flips the case of each letter in `name` by one random bit (0x20 encoding).
/// DNS matching ignores case, so the answer comes back with the same mix, which
/// a blind forger cannot predict.
fn mix_case(name: &str, bits: &[u8]) -> String {
    name.bytes()
        .enumerate()
        .map(
            |(i, c)| {
                if c.is_ascii_alphabetic() && bits.get(i).map(|b| b & 1 == 1).unwrap_or(false) { c ^ 0x20 } else { c }
            },
        )
        .map(char::from)
        .collect()
}

/// A query with the given id, a two-byte TCP length prefix in front; UDP skips
/// it. Recursion is not desired: we walk the delegation ourselves.
fn build(id: u16, name: &str, rtype: u16) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend([0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        body.push(label.len() as u8);
        body.extend(label.bytes());
    }
    body.push(0);
    body.extend(rtype.to_be_bytes());
    body.extend(1u16.to_be_bytes()); // class IN
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// Parses a message into the records this resolver reads. Returns whether the
/// answer was truncated.
fn parse(msg: &[u8]) -> Option<(bool, Message)> {
    if msg.len() < 12 {
        return None;
    }
    let truncated = msg[2] & 0x02 != 0;
    let rcode = msg[3] & 0x0f;
    let counts = |at: usize| u16::from_be_bytes([msg[at], msg[at + 1]]) as usize;
    let (qd, an, ns, ar) = (counts(4), counts(6), counts(8), counts(10));
    let mut at = 12;
    for _ in 0..qd {
        at = skip_name(msg, at)?;
        at = at.checked_add(4)?; // qtype + qclass
    }
    let take = |count: usize, at: &mut usize| -> Option<Vec<Record>> {
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let (name, next) = read_name(msg, *at)?;
            let mut p = next;
            let rtype = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]);
            p += 8; // type(2) + class(2) + ttl(4)
            let rdlen = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]) as usize;
            p += 2;
            let rdata = msg.get(p..p.checked_add(rdlen)?)?.to_vec();
            let name_rdata = match rtype {
                NS | CNAME | PTR => read_name(msg, p).map(|(n, _)| n),
                // After its priority.
                MX => read_name(msg, p + 2).map(|(n, _)| n),
                _ => None,
            };
            records.push(Record { name, rtype, rdata, name_rdata });
            *at = p + rdlen;
        }
        Some(records)
    };
    let answer = take(an, &mut at)?;
    let authority = take(ns, &mut at)?;
    let additional = take(ar, &mut at)?;
    Some((truncated, Message { rcode, answer, authority, additional }))
}

/// Reads a name, following compression pointers, and returns where the field
/// after it begins (the position right after the first pointer, or the zero).
fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut at = start;
    let mut after = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(at)?;
        if len & 0xc0 == 0xc0 {
            let pointer = (usize::from(len & 0x3f) << 8) | usize::from(*msg.get(at + 1)?);
            if after.is_none() {
                after = Some(at + 2);
            }
            at = pointer;
            hops += 1;
            if hops > 64 {
                return None;
            }
        } else if len == 0 {
            if after.is_none() {
                after = Some(at + 1);
            }
            break;
        } else {
            let len = usize::from(len);
            let label = msg.get(at + 1..at + 1 + len)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
            at += 1 + len;
        }
    }
    Some((labels.join("."), after?))
}

fn skip_name(msg: &[u8], start: usize) -> Option<usize> {
    read_name(msg, start).map(|(_, after)| after)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe() -> Resolver {
        Resolver {
            ours: HashSet::new(),
            own: None,
            allow_private: false,
            budget: 10,
            deadline: Instant::now() + OVERALL,
        }
    }

    #[test]
    fn only_public_addresses_are_reached() {
        let r = probe();
        assert!(r.reachable("8.8.8.8".parse().unwrap()));
        assert!(r.reachable("93.184.216.34".parse().unwrap()));
        assert!(r.reachable("2606:4700:4700::1111".parse().unwrap()));
        // Documentation ranges are never real glue, so they are refused too.
        assert!(!r.reachable("203.0.113.9".parse().unwrap()));
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            // IETF protocol, benchmarking and reserved (class E) ranges.
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            // NAT64, 6to4 and v6 documentation are not global unicast to us.
            "64:ff9b::1.2.3.4",
            "2002::1",
            "2001:db8::1",
            // An IPv4-mapped IPv6 address is judged as the v4 host it names.
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!r.reachable(bad.parse().unwrap()), "{bad} must not be reached");
        }
        // Only the test switch opens the private ranges.
        let open = Resolver {
            ours: HashSet::new(),
            own: None,
            allow_private: true,
            budget: 0,
            deadline: Instant::now() + OVERALL,
        };
        assert!(open.reachable("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn our_own_address_is_not_reached_even_mapped() {
        // One of our addresses, offered as glue in its IPv4-mapped IPv6 form.
        let mut r = Resolver {
            ours: ["93.184.216.34".parse::<IpAddr>().unwrap().to_canonical()].into_iter().collect(),
            own: None,
            allow_private: false,
            budget: 10,
            deadline: Instant::now() + OVERALL,
        };
        // One question, no answers, no authority, one additional glue record.
        let mut m = vec![0x12, 0x34, 0x80, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        m.extend(labels("example.com"));
        m.extend([0, 2, 0, 1]);
        // Additional: AAAA glue for ns1.example.com = ::ffff:93.184.216.34.
        let ns = labels("ns1.example.com");
        m.extend(&ns);
        m.extend([0, 28, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
        m.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 93, 184, 216, 34]);
        let (_, message) = parse(&m).unwrap();
        // The glue maps to our own address, so it is dropped: record data is
        // never read from this server, not even through a mapped address.
        assert!(r.addresses_of(&["ns1.example.com".to_string()], &message).is_empty());
    }

    #[test]
    fn only_a_lookup_asks_this_server_and_only_at_its_own_address() {
        let (public, local): (IpAddr, IpAddr) = ("93.184.216.34".parse().unwrap(), "10.0.0.5".parse().unwrap());
        let mut r = probe();
        assert_eq!(r.way_to(local), None);
        r.own = Some([(public, local)].into_iter().collect());
        assert_eq!(r.way_to(public), Some(local));
        assert_eq!(r.way_to("::ffff:93.184.216.34".parse().unwrap()), Some(local));
        // A stranger's glue still opens no way into our network.
        for closed in ["10.0.0.5", "10.0.0.6", "127.0.0.1", "::1"] {
            assert_eq!(r.way_to(closed.parse().unwrap()), None, "{closed}");
        }
    }

    #[test]
    fn mail_servers_and_pointers_are_read() {
        let mut m = vec![0x12, 0x34, 0x80, 0x00, 0, 1, 0, 3, 0, 0, 0, 0];
        m.extend(labels("example.com"));
        m.extend([0, 15, 0, 1]);
        // The first server is “mx” and a pointer to the name in the question, the
        // second is the point that stands for none. Then a record of another type.
        m.extend([0xc0, 12, 0, 15, 0, 1, 0, 0, 1, 0, 0, 7, 0, 10, 2, b'm', b'x', 0xc0, 12]);
        m.extend([0xc0, 12, 0, 15, 0, 1, 0, 0, 1, 0, 0, 3, 0, 0, 0]);
        m.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 1, 0, 0, 2, 0xc0, 12]);
        let (_, message) = parse(&m).unwrap();
        let mail: Vec<_> = message.answer.iter().filter(|r| r.rtype == MX).filter_map(|r| r.mail_data()).collect();
        assert_eq!(mail, [(10, "mx.example.com".to_string()), (0, String::new())]);
        assert_eq!(message.answer[2].name_data().as_deref(), Some("example.com"));
        // Cut short anywhere, it is no answer and no panic.
        for end in 0..m.len() {
            assert!(parse(&m[..end]).is_none());
        }
    }

    #[test]
    fn a_forged_or_stray_packet_is_not_an_answer() {
        let packet = build(0x1234, "Example.com", A);
        let question = &packet[2 + 12..];
        // The real answer: same id, same question echoed back.
        let mut good = vec![0x12, 0x34, 0x80, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        good.extend(question);
        assert!(answers(&good, 0x1234, question));
        // A wrong id (a blind forger's guess) is rejected.
        let mut wrong_id = good.clone();
        wrong_id[0] = 0xff;
        assert!(!answers(&wrong_id, 0x1234, question));
        // The same name in different case is a different question.
        let other = build(0x1234, "example.com", A);
        let mut wrong_case = vec![0x12, 0x34, 0x80, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        wrong_case.extend(&other[2 + 12..]);
        assert!(!answers(&wrong_case, 0x1234, question));
        // Our own question echoed back (response bit clear) is not an answer.
        let mut echoed = good.clone();
        echoed[2] &= !0x80;
        assert!(!answers(&echoed, 0x1234, question));
    }

    #[test]
    fn case_is_mixed_but_the_name_is_the_same() {
        let bits = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(mix_case("example", &bits), "EXAMPLE");
        let none = [0u8; 11];
        assert_eq!(mix_case("example", &none), "example");
        // Digits and dots are left alone.
        assert_eq!(mix_case("a1.b", &[1, 1, 1, 1]), "A1.B");
    }

    #[test]
    fn a_servfail_is_not_a_usable_answer() {
        // rcode 2 (SERVFAIL): flags low nibble is 2.
        let mut m = vec![0x12, 0x34, 0x80, 0x02, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend(labels("example.com"));
        m.extend([0, 1, 0, 1]);
        let (_, message) = parse(&m).unwrap();
        assert_eq!(message.rcode, 2);
        // rcode 3 (NXDOMAIN) and 0 (NOERROR) are usable; 2 and 5 are not.
        assert!(message.rcode != 0 && message.rcode != 3);
    }

    #[test]
    fn names_are_compared_by_label() {
        assert!(is_below("a.example.com", "example.com"));
        assert!(is_below("example.com", "example.com"));
        assert!(is_below("anything", ""));
        assert!(!is_below("example.com", "a.example.com"));
        assert!(!is_below("notexample.com", "example.com"));
        assert!(same_name("Example.COM.", "example.com"));
        assert!(!same_name("a.example.com", "example.com"));
    }

    /// A length-prefixed label sequence ending in the root.
    fn labels(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for part in name.split('.').filter(|p| !p.is_empty()) {
            v.push(part.len() as u8);
            v.extend(part.bytes());
        }
        v.push(0);
        v
    }

    #[test]
    fn an_answer_is_parsed_with_its_compression() {
        // Header: id, flags (answer, authoritative), one question, two answers.
        let mut m = vec![0x12, 0x34, 0x84, 0x00, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(labels("example.com")); // the question name, at offset 12
        m.extend([0, 1, 0, 1]); // type A, class IN
        // An A record, its name a pointer back to the question.
        m.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 1, 2, 3, 4]);
        // A TXT record of two strings, "ab" and "c", which join as sent.
        m.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 10, 0, 5, 2, b'a', b'b', 1, b'c']);

        let (truncated, message) = parse(&m).unwrap();
        assert!(!truncated);
        assert_eq!(message.answer.len(), 2);
        assert_eq!(message.answer[0].ip_data(), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(message.answer[1].txt_data().as_deref(), Some("abc"));
    }

    #[test]
    fn a_referral_names_the_child_and_its_glue() {
        // One question, no answers, one authority NS, one additional glue A.
        let mut m = vec![0x12, 0x34, 0x80, 0x00, 0, 1, 0, 0, 0, 1, 0, 1];
        m.extend(labels("example.com")); // question, offset 12
        m.extend([0, 2, 0, 1]); // type NS, class IN
        // Authority: example.com NS ns1.example.com (the NS name in the rdata).
        m.extend([0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 1, 0x2c]);
        let ns = labels("ns1.example.com");
        m.extend((ns.len() as u16).to_be_bytes());
        m.extend(&ns);
        // Additional: glue A for ns1.example.com.
        m.extend(&ns);
        m.extend([0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 198, 51, 100, 7]);

        let (_, message) = parse(&m).unwrap();
        assert_eq!(message.authority.len(), 1);
        assert_eq!(message.authority[0].rtype, NS);
        assert_eq!(message.authority[0].name_data().as_deref(), Some("ns1.example.com"));
        let glue: Vec<_> = message.additional.iter().filter_map(|r| r.ip_data()).collect();
        assert_eq!(glue, vec!["198.51.100.7".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn a_short_message_is_refused_not_misread() {
        assert!(parse(&[0, 0, 0]).is_none());
    }
}
