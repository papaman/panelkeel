//! Copying zones between servers that belong together.
//!
//! Each server lists its zones in a catalog zone (RFC 9432), one for every partner.
//! The partner's PowerDNS fetches the catalog and then the zones, with a key that
//! only the two servers have. The broker itself has no network: it reads the
//! catalog that its name server fetched, and decides which zones it takes.

use super::{State, Zones};
use crate::domains::{self, below};
use crate::{Caller, Inner, internal, reject, system, validate};
use panelkeel_proto::{Failure, Secret, dns::*};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};

/// The lists of zones have names below this one, so nothing else can.
const RESERVED: &str = "panelkeel.invalid";
const MOST: usize = 20;
/// From one partner. More would make each change of the server's list slow.
const MOST_ZONES: usize = 10_000;
const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// 33 random bytes in base64.
const SECRET: usize = 44;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Partner {
    name: String,
    address: IpAddr,
    port: u16,
    /// The key of both servers for each other.
    secret: Secret,
    /// The server that made the key. It decides whose catalog has which name.
    first: bool,
    /// The partner gets our zones.
    sends: bool,
    /// We take the partner's zones.
    receives: bool,
}

/// What the name server has to know about one partner.
#[derive(Debug, Clone)]
pub struct Link {
    pub key: String,
    pub secret: Secret,
    /// Address and port.
    pub server: String,
    /// Our list of zones for the partner: name and text. Without it the partner gets nothing.
    pub catalog: Option<(String, String)>,
    /// The partner's own list, and what we take of it.
    pub copies: Vec<String>,
}

impl Partner {
    /// The names of our catalog and of the partner's.
    fn catalogs(&self, id: &str) -> [String; 2] {
        let (ours, theirs) = if self.first { ("a", "b") } else { ("b", "a") };
        [ours, theirs].map(|side| format!("{side}.{id}.{RESERVED}"))
    }

    fn catalog(&self, name: &str, serial: u32, zones: &Zones) -> String {
        let mut out = format!(
            "; Written by the panel. Changes to this file are overwritten.\n\
             {name}. 60 IN SOA invalid. invalid. ( {serial} 60 60 1209600 60 )\n\
             {name}. 60 IN NS invalid.\nversion.{name}. 60 IN TXT \"2\"\n"
        );
        for zone in zones.keys() {
            // Anybody may ask for a name in this zone. With the key in it, nobody can try out who is here.
            let hash = Sha256::digest(format!("{}/{zone}", self.secret.0));
            let label: String = hash.iter().take(16).map(|b| format!("{b:02x}")).collect();
            out += &format!("{label}.zones.{name}. 60 IN PTR {zone}.\n");
        }
        out
    }
}

pub(super) fn links(dns: &State) -> Vec<Link> {
    let link = |(id, p): (&String, &Partner)| {
        let [ours, theirs] = p.catalogs(id);
        let copies = dns.copies.iter().filter(|(_, from)| *from == id).map(|(zone, _)| zone.clone());
        Link {
            key: format!("pk-{id}"),
            secret: p.secret.clone(),
            server: SocketAddr::new(p.address, p.port).to_string(),
            catalog: p.sends.then(|| (ours.clone(), p.catalog(&ours, dns.catalog_serial, &dns.zones))),
            copies: if p.receives { [theirs].into_iter().chain(copies).collect() } else { vec![] },
        }
    };
    dns.partners.iter().map(link).collect()
}

/// After each change of the list. Always grows, also if a clock is wrong.
pub(super) fn relisted(dns: &mut State) {
    let now = crate::now().clamp(0, u32::MAX.into()) as u32;
    dns.catalog_serial = dns.catalog_serial.saturating_add(1).max(now);
}

/// Whether any partner gets our zones.
pub(super) fn sending(dns: &State) -> bool {
    dns.partners.values().any(|p| p.sends)
}

/// The zones in a catalog, as the name server wrote it to disk.
fn members(text: &str) -> Result<Vec<String>, &'static str> {
    let mut out = vec![];
    let mut version = false;
    for line in text.lines().filter(|l| !l.starts_with(';')) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(name), Some(value)) = (words.first(), words.last()) else { continue };
        let is = |kind: &str| words[1..].contains(&kind);
        if is("PTR") && (name.ends_with(".zones") || name.contains(".zones.")) {
            out.push(value.trim_end_matches('.').to_ascii_lowercase());
        } else if is("TXT") && (*name == "version" || name.starts_with("version.")) {
            version = *value == "\"2\"";
        }
    }
    // Without this RFC 9432 forbids to read anything from it.
    if version { Ok(out) } else { Err("the list of zones has another version") }
}

/// The names that a partner cannot have, because somebody here has them.
struct Local {
    names: HashSet<String>,
    above: HashSet<String>,
}

fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(name.split_once('.').map(|(_, rest)| rest), |n| n.split_once('.').map(|(_, rest)| rest))
}

impl Local {
    fn new<S: system::System>(p: &Inner<S>) -> Self {
        let mut names: HashSet<String> = domains::all_names(p);
        names.extend(p.store.state.dns.zones.keys().cloned());
        let above = names.iter().flat_map(|n| parents(n)).map(str::to_owned).collect();
        Self { names, above }
    }

    /// Why this zone is not taken.
    fn refuses(&self, zone: &str) -> Option<&'static str> {
        if validate::domain(zone).as_deref() != Ok(zone) {
            return Some("This is not a valid domain name.");
        }
        if zone == RESERVED || below(zone, RESERVED) {
            return Some("This name is reserved for the panel.");
        }
        if psl::domain_str(zone).is_none() {
            return Some("This is a public suffix, not a domain that someone can own.");
        }
        let near =
            self.names.contains(zone) || self.above.contains(zone) || parents(zone).any(|n| self.names.contains(n));
        near.then_some("This server has this domain itself, or a part of it, or it is a part of one here.")
    }
}

/// What each partner lists, and why we leave some of it. `None` if there is no list yet.
type Offer = Option<(i64, Vec<String>, Vec<(String, String)>)>;

/// Reads the partners' lists. The first partner that brought a zone keeps it.
fn offers<S: system::System>(p: &mut Inner<S>) -> BTreeMap<String, Offer> {
    let local = Local::new(p);
    let partners = p.store.state.dns.partners.clone();
    let mut taken = p.store.state.dns.copies.clone();
    let mut out = BTreeMap::new();
    for (id, partner) in partners.iter().filter(|(_, p)| p.receives) {
        let [_, theirs] = partner.catalogs(id);
        let read = p.system.catalog(&theirs).and_then(|found| {
            found.map(|(at, text)| members(&text).map(|m| (at, m)).map_err(io::Error::other)).transpose()
        });
        let Ok(read) = read.inspect_err(|e| panelkeel_log::warn!("could not read the zones of the server {id}: {e}"))
        else {
            out.insert(id.clone(), None);
            continue;
        };
        out.insert(
            id.clone(),
            read.map(|(at, names)| {
                let (mut good, mut refused) = (vec![], vec![]);
                let mut seen = HashSet::new();
                for zone in names.into_iter().filter(|n| seen.insert(n.clone())) {
                    let other = taken.get(&zone).is_some_and(|from| from != id);
                    let why = match local.refuses(&zone) {
                        Some(why) => Some(why),
                        None if other => Some("Another server brings this zone already."),
                        None if good.len() >= MOST_ZONES => Some("One server can bring 10,000 zones."),
                        None => None,
                    };
                    match why {
                        Some(why) => refused.push((zone, why.to_owned())),
                        None => {
                            taken.insert(zone.clone(), id.clone());
                            good.push(zone);
                        }
                    }
                }
                (at, good, refused)
            }),
        );
    }
    out
}

/// Publishes a state with other partners or copies, and then saves it.
fn apply<S: system::System>(p: &mut Inner<S>, next: State) -> io::Result<()> {
    let names = |dns: &State| -> BTreeSet<String> {
        links(dns).into_iter().flat_map(|l| l.copies.into_iter().chain(l.catalog.map(|(name, _)| name))).collect()
    };
    let (old, new) = (names(&p.store.state.dns), names(&next));
    let changed: Vec<String> = old.symmetric_difference(&new).cloned().collect();
    p.system.publish_zones(&next.zones, &links(&next), &changed)?;
    let gone: Vec<String> = old.difference(&new).cloned().collect();
    if let Err(e) = p.store.update(|s| s.dns = next) {
        let dns = &p.store.state.dns;
        p.system.publish_zones(&dns.zones, &links(dns), &changed)?;
        return Err(e);
    }
    // What stays after an error is not served, and goes before the name is used again.
    if let Err(e) = p.system.forget_copies(&gone) {
        panelkeel_log::error!("could not remove the copies of zones that are gone: {e}");
    }
    Ok(())
}

/// Takes new zones of the partners, and drops those that they no longer have. `now` also asks for newer lists.
pub(super) fn follow<S: system::System>(p: &mut Inner<S>, now: bool) -> io::Result<()> {
    if !p.store.state.dns.partners.values().any(|p| p.receives) {
        return Ok(());
    }
    let offers = offers(p);
    let partners = p.store.state.dns.partners.clone();
    // The partner tells us when it has news, but that can be lost, and the first time it may not know us yet.
    for (id, partner) in partners.iter().filter(|(id, p)| p.receives && (now || matches!(offers.get(*id), Some(None))))
    {
        p.system.fetch_catalog(&partner.catalogs(id)[1]);
    }
    let dns = &p.store.state.dns;
    let mut copies = BTreeMap::new();
    for (id, offer) in &offers {
        match offer {
            Some((_, zones, _)) => copies.extend(zones.iter().map(|z| (z.clone(), id.clone()))),
            // The partner is away. Its zones are what the copies are for.
            None => {
                copies.extend(dns.copies.iter().filter(|(_, from)| *from == id).map(|(z, i)| (z.clone(), i.clone())))
            }
        }
    }
    if copies == dns.copies {
        return Ok(());
    }
    let mut next = dns.clone();
    next.copies = copies;
    apply(p, next)
}

/// For a new domain or zone here.
pub(crate) fn not_a_copy<S: system::System>(p: &Inner<S>, domain: &str) -> Result<(), Failure> {
    if domain == RESERVED || below(domain, RESERVED) {
        return reject("This name is reserved for the panel.");
    }
    let dns = &p.store.state.dns;
    let has = |name: &str| dns.copies.get(name);
    let found = has(domain).or_else(|| parents(domain).find_map(has));
    let found = found.or_else(|| dns.copies.iter().find(|(zone, _)| below(zone, domain)).map(|(_, id)| id));
    if found.is_none() {
        return Ok(());
    }
    reject("Another server that shares its zones with this one has this domain, a part of it, or the one above it.")
}

fn address(p: &str, port: Option<u16>) -> Result<(IpAddr, u16), Failure> {
    let ip: IpAddr =
        p.parse().map_err(|_| Failure::Rejected("The address of the server must be an IP address.".into()))?;
    if ip.is_unspecified() || ip.is_multicast() || port == Some(0) {
        return reject("No server can have this address.");
    }
    Ok((ip, port.unwrap_or(53)))
}

fn check_name(name: &str) -> Result<String, Failure> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return reject("Give the server a name with up to 60 characters.");
    }
    Ok(name.into())
}

/// `pk-ID-SECRET`
fn read_key(key: &Secret) -> Result<(String, Secret), Failure> {
    let parts: Vec<&str> = key.0.trim().splitn(3, '-').collect();
    match parts[..] {
        ["pk", id, secret]
            if id.len() == 8
                && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && secret.len() == SECRET
                && secret.bytes().all(|b| LETTERS.contains(&b)) =>
        {
            Ok((id.into(), Secret(secret.into())))
        }
        _ => reject("This is not the key that the other server showed."),
    }
}

/// PowerDNS does not hand out such zones, because the partner could not answer for them.
fn none_narrow<S: system::System>(p: &mut Inner<S>) -> Result<(), Failure> {
    let narrow = p.system.narrow_zones().map_err(internal("read the zones' keys"))?;
    let zones = &p.store.state.dns.zones;
    match narrow.iter().filter(|z| zones.contains_key(*z)).take(10).cloned().collect::<Vec<_>>() {
        z if z.is_empty() => Ok(()),
        z => reject(format!(
            "These zones are signed with NSEC3 in narrow mode, which cannot be copied: {}. Turn that off first.",
            z.join(", ")
        )),
    }
}

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: PartnerOp) -> Result<Reply, Failure> {
    caller.need("all")?;
    let ready = p.system.can_sign();
    let missing = || Failure::Rejected("There is no such server.".into());
    let saved = internal("change the servers that get copies");
    match op {
        PartnerOp::List => {
            let offers = offers(p);
            let dns = &p.store.state.dns;
            let one = |(id, partner): (&String, &Partner)| {
                let offer = offers.get(id).and_then(Option::as_ref);
                PartnerInfo {
                    id: id.clone(),
                    name: partner.name.clone(),
                    address: partner.address.to_string(),
                    port: partner.port,
                    sends: partner.sends,
                    receives: partner.receives,
                    zones: dns.copies.values().filter(|from| *from == id).count(),
                    refused: offer.map_or(0, |(_, _, refused)| refused.len()),
                    news: offer.map(|(at, ..)| *at),
                }
            };
            Ok(Reply::Partners { ready, partners: dns.partners.iter().map(one).collect() })
        }
        PartnerOp::Zones { id } => {
            let offer = offers(p).remove(&id);
            let dns = &p.store.state.dns;
            dns.partners.get(&id).ok_or_else(missing)?;
            Ok(Reply::PartnerZones {
                zones: dns.copies.iter().filter(|(_, from)| **from == id).map(|(z, _)| z.clone()).collect(),
                refused: offer.flatten().map(|(_, _, refused)| refused).unwrap_or_default(),
            })
        }
        PartnerOp::Add { name, address: ip, port, sends, receives, key } => {
            if !ready {
                return reject("The name server of this server is not set up for copying zones.");
            }
            let (name, (address, port)) = (check_name(&name)?, address(&ip, port)?);
            let mut next = p.store.state.dns.clone();
            if next.partners.len() >= MOST {
                return reject(format!("There can be {MOST} servers."));
            }
            if next.partners.values().any(|p| (p.address, p.port) == (address, port)) {
                return reject("This server is in the list already.");
            }
            if sends {
                none_narrow(p)?;
            }
            let (id, secret, first) = match &key {
                Some(key) => {
                    let (id, secret) = read_key(key)?;
                    if next.partners.contains_key(&id) {
                        return reject("This key is in use here already. The other server needs it.");
                    }
                    (id, secret, false)
                }
                None => {
                    let text = |len, letters| crate::random_text(len, letters).map_err(internal("make a key"));
                    (text(8, b"0123456789abcdef")?, Secret(text(SECRET, LETTERS)?), true)
                }
            };
            let shown = first.then(|| Secret(format!("pk-{id}-{}", secret.0)));
            next.partners.insert(id.clone(), Partner { name, address, port, secret, first, sends, receives });
            relisted(&mut next);
            apply(p, next).map_err(saved)?;
            Ok(Reply::PartnerAdded { id, key: shown })
        }
        PartnerOp::Change { id, name, address: ip, port, sends, receives } => {
            let mut next = p.store.state.dns.clone();
            let partner = next.partners.get(&id).ok_or_else(missing)?.clone();
            let ip = ip.unwrap_or_else(|| partner.address.to_string());
            let (address, port) = address(&ip, port.or(Some(partner.port)))?;
            if next.partners.iter().any(|(i, p)| *i != id && (p.address, p.port) == (address, port)) {
                return reject("This server is in the list already.");
            }
            let new = Partner {
                name: name.map_or(Ok(partner.name.clone()), |n| check_name(&n))?,
                address,
                port,
                sends: sends.unwrap_or(partner.sends),
                receives: receives.unwrap_or(partner.receives),
                ..partner
            };
            if new.sends && !partner.sends {
                none_narrow(p)?;
            }
            if !new.receives {
                next.copies.retain(|_, from| *from != id);
            }
            next.partners.insert(id, new);
            relisted(&mut next);
            apply(p, next).map_err(saved)?;
            Ok(Reply::Done)
        }
        PartnerOp::Remove { id } => {
            let mut next = p.store.state.dns.clone();
            next.partners.remove(&id).ok_or_else(missing)?;
            next.copies.retain(|_, from| *from != id);
            apply(p, next).map_err(saved)?;
            Ok(Reply::Done)
        }
        PartnerOp::Check => {
            follow(p, true).map_err(saved)?;
            run(p, caller, PartnerOp::List)
        }
    }
}

impl<S: system::System> crate::Panel<S> {
    /// Once a minute.
    pub fn follow_dns_partners(&self) {
        if let Err(e) = follow(&mut self.lock(), false) {
            panelkeel_log::error!("could not follow the zones of the partner servers: {e}");
        }
    }
}
