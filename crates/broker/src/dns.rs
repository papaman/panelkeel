//! Rules and system changes for DNS zones and records.

pub(crate) mod copy;

use crate::domains::{self, By, below};
use crate::zone::{Defaults, Zone};
use crate::{Caller, FakeSystem, Inner, internal, ipv6, nameserver, reject, resellers, store, system, validate};
use panelkeel_proto::{Failure, Secret, dns::*};
use partners::Link;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) mod dynamic;
pub mod partners;
mod signing;
mod templates;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// For new zones. Unused places are empty.
    pub nameservers: [String; 4],
    pub zones: BTreeMap<String, StoredZone>,
    pub(crate) dynamic: Vec<dynamic::Stored>,
    /// The administrator's templates, also those that replace ours.
    templates: BTreeMap<String, String>,
    /// When the panel made the signing keys of a zone, by their numbers.
    keys_made: BTreeMap<String, BTreeMap<u32, i64>>,
    /// Servers that copy zones from each other, by the number of their key.
    partners: BTreeMap<String, partners::Partner>,
    /// Zones of partners that this server answers for, and whose they are.
    copies: BTreeMap<String, String>,
    /// The serial number of our lists of zones for the partners.
    catalog_serial: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredZone {
    /// An account or root.
    pub owner: String,
    /// The settings that a reset returns to.
    pub ip: Ipv4Addr,
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub template: Template,
    /// The zone file.
    pub text: String,
}

pub type Zones = BTreeMap<String, StoredZone>;

/// What this part does to the operating system.
pub trait System {
    /// Makes the name server answer from these zones, of which the `changed`
    /// ones are new, different or gone. `false` means no name server is running.
    /// After an error the name server works as before.
    fn publish_zones(&mut self, zones: &Zones, links: &[Link], changed: &[String]) -> io::Result<bool>;
    /// Compares the name server's files with the zones. Returns what it repaired and removed.
    fn clean_zones(&mut self, zones: &Zones, links: &[Link]) -> io::Result<(Vec<String>, Vec<String>)>;
    fn serves_dns(&self) -> bool;
    /// Lets the name server's tool read a zone that is not published.
    fn check_zone(&mut self, name: &str, text: &str) -> io::Result<()>;
    /// Whether the name server can keep signing keys.
    fn can_sign(&self) -> bool;
    fn signing(&mut self, zone: &str) -> io::Result<Signing>;
    fn private_key(&mut self, zone: &str, id: u32) -> io::Result<Secret>;
    /// Changes the keys and publishes the zone, or does neither. Returns the new key,
    /// and whether a name server is running.
    fn change_signing(
        &mut self,
        zone: &str,
        change: &SigningChange,
        zones: &Zones,
        links: &[Link],
    ) -> io::Result<(Option<u32>, bool)>;
    /// Those that the name server cannot hand to another one.
    fn narrow_zones(&mut self) -> io::Result<Vec<String>>;
    /// A partner's list as the name server fetched it, and when. `None` if it never came.
    fn catalog(&mut self, name: &str) -> io::Result<Option<(i64, String)>>;
    /// Asks the partner for its list now. The answer comes when it comes.
    fn fetch_catalog(&mut self, name: &str);
    fn forget_copies(&mut self, zones: &[String]) -> io::Result<()>;
    fn forget_signing(&mut self, zones: &[String]) -> io::Result<()>;
}

impl System for system::Linux {
    fn publish_zones(&mut self, zones: &Zones, links: &[Link], changed: &[String]) -> io::Result<bool> {
        nameserver::publish(zones, links, changed)
    }
    fn clean_zones(&mut self, zones: &Zones, links: &[Link]) -> io::Result<(Vec<String>, Vec<String>)> {
        nameserver::clean(zones, links)
    }
    fn serves_dns(&self) -> bool {
        nameserver::running()
    }
    fn check_zone(&mut self, name: &str, text: &str) -> io::Result<()> {
        nameserver::try_zone(name, text)
    }
    fn can_sign(&self) -> bool {
        nameserver::keys::ready()
    }
    fn signing(&mut self, zone: &str) -> io::Result<Signing> {
        nameserver::keys::signing(zone)
    }
    fn private_key(&mut self, zone: &str, id: u32) -> io::Result<Secret> {
        nameserver::keys::private_key(zone, id)
    }
    fn change_signing(
        &mut self,
        zone: &str,
        change: &SigningChange,
        zones: &Zones,
        links: &[Link],
    ) -> io::Result<(Option<u32>, bool)> {
        nameserver::keys::change(zone, change, || nameserver::publish(zones, links, &[zone.to_owned()]))
    }
    fn narrow_zones(&mut self) -> io::Result<Vec<String>> {
        nameserver::keys::narrow()
    }
    fn catalog(&mut self, name: &str) -> io::Result<Option<(i64, String)>> {
        nameserver::copies::catalog(name)
    }
    fn fetch_catalog(&mut self, name: &str) {
        nameserver::copies::fetch(name)
    }
    fn forget_copies(&mut self, zones: &[String]) -> io::Result<()> {
        nameserver::copies::forget(zones)
    }
    fn forget_signing(&mut self, zones: &[String]) -> io::Result<()> {
        nameserver::keys::forget(zones.iter().map(String::as_str))
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub zones: BTreeMap<String, String>,
    pub fail: bool,
    pub keys: BTreeMap<String, Signing>,
    last_key: u32,
    pub links: Vec<Link>,
    /// What the partners' lists hold, by the name of the list.
    pub catalogs: BTreeMap<String, String>,
}

impl Fake {
    fn add_key(&mut self, zone: &str, kind: KeyKind, algorithm: u8, active: bool) -> u32 {
        self.last_key += 1;
        let (kind, flags) = if kind == KeyKind::Ksk { ("KSK", 257) } else { ("ZSK", 256) };
        self.keys.entry(zone.into()).or_default().keys.push(Key {
            id: self.last_key,
            kind: kind.into(),
            flags,
            tag: 1000 + self.last_key as u16,
            algorithm,
            bits: 256,
            active,
            created: 0,
            dnskey: format!("{flags} 3 {algorithm} AAAA"),
            digests: vec![(2, "ab".repeat(32))],
        });
        self.last_key
    }
}

impl System for FakeSystem {
    fn publish_zones(&mut self, zones: &Zones, links: &[Link], _: &[String]) -> io::Result<bool> {
        self.accounts.renaming.step()?;
        if self.dns.fail {
            return Err(io::Error::other("told to fail"));
        }
        self.dns.links = links.to_vec();
        self.dns.zones = zones.iter().map(|(n, z)| (n.clone(), z.text.clone())).collect();
        Ok(true)
    }
    fn clean_zones(&mut self, zones: &Zones, links: &[Link]) -> io::Result<(Vec<String>, Vec<String>)> {
        let old = std::mem::take(&mut self.dns.zones);
        self.publish_zones(zones, links, &[])?;
        let differs = self.dns.zones.iter().filter(|(n, text)| old.get(*n) != Some(text));
        let gone = old.keys().filter(|n| !zones.contains_key(*n)).map(|n| format!("{n}.db"));
        Ok((differs.map(|(n, _)| n.clone()).collect(), gone.collect()))
    }
    fn serves_dns(&self) -> bool {
        true
    }
    fn check_zone(&mut self, _: &str, text: &str) -> io::Result<()> {
        if text.contains("refused-by-the-server") { Err(io::Error::other("refused")) } else { Ok(()) }
    }
    fn can_sign(&self) -> bool {
        true
    }
    fn signing(&mut self, zone: &str) -> io::Result<Signing> {
        Ok(self.dns.keys.get(zone).cloned().unwrap_or_default())
    }
    fn private_key(&mut self, zone: &str, id: u32) -> io::Result<Secret> {
        Ok(Secret(format!("Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {zone}{id}\n")))
    }
    fn narrow_zones(&mut self) -> io::Result<Vec<String>> {
        let narrow = self.dns.keys.iter().filter(|(_, s)| s.nsec3.as_ref().is_some_and(|n| n.narrow));
        Ok(narrow.map(|(zone, _)| zone.clone()).collect())
    }
    fn catalog(&mut self, name: &str) -> io::Result<Option<(i64, String)>> {
        Ok(self.dns.catalogs.get(name).map(|text| (1_800_000_000, text.clone())))
    }
    fn fetch_catalog(&mut self, _: &str) {}
    fn forget_copies(&mut self, _: &[String]) -> io::Result<()> {
        Ok(())
    }
    fn change_signing(
        &mut self,
        zone: &str,
        change: &SigningChange,
        zones: &Zones,
        links: &[Link],
    ) -> io::Result<(Option<u32>, bool)> {
        self.publish_zones(zones, links, &[])?;
        let dns = &mut self.dns;
        let mut id = None;
        match change {
            SigningChange::Start { keys, nsec3 } => {
                for k in keys {
                    let new = dns.add_key(zone, k.kind, k.algorithm, k.active);
                    id = id.or(Some(new));
                }
                dns.keys.entry(zone.into()).or_default().nsec3 = nsec3.clone();
            }
            SigningChange::Stop => {
                dns.keys.remove(zone);
            }
            SigningChange::Add(k) => id = Some(dns.add_key(zone, k.kind, k.algorithm, k.active)),
            SigningChange::Import { kind, .. } => id = Some(dns.add_key(zone, *kind, 13, true)),
            SigningChange::Denial(nsec3) => dns.keys.entry(zone.into()).or_default().nsec3 = nsec3.clone(),
            SigningChange::Remove { id } => dns.keys.entry(zone.into()).or_default().keys.retain(|k| k.id != *id),
            SigningChange::Activate { id } | SigningChange::Deactivate { id } => {
                let active = matches!(change, SigningChange::Activate { .. });
                let all = &mut dns.keys.entry(zone.into()).or_default().keys;
                all.iter_mut().filter(|k| k.id == *id).for_each(|k| k.active = active);
            }
        }
        Ok((id, true))
    }
    fn forget_signing(&mut self, zones: &[String]) -> io::Result<()> {
        zones.iter().for_each(|z| {
            self.dns.keys.remove(z);
        });
        Ok(())
    }
}

/// YYYYMMDD
fn today() -> u32 {
    chrono::Utc::now().format("%Y%m%d").to_string().parse().unwrap_or_default()
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // The privileges are those of the public ACL chart.
    match op {
        Op::Dynamic(op) => dynamic::run(p, caller, op).map(Reply::Dynamic),
        Op::ListZones => {
            caller.need("manage-dns-records")?;
            // Root's own zones belong to no account.
            let zones = p.store.state.dns.zones.iter();
            let visible = zones.filter(|(_, z)| caller.is_administrator() || caller.reaches(&z.owner));
            Ok(Reply::Zones(visible.map(|(name, _)| name.clone()).collect()))
        }
        Op::AddZone { zone, ip, ipv6, template, owner } => {
            caller.need("create-dns")?;
            let name = validate::domain(&zone).map_err(Failure::Rejected)?;
            let owner = owner.unwrap_or_else(|| caller.user.clone());
            if owner != "root" {
                p.account(&owner)?;
            }
            may_have(p, &owner, &name, By::Administrator)?;
            if !caller.is_administrator() {
                domains::reseller_may_choose(p, &owner, &name)?;
            }
            let ip = ip.parse().map_err(|_| Failure::Rejected("The IPv4 address is not valid.".into()))?;
            let ipv6 = ipv6.map(|t| t.parse()).transpose();
            let ipv6 = ipv6.map_err(|_| Failure::Rejected("The IPv6 address is not valid.".into()))?;
            let made =
                Zone::new(&name, &defaults(p, &owner, ip, ipv6, &template)?, today()).map_err(Failure::Rejected)?;
            let stored = StoredZone { owner, ip, ipv6, template, text: made.text().into() };
            let served = put(p, [(name, Some(stored))]).map_err(internal("publish the zone"))?;
            Ok(Reply::Changed { serial: made.serial(), served })
        }
        Op::RemoveZone { zone } => {
            caller.need("kill-dns")?;
            let (name, _, old) = find(p, None, &zone)?;
            let served = put(p, [(name, None)]).map_err(internal("remove the zone"))?;
            Ok(Reply::Changed { serial: old.serial(), served })
        }
        Op::ResetZone { zone, owner } => {
            caller.need("manage-dns-records")?;
            let zone = match (zone, &owner) {
                (Some(z), _) => z,
                (None, Some(o)) => p.account(o)?.domain.clone(),
                (None, None) => return reject("Name a zone."),
            };
            let found = find(p, None, &zone)?;
            if owner.is_some_and(|o| o != found.1.owner) {
                return reject("The zone does not belong to this user.");
            }
            reset(p, found)
        }
        Op::ResetOwnZone { account, zone } => {
            caller.may_use(&account)?;
            let found = find(p, Some(&account), &zone)?;
            reset(p, found)
        }
        Op::ZoneText { zone } => {
            caller.need("manage-dns-records")?;
            Ok(Reply::Text(crate::zone::base64(find(p, None, &zone)?.1.text.as_bytes())))
        }
        Op::Authority { account, name } => {
            if let Some(a) = &account {
                caller.may_use(a)?;
                p.account(a)?;
            }
            let name = validate::domain(name.strip_suffix('.').unwrap_or(&name)).map_err(Failure::Rejected)?;
            let seen = |owner: &String| match &account {
                Some(a) => a == owner,
                None => caller.is_administrator() || caller.reaches(owner),
            };
            let Some((zone, stored)) = holding(&p.store.state, &name).filter(|(_, z)| seen(&z.owner)) else {
                return reject(missing(&name));
            };
            let nameservers = Zone::parse(zone, &stored.text).map_err(Failure::Rejected)?.nameservers();
            let mut ours = resellers::name_servers(&p.store.state, &stored.owner);
            // What a zone names if nobody has set name servers.
            if ours.is_empty() {
                ours.push(zone.clone());
            }
            let local = nameservers.iter().any(|n| ours.contains(n));
            Ok(Reply::Authority(Authority { zone: zone.clone(), nameservers, local }))
        }
        Op::UsualNames { account, domain } => {
            caller.may_use(&account)?;
            let name = find(p, Some(&account), &domain)?.0;
            let zone = Zone::parse(&name, &new_zone(p, &account, &name)?.text).map_err(Failure::Rejected)?;
            Ok(Reply::Names(zone.names()))
        }
        Op::Templates => {
            caller.need("all")?;
            Ok(Reply::Templates(templates::list(p)))
        }
        Op::SetTemplate { name, text } => {
            caller.need("all")?;
            templates::set(p, &name, text)
        }
        Op::ParseZone { account, zone } => {
            may_read(caller, &account)?;
            Ok(Reply::Lines(find(p, account.as_deref(), &zone)?.2.lines()))
        }
        Op::Records { account, zone, only_mx } => {
            match &account {
                Some(a) => caller.may_use(a)?,
                None => caller.need(if only_mx { "edit-mx" } else { "manage-dns-records" })?,
            }
            let zone = find(p, account.as_deref(), &zone)?.2;
            let mut records = zone.stored();
            records.retain(|r| !only_mx || r.record_type == "MX");
            Ok(Reply::Records { serial: zone.serial(), records })
        }
        Op::EditZone { account, zone, serial, add, edit, remove } => {
            let only_adds_mx =
                edit.is_empty() && remove.is_empty() && add.iter().all(|r| r.record_type.eq_ignore_ascii_case("MX"));
            if account.is_some() {
                may_read(caller, &account)?;
            } else if !caller.has("edit-dns") && !(only_adds_mx && caller.has("edit-mx")) {
                caller.need("manage-dns-records")?;
            }
            let (name, stored, old) = find(p, account.as_deref(), &zone)?;
            if serial.is_some_and(|s| s != old.serial() as u64) {
                return reject(format!(
                    "The zone has changed: its serial number is {}. Read it again before editing.",
                    old.serial()
                ));
            }
            let new = old.edit(&add, &edit, &remove, today()).map_err(Failure::Rejected)?;
            change(p, name, stored, &new)
        }
        // None of these three is documented as a function, so only full administrators may call them.
        Op::SetTtl { zones, ttl } => {
            caller.need("all")?;
            let mut changes = BTreeMap::new();
            for zone in zones {
                let (name, stored, old) = find(p, None, &zone)?;
                let new = old.with_ttl(ttl, today()).map_err(|e| Failure::Rejected(format!("{name}: {e}")))?;
                changes.insert(name, Some(StoredZone { text: new.text().into(), ..stored }));
            }
            if changes.is_empty() {
                return reject("Name a zone.");
            }
            let served = put(p, changes).map_err(internal("publish the zones"))?;
            Ok(Reply::Changed { serial: 0, served })
        }
        Op::CleanUp => {
            caller.need("all")?;
            let links = partners::links(&p.store.state.dns);
            let done = p.system.clean_zones(&p.store.state.dns.zones, &links);
            let (repaired, removed) = done.map_err(internal("clean up the zone files"))?;
            Ok(Reply::Cleaned { repaired, removed, served: p.system.serves_dns() })
        }
        Op::NameServerReport => {
            caller.need("all")?;
            let dns = &p.store.state.dns;
            let mut uses: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for name in dns.nameservers.iter().filter(|n| !n.is_empty()) {
                uses.entry(name.clone()).or_default();
            }
            for (zone, stored) in &dns.zones {
                for name in Zone::parse(zone, &stored.text).map_err(Failure::Rejected)?.nameservers() {
                    uses.entry(name).or_default().push(zone.clone());
                }
            }
            let row = |(name, zones): (String, Vec<String>)| NameServerUse {
                address: Some(address(dns, &name)).filter(|a| !a.is_empty()),
                configured: dns.nameservers.contains(&name),
                name,
                zones,
            };
            Ok(Reply::NameServerReport(uses.into_iter().map(row).collect()))
        }
        Op::Partner(op) => partners::run(p, caller, op),
        Op::NameServers => {
            caller.need("ns-config")?;
            Ok(Reply::NameServers(name_servers(p, &caller.user)))
        }
        Op::SetNameServers(new) => {
            // The chart does not list this function, so only full administrators may call it.
            caller.need("all")?;
            let mut all = p.store.state.dns.nameservers.clone();
            for (old, new) in all.iter_mut().zip(new) {
                if let Some(new) = new {
                    *old = validate::domain(new.strip_suffix('.').unwrap_or(&new)).map_err(Failure::Rejected)?;
                }
            }
            let mut used: Vec<&String> = all.iter().filter(|n| !n.is_empty()).collect();
            let count = used.len();
            used.sort();
            used.dedup();
            if used.len() != count {
                return reject("Two name servers cannot have the same name.");
            }
            p.save(|s| s.dns.nameservers = all.clone())?;
            Ok(Reply::NameServers(all))
        }
        Op::Signing { account, zone } => signing::read(p, caller, account, &zone),
        Op::ChangeSigning { account, zone, change } => signing::change(p, caller, account, &zone, change),
        Op::PrivateKey { account, zone, id } => signing::private_key(p, caller, account, &zone, id),
    }
}

fn reset<S: system::System>(
    p: &mut Inner<S>,
    (name, stored, old): (String, StoredZone, Zone),
) -> Result<Reply, Failure> {
    let defaults = defaults(p, &stored.owner, stored.ip, stored.ipv6, &stored.template)?;
    let mut new = old.reset(&defaults, today()).map_err(Failure::Rejected)?;
    let mut names = domains::names_in_dns(p, &stored.owner);
    names.retain(|n| zone_of(p, &stored.owner, n).as_ref() == Some(&name));
    if !names.is_empty() {
        let ip = p.account(&stored.owner)?.ip.clone();
        let v6 = ipv6::of(&p.store.state, &stored.owner);
        new = with_addresses(&new, &ip, v6, &names)?.unwrap_or(new);
    }
    change(p, name, stored, &new)
}

fn may_read(caller: &Caller, account: &Option<String>) -> Result<(), Failure> {
    match account {
        Some(a) => caller.may_use(a),
        None => caller.need("manage-dns-records"),
    }
}

/// The zone by its name or its file's name. A customer learns nothing about the zones of others.
fn find<S: system::System>(
    p: &Inner<S>,
    account: Option<&str>,
    zone: &str,
) -> Result<(String, StoredZone, Zone), Failure> {
    let name = &usual_name(zone);
    if let Some(a) = account {
        p.account(a)?;
    }
    match p.store.state.dns.zones.get(name) {
        Some(z) if account.is_none_or(|a| a == z.owner) => {
            let read = Zone::parse(name, &z.text).map_err(Failure::Rejected)?;
            Ok((name.into(), z.clone(), read))
        }
        _ => reject(missing(zone)),
    }
}

pub(crate) fn missing(zone: &str) -> String {
    format!("There is no DNS zone “{}”.", zone.escape_debug())
}

/// The account that has the zone. Nothing for root's own zones.
pub(crate) fn owner(state: &store::State, zone: &str) -> Option<String> {
    let name = usual_name(zone);
    state.dns.zones.get(&name).map(|z| z.owner.clone()).filter(|o| state.accounts.contains_key(o))
}

fn usual_name(zone: &str) -> String {
    let name = zone.to_ascii_lowercase();
    name.strip_suffix(".db").or(name.strip_suffix('.')).unwrap_or(&name).to_owned()
}

/// For the zones of this account.
fn name_servers<S>(p: &Inner<S>, user: &str) -> [String; 4] {
    let mut names = resellers::name_servers(&p.store.state, user).into_iter();
    std::array::from_fn(|_| names.next().unwrap_or_default())
}

/// Refuses a zone that exists, and one for or below a domain of another account.
pub(crate) fn may_have<S: system::System>(p: &Inner<S>, owner: &str, domain: &str, by: By) -> Result<(), Failure> {
    if p.store.state.dns.zones.contains_key(domain) {
        return reject(format!("A DNS zone for “{domain}” exists already."));
    }
    domains::not_foreign(p, owner, domain, by)
}

fn defaults<S: system::System>(
    p: &Inner<S>,
    owner: &str,
    ip: Ipv4Addr,
    ipv6: Option<std::net::Ipv6Addr>,
    template: &Template,
) -> Result<Defaults, Failure> {
    let state = &p.store.state;
    let shared_ip = state
        .shared_ip
        .parse()
        .map_err(|_| Failure::Rejected("The server has no valid shared IPv4 address.".into()))?;
    let nameservers = resellers::name_servers(state, owner);
    let addresses = nameservers.iter().map(|n| address(&state.dns, n)).collect();
    let template = templates::text(&state.dns, template)?;
    Ok(Defaults { ip, ipv6, template, shared_ip, nameservers, addresses })
}

fn change_text(old: StoredZone, new: &Zone) -> StoredZone {
    StoredZone { text: new.text().into(), ..old }
}

fn change<S: system::System>(p: &mut Inner<S>, name: String, old: StoredZone, new: &Zone) -> Result<Reply, Failure> {
    let stored = change_text(old, new);
    let served = put(p, [(name, Some(stored))]).map_err(internal("publish the zone"))?;
    Ok(Reply::Changed { serial: new.serial(), served })
}

/// Publishes the changes, then records them, and takes them back if that fails.
fn put<S: system::System>(
    p: &mut Inner<S>,
    changes: impl IntoIterator<Item = (String, Option<StoredZone>)>,
) -> io::Result<bool> {
    let next = p.store.state.dns.clone();
    put_into(p, next, changes)
}

/// The same for a state that has other changes too.
fn put_into<S: system::System>(
    p: &mut Inner<S>,
    mut next: State,
    changes: impl IntoIterator<Item = (String, Option<StoredZone>)>,
) -> io::Result<bool> {
    let zones = &mut next.zones;
    let mut changed = vec![];
    // Keys of an earlier zone of the same name would otherwise sign the new one.
    let mut without_keys = vec![];
    for (name, zone) in changes {
        if zone.is_none() || !zones.contains_key(&name) {
            without_keys.push(name.clone());
        }
        match zone {
            Some(z) => zones.insert(name.clone(), z),
            None => zones.remove(&name),
        };
        changed.push(name);
    }
    let gone: Vec<String> = without_keys.iter().filter(|n| !zones.contains_key(*n)).cloned().collect();
    without_keys.retain(|n| !gone.contains(n));
    if !(next.partners.is_empty() || gone.is_empty() && without_keys.is_empty()) {
        partners::relisted(&mut next);
    }
    dynamic::prune(&mut next.dynamic, &next.zones);
    next.keys_made.retain(|name, _| !gone.contains(name));
    p.system.forget_signing(&without_keys)?;
    let served = p.system.publish_zones(&next.zones, &partners::links(&next), &changed)?;
    if let Err(e) = p.store.update(|s| s.dns = next) {
        let dns = &p.store.state.dns;
        p.system.publish_zones(&dns.zones, &partners::links(dns), &changed)?;
        return Err(e);
    }
    // Last, because it cannot be undone. What stays after an error goes before the name is used again.
    if let Err(e) = p.system.forget_signing(&gone) {
        panelkeel_log::error!("could not remove the signing keys of a removed zone: {e}");
    }
    Ok(served)
}

/// The account's zones for these domains, as zones for their new names. Empty if they have their new names already.
pub(crate) fn renamed_zones<S: system::System>(
    p: &Inner<S>,
    user: &str,
    domains: &BTreeMap<String, String>,
) -> Result<Vec<(String, Option<StoredZone>)>, Failure> {
    let zones = &p.store.state.dns.zones;
    let mut changes = Vec::new();
    for (from, to) in domains {
        let Some(old) = zones.get(from).filter(|z| z.owner == user) else { continue };
        if zones.contains_key(to) {
            return reject(format!("A DNS zone for “{to}” exists already."));
        }
        let new = Zone::parse(from, &old.text).and_then(|z| z.renamed(to, today()));
        let new =
            new.map_err(|e| Failure::Rejected(format!("The DNS zone of “{from}” cannot become one for “{to}”: {e}")))?;
        changes.extend([(from.clone(), None), (to.clone(), Some(change_text(old.clone(), &new)))]);
    }
    Ok(changes)
}

/// The server's own name servers and those of its resellers.
pub(crate) fn all_name_servers(state: &store::State) -> impl Iterator<Item = String> {
    state
        .dns
        .nameservers
        .iter()
        .chain(resellers::own_name_servers(state))
        .filter(|n| !n.is_empty())
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase())
}

/// Whether the zone was ever signed on this server.
pub(crate) fn has_keys(state: &store::State, zone: &str) -> bool {
    state.dns.keys_made.get(zone).is_some_and(|k| !k.is_empty())
}

pub(crate) fn rename_zones<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    domains: &BTreeMap<String, String>,
) -> Result<(), Failure> {
    let changes = renamed_zones(p, user, domains)?;
    if !changes.is_empty() {
        let mut next = p.store.state.dns.clone();
        dynamic::rename(&mut next.dynamic, &next.zones, domains);
        put_into(p, next, changes).map_err(internal("publish the zones"))?;
    }
    Ok(())
}

/// Text records of one kind: the name below the zone, how such a record begins, and the only one that shall be there.
pub(crate) type Text<'a> = (&'a str, &'a str, Option<String>);

/// Replaces text records of a domain in the account's zone. Records of other kinds at the same names stay.
pub(crate) fn set_texts<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    domain: &str,
    texts: &[Text],
) -> Result<(), Failure> {
    let zone = holding(&p.store.state, domain).map_or(domain, |(zone, _)| zone).to_owned();
    let (name, stored, old) = find(p, Some(account), &zone)?;
    let (mut add, mut remove) = (vec![], vec![]);
    for (below, start, text) in texts {
        let dname = if below.is_empty() { format!("{domain}.") } else { format!("{below}.{domain}.") };
        let begins = |t: &str| t.get(..start.len()).is_some_and(|t| t.eq_ignore_ascii_case(start));
        let there = old.stored().into_iter().filter(|r| r.record_type == "TXT" && r.name == dname);
        let there: Vec<_> = there.map(|r| (r.line_index, r.data.concat())).filter(|(_, t)| begins(t)).collect();
        if let ([(_, one)], Some(text)) = (&there[..], text)
            && one == text
        {
            continue;
        }
        remove.extend(there.iter().map(|(line, _)| *line));
        if let Some(text) = text {
            // One string of such a record has at most 255 bytes, and readers join them.
            let data = text.as_bytes().chunks(255).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
            add.push(Record { line_index: None, dname, ttl: 14400, record_type: "TXT".into(), data });
        }
    }
    if add.is_empty() && remove.is_empty() {
        return Ok(());
    }
    let new = old.edit(&add, &[], &remove, today()).map_err(Failure::Rejected)?;
    change(p, name, stored, &new).map(|_| ())
}

/// The zone on this server that holds this name, whoever owns it.
pub(crate) fn holding<'a>(state: &'a store::State, name: &str) -> Option<(&'a String, &'a StoredZone)> {
    let holds = |zone: &String| name == zone || below(name, zone);
    state.dns.zones.iter().filter(|(n, _)| holds(n)).max_by_key(|(n, _)| n.len())
}

/// The account's zone that holds this name.
pub(crate) fn zone_of<S: system::System>(p: &Inner<S>, user: &str, host: &str) -> Option<String> {
    let mine = p.store.state.dns.zones.iter().filter(|(_, z)| z.owner == user).map(|(n, _)| n);
    mine.filter(|n| host == *n || below(host, n)).max_by_key(|n| n.len()).cloned()
}

/// Whether the account's zone leads the name anywhere. Nothing if it has no zone here that holds the name.
pub(crate) fn leads<S: system::System>(p: &Inner<S>, user: &str, host: &str) -> Option<bool> {
    let (_, _, zone) = find(p, Some(user), &zone_of(p, user, host)?).ok()?;
    let any = host.split_once('.').map(|(_, above)| format!("*.{above}"));
    let there = |r: &StoredRecord| {
        let name = r.name.strip_suffix('.').unwrap_or(&r.name);
        matches!(r.record_type.as_str(), "A" | "AAAA" | "CNAME") && (name == host || any.as_deref() == Some(name))
    };
    Some(zone.stored().iter().any(there))
}

fn is_address(r: &StoredRecord, name: &str, ip: &str) -> bool {
    r.record_type == "A" && r.name.strip_suffix('.') == Some(name) && r.data == [ip]
}

fn is_address6(r: &StoredRecord, ip: Ipv6Addr) -> bool {
    r.record_type == "AAAA" && r.data.len() == 1 && r.data[0].parse() == Ok(ip)
}

/// Adds addresses for the names that have no records yet. Nothing if all have.
fn with_addresses(zone: &Zone, ip: &str, v6: Option<Ipv6Addr>, names: &[String]) -> Result<Option<Zone>, Failure> {
    let there = zone.stored();
    let new = names.iter().filter(|n| !there.iter().any(|r| r.name.strip_suffix('.') == Some(n)));
    let new: Vec<Record> = new
        .flat_map(|n| {
            let one = |kind: &str, ip: String| Record {
                line_index: None,
                dname: format!("{n}."),
                ttl: 14400,
                record_type: kind.into(),
                data: vec![ip],
            };
            std::iter::once(one("A", ip.into())).chain(v6.map(|v6| one("AAAA", v6.to_string())))
        })
        .collect();
    if new.is_empty() {
        return Ok(None);
    }
    zone.edit(&new, &[], &[], today()).map(Some).map_err(Failure::Rejected)
}

fn new_zone<S: system::System>(p: &Inner<S>, user: &str, name: &str) -> Result<StoredZone, Failure> {
    let ip = p.account(user)?.ip.parse();
    let ip = ip.map_err(|_| Failure::Rejected("The account has no valid IPv4 address.".into()))?;
    let template = Template::Standard;
    let ipv6 = ipv6::of(&p.store.state, user);
    let zone = Zone::new(name, &defaults(p, user, ip, ipv6, &template)?, today()).map_err(Failure::Rejected)?;
    Ok(StoredZone { owner: user.into(), ip, ipv6, template, text: zone.text().into() })
}

/// Follows a change of the account's domains, in one step. Returns what the
/// caller should know. Records that the customer made for a name are left alone.
pub(crate) fn follow<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    new: Option<String>,
    old: Option<String>,
    new_names: &[String],
    old_names: &[String],
) -> Result<Vec<String>, Failure> {
    let ip = p.account(user)?.ip.clone();
    let v6 = ipv6::of(&p.store.state, user);
    let mut changes: BTreeMap<String, Option<StoredZone>> = BTreeMap::new();
    let mut notes = Vec::new();
    // A website must not follow somebody's connection at home.
    if let Some(n) = p.store.state.dns.dynamic.iter().find(|n| new_names.contains(&n.domain)) {
        return reject(format!("“{}” is a dynamic name. Remove it there first.", n.domain));
    }
    if let Some(name) = new {
        may_have(p, user, &name, By::Checked)?;
        changes.insert(name.clone(), Some(new_zone(p, user, &name)?));
    }
    if let Some(name) = old.filter(|n| p.store.state.dns.zones.get(n).is_some_and(|z| z.owner == user)) {
        changes.insert(name, None);
    }
    let mut zones: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in new_names.iter().chain(old_names) {
        match zone_of(p, user, name) {
            Some(zone) => zones.entry(zone).or_default().push(name.clone()),
            None if new_names.contains(name) => {
                notes.push(format!("The account has no DNS zone for {name}, so its address must be set elsewhere."));
            }
            None => {}
        }
    }
    for (zone, names) in zones.into_iter().filter(|(z, _)| !changes.contains_key(z)).collect::<Vec<_>>() {
        let (name, stored, old) = find(p, Some(user), &zone)?;
        let changed = if new_names.is_empty() {
            let made = |r: &StoredRecord| {
                let named = |n: &String| r.name.strip_suffix('.') == Some(n) && v6.is_some_and(|v6| is_address6(r, v6));
                names.iter().any(|n| is_address(r, n, &ip) || named(n))
            };
            let lines: Vec<u32> = old.stored().iter().filter(|r| made(r)).map(|r| r.line_index).collect();
            if lines.is_empty() { None } else { Some(old.edit(&[], &[], &lines, today()).map_err(Failure::Rejected)?) }
        } else {
            with_addresses(&old, &ip, v6, &names)?
        };
        changes.extend(changed.map(|z| (name, Some(StoredZone { text: z.text().into(), ..stored }))));
    }
    if !changes.is_empty() && !put(p, changes).map_err(internal("publish the zone"))? {
        notes.push("DNS is saved, but this server does not answer DNS questions yet.".into());
    }
    Ok(notes)
}

/// Puts another address in every A record of the account's zones that has the old one.
/// SPF stays: it names the address that mail leaves from, which is the server's.
pub(crate) fn readdress<S: system::System>(p: &mut Inner<S>, user: &str, old: &str, new: Ipv4Addr) -> io::Result<()> {
    let moved = |r: &StoredRecord| (r.record_type == "A" && r.data == [old]).then(|| vec![new.to_string()]);
    let mut changes = vec![];
    for (name, stored) in p.store.state.dns.zones.iter().filter(|(_, z)| z.owner == user) {
        let text = replaced(name, stored, moved)?.unwrap_or_else(|| stored.text.clone());
        changes.push((name.clone(), Some(StoredZone { ip: new, text, ..stored.clone() })));
    }
    if changes.is_empty() { Ok(()) } else { put(p, changes).map(|_| ()) }
}

/// Follows a new IPv6 address of the account, or its end, in all of its zones or in none.
pub(crate) fn readdress6<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    old: Option<Ipv6Addr>,
    new: Option<Ipv6Addr>,
) -> Result<(), Failure> {
    let ip = p.account(user)?.ip.clone();
    let mut changes = vec![];
    for (name, stored) in p.store.state.dns.zones.iter().filter(|(_, z)| z.owner == user) {
        let zone = Zone::parse(name, &stored.text).map_err(Failure::Rejected)?;
        let text = with_address6(p, &zone, &ip, old, new)?.map(|z| z.text().to_owned());
        // What a reset of the zone returns to, unless somebody chose something else for this zone.
        let follows = stored.ipv6 == old && stored.ip.to_string() == ip;
        if text.is_some() || follows {
            let ipv6 = if follows { new } else { stored.ipv6 };
            let text = text.unwrap_or_else(|| stored.text.clone());
            changes.push((name.clone(), Some(StoredZone { ipv6, text, ..stored.clone() })));
        }
    }
    if changes.is_empty() { Ok(()) } else { put(p, changes).map(drop).map_err(internal("publish the zones")) }
}

/// The zone with another IPv6 address of its account. Nothing if it stays the same.
///
/// A new address goes to every name that has the account's IPv4 address and no
/// IPv6 address yet: what the customer points elsewhere stays.
pub(crate) fn with_address6<S>(
    p: &Inner<S>,
    zone: &Zone,
    ip: &str,
    old: Option<Ipv6Addr>,
    new: Option<Ipv6Addr>,
) -> Result<Option<Zone>, Failure> {
    let records = zone.stored();
    let record = |line_index, r: &StoredRecord, v6: Ipv6Addr| Record {
        line_index,
        dname: r.name.clone(),
        ttl: r.ttl,
        record_type: "AAAA".into(),
        data: vec![v6.to_string()],
    };
    let had: Vec<&StoredRecord> = records.iter().filter(|r| old.is_some_and(|old| is_address6(r, old))).collect();
    let (mut add, mut edit, mut remove) = (vec![], vec![], vec![]);
    match (old, new) {
        (Some(_), Some(new)) => edit.extend(had.iter().map(|r| record(Some(r.line_index), r, new))),
        (Some(_), None) => remove.extend(had.iter().map(|r| r.line_index)),
        (None, Some(new)) => {
            // Our name server answers over IPv4 only, and other domains can depend on these names.
            let state = &p.store.state;
            let plain = |n: &str| n.trim_end_matches('.').to_ascii_lowercase();
            let mut servers: BTreeSet<String> = state.dns.nameservers.iter().map(|n| plain(n)).collect();
            servers.extend(records.iter().filter(|r| r.record_type == "NS").map(|r| plain(&r.data.concat())));
            // Without separate name servers it is the domain itself. Then its website matters more, and
            // resolvers that get no answer over IPv6 use the IPv4 address.
            servers.remove(zone.name());
            // These lead to somebody's connection, which may only happen to be this server.
            let dynamic = |n: &str| state.dns.dynamic.iter().any(|d| d.domain == plain(n));
            let mut names = BTreeMap::new();
            for r in records.iter().filter(|r| r.record_type == "A") {
                let (_, ours) = names.entry(&r.name).or_insert((r, true));
                *ours &= r.data == [ip];
            }
            names.retain(|n, (_, ours)| {
                *ours
                    && !servers.contains(&plain(n))
                    && !dynamic(n)
                    && !records.iter().any(|r| r.record_type == "AAAA" && r.name == **n)
            });
            add.extend(names.values().map(|(r, _)| record(None, r, new)));
        }
        (None, None) => {}
    }
    if add.is_empty() && edit.is_empty() && remove.is_empty() {
        return Ok(None);
    }
    zone.edit(&add, &edit, &remove, today()).map(Some).map_err(Failure::Rejected)
}

/// Mail leaves from another address: puts it in the SPF records of every zone that have the old one.
pub(crate) fn send_from<S: system::System>(p: &mut Inner<S>, old: &str, new: Ipv4Addr) -> io::Result<()> {
    let old = format!("ip4:{old}");
    let moved = |r: &StoredRecord| {
        let text = r.data.concat();
        let is_old = |w: &str| w.strip_prefix('+').unwrap_or(w).eq_ignore_ascii_case(&old);
        if r.record_type != "TXT" || !text.starts_with("v=spf1 ") || !text.split(' ').any(is_old) {
            return None;
        }
        let words: Vec<_> = text.split(' ').map(|w| if is_old(w) { format!("+ip4:{new}") } else { w.into() }).collect();
        Some(words.join(" ").as_bytes().chunks(255).map(|c| String::from_utf8_lossy(c).into_owned()).collect())
    };
    let mut changes = vec![];
    for (name, stored) in &p.store.state.dns.zones {
        if let Some(text) = replaced(name, stored, moved)? {
            changes.push((name.clone(), Some(StoredZone { text, ..stored.clone() })));
        }
    }
    if changes.is_empty() { Ok(()) } else { put(p, changes).map(|_| ()) }
}

/// The zone with new values for the records for which `with` gives some, or nothing if there are none.
fn replaced(
    name: &str,
    stored: &StoredZone,
    with: impl Fn(&StoredRecord) -> Option<Vec<String>>,
) -> io::Result<Option<String>> {
    let zone = Zone::parse(name, &stored.text).map_err(io::Error::other)?;
    let edit = |r: StoredRecord| {
        let data = with(&r)?;
        Some(Record { line_index: Some(r.line_index), dname: r.name, ttl: r.ttl, record_type: r.record_type, data })
    };
    let edits: Vec<_> = zone.stored().into_iter().filter_map(edit).collect();
    if edits.is_empty() {
        return Ok(None);
    }
    Ok(Some(zone.edit(&[], &edits, &[], today()).map_err(io::Error::other)?.text().into()))
}

/// Zones with other mail exchangers, and which exchanger each domain had.
#[derive(Default)]
pub(crate) struct Exchanged {
    pub zones: Vec<(String, StoredZone)>,
    pub before: BTreeMap<String, String>,
}

/// Prepares other mail exchangers for these domains. `with` gets the zone, the domain and the name of
/// the present exchanger, and says which one takes its place, if any.
pub(crate) fn exchange(
    state: &store::State,
    domains: &[String],
    with: impl Fn(&Zone, &str, &str) -> Option<String>,
) -> io::Result<Exchanged> {
    let mut out = Exchanged::default();
    let zones: BTreeSet<&String> = domains.iter().filter_map(|d| holding(state, d)).map(|(name, _)| name).collect();
    for name in zones {
        let stored = &state.dns.zones[name];
        let zone = Zone::parse(name, &stored.text).map_err(io::Error::other)?;
        let before = std::cell::RefCell::new(BTreeMap::new());
        let text = replaced(name, stored, |r| {
            let domain = r.name.trim_end_matches('.');
            if r.record_type != "MX" || !domains.iter().any(|d| d == domain) {
                return None;
            }
            let old = r.data.get(1)?.trim_end_matches('.').to_ascii_lowercase();
            let new = with(&zone, domain, &old)?;
            before.borrow_mut().entry(domain.to_owned()).or_insert(old);
            Some(vec![r.data.first()?.clone(), format!("{new}.")])
        })?;
        if let Some(text) = text {
            out.zones.push((name.clone(), StoredZone { text, ..stored.clone() }));
            out.before.append(&mut before.into_inner());
        }
    }
    Ok(out)
}

/// Serves these zones instead of those with the same names.
pub(crate) fn replace<S: system::System>(p: &mut Inner<S>, zones: Vec<(String, StoredZone)>) -> io::Result<()> {
    put(p, zones.into_iter().map(|(name, zone)| (name, Some(zone)))).map(drop)
}

/// Runs once the account exists. An error undoes the whole creation.
pub(crate) fn account_created<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let text = |f: Failure| io::Error::other(format!("{f:?}"));
    let name = p.account(user).map_err(text)?.domain.clone();
    may_have(p, user, &name, By::Checked).map_err(text)?;
    let zone = new_zone(p, user, &name).map_err(text)?;
    put(p, [(name, Some(zone))])?;
    Ok(())
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let zones = &p.store.state.dns.zones;
    let mine: Vec<_> = zones.iter().filter(|(_, z)| z.owner == user).map(|(n, _)| (n.clone(), None)).collect();
    if !mine.is_empty() {
        put(p, mine)?;
    }
    Ok(())
}

/// For an account that goes while its zones stay. Its IPv6 address can get another
/// owner later, so no record may lead there.
pub(crate) fn give_to_root<S: system::System>(p: &mut Inner<S>, user: &str) -> Result<(), Failure> {
    if let Some(old) = ipv6::of(&p.store.state, user) {
        readdress6(p, user, Some(old), None)?;
    }
    p.save(|s| s.dns.zones.values_mut().filter(|z| z.owner == user).for_each(|z| z.owner = "root".into()))?;
    Ok(())
}

/// Takes out the zone of a domain that a new account gets, if it belongs to no account.
pub(crate) fn take<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    name: &str,
) -> Result<Option<StoredZone>, Failure> {
    let state = &p.store.state;
    let Some(old) = state.dns.zones.get(name).cloned() else { return Ok(None) };
    let free = !state.accounts.contains_key(&old.owner);
    if !(free && caller.is_administrator() || old.owner == caller.user) {
        return reject(format!("The DNS zone of “{name}” belongs to somebody else, so it cannot be replaced."));
    }
    put(p, [(name.to_owned(), None)]).map_err(internal("remove the old zone"))?;
    Ok(Some(old))
}

pub(crate) fn put_back<S: system::System>(p: &mut Inner<S>, name: &str, old: StoredZone) {
    if let Err(e) = put(p, [(name.to_owned(), Some(old))]) {
        panelkeel_log::error!("the DNS zone of {name} could not be put back: {e}");
    }
}

/// Suspension leaves DNS alone, so that mail for the domain is not lost and the site can show its notice.
pub(crate) fn account_suspended<S: system::System>(_: &mut Inner<S>, _user: &str, _suspended: bool) -> io::Result<()> {
    Ok(())
}

/// The address of a name server by this server's own zones: the broker has no network to ask others.
fn address(dns: &State, host: &str) -> String {
    let zones = dns.zones.iter().filter(|(name, _)| host == *name || below(host, name));
    let zone = zones.max_by_key(|(name, _)| name.len());
    zone.and_then(|(name, z)| Zone::parse(name, &z.text).ok()?.address(host)).unwrap_or_default()
}

/// For the answer to `createacct`.
pub(crate) fn created<S: system::System>(p: &Inner<S>, user: &str) -> Created {
    let dns = &p.store.state.dns;
    Created { nameservers: name_servers(p, user).map(|n| (n.clone(), address(dns, &n))), served: p.system.serves_dns() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Panel, store::Store};
    use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request};

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        (Panel::new(store, FakeSystem::default()), dir)
    }

    fn any(p: &Panel<FakeSystem>, op: AnyOp) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn root(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
        match any(p, AnyOp::Dns(op)) {
            Ok(AnyReply::Dns(r)) => Ok(r),
            Err(Failure::Rejected(m)) => Err(m),
            other => panic!("{other:?}"),
        }
    }

    fn create(p: &Panel<FakeSystem>, user: &str, domain: &str) -> Outcome {
        let (user, domain, package) = (user.into(), domain.into(), "default".into());
        any(p, AnyOp::CreateAccount { user, domain, password: None, contact_email: String::new(), package })
    }

    fn zone(name: &str, owner: Option<&str>) -> Op {
        let (zone, ip, owner) = (name.into(), "192.0.2.7".into(), owner.map(Into::into));
        Op::AddZone { zone, ip, ipv6: None, template: Template::Standard, owner }
    }

    fn a(name: &str) -> Record {
        let data = vec!["192.0.2.66".into()];
        Record { line_index: None, dname: name.into(), ttl: 60, record_type: "A".into(), data }
    }

    fn edit(account: Option<&str>, zone: &str, serial: Option<u64>, add: Vec<Record>) -> Op {
        let (account, zone) = (account.map(Into::into), zone.into());
        Op::EditZone { account, zone, serial, add, edit: vec![], remove: vec![] }
    }

    fn served(p: &Panel<FakeSystem>) -> Vec<String> {
        p.inner.lock().unwrap().system.dns.zones.keys().cloned().collect()
    }

    #[test]
    fn zones_follow_their_account() {
        let (p, _d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        root(&p, zone("second.example", Some("bob"))).unwrap();
        root(&p, zone("other.example", None)).unwrap();
        assert_eq!(served(&p), ["bob.example", "other.example", "second.example"]);
        any(&p, AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
        assert_eq!(served(&p), ["other.example"]);
    }

    #[test]
    fn domains_of_other_accounts_are_out_of_reach() {
        let (p, _d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        create(&p, "www1", "www.site.example").unwrap();
        create(&p, "eve", "eve.example").unwrap();
        root(&p, zone("second.example", Some("bob"))).unwrap();
        // The domain stays with the account even without its zone.
        root(&p, Op::RemoveZone { zone: "bob.example".into() }).unwrap();
        let taken = [
            "bob.example",
            "BOB.example",
            "shop.bob.example",
            "a.b.bob.example",
            "second.example",
            "x.second.example",
            "site.example",
            "x.site.example",
        ];
        for name in taken {
            assert!(root(&p, zone(name, Some("eve"))).is_err(), "{name}");
            assert!(root(&p, zone(name, None)).is_err(), "{name} for root");
            assert!(create(&p, "mallory", name).is_err(), "{name} for a new account");
        }
        for bad in ["bob.example.", "bob.example\n", "*.bob.example", "../bob.example", "x\"; };.example", "example"] {
            assert!(root(&p, zone(bad, Some("eve"))).is_err(), "{bad}");
        }
        root(&p, zone("notbob.example", Some("eve"))).unwrap();
        root(&p, zone("shop.bob.example", Some("bob"))).unwrap();
        root(&p, zone("provider.example", None)).unwrap();
        create(&p, "carl", "carl.provider.example").unwrap();
        assert!(create(&p, "dave", "provider.example").is_err(), "root's zone is not taken over");
        assert!(root(&p, zone("x.example", Some("nobody"))).is_err());
    }

    #[test]
    fn customers_see_and_change_only_their_zones() {
        let (p, _d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        create(&p, "eve", "eve.example").unwrap();
        root(&p, zone("other.example", None)).unwrap();
        let parse = |who: &str, zone: &str| root(&p, Op::ParseZone { account: Some(who.into()), zone: zone.into() });
        assert!(parse("bob", "bob.example").is_ok());
        let before = p.inner.lock().unwrap().system.dns.zones.clone();
        for name in ["bob.example", "bob.example.db", "BOB.EXAMPLE.", "other.example"] {
            // The same answer as for a zone that does not exist.
            assert!(parse("eve", name).unwrap_err().starts_with("There is no DNS zone"));
            assert!(root(&p, edit(Some("eve"), name, None, vec![a("evil")])).is_err());
        }
        for name in ["evil.bob.example.", "bob.example.", "."] {
            assert!(root(&p, edit(Some("eve"), "eve.example", None, vec![a(name)])).is_err());
        }
        assert!(parse("root", "other.example").is_err(), "root is not a customer");
        assert_eq!(p.inner.lock().unwrap().system.dns.zones, before);
    }

    #[test]
    fn a_stale_serial_number_is_refused() {
        let (p, _d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        let first = today() as u64 * 100 + 1;
        let Reply::Changed { serial, .. } =
            root(&p, edit(Some("bob"), "bob.example", Some(first), vec![a("one")])).unwrap()
        else {
            panic!()
        };
        assert_eq!(serial as u64, first + 1);
        for stale in [first, first + 2, 0, first + (1 << 32) + 1] {
            assert!(root(&p, edit(Some("bob"), "bob.example", Some(stale), vec![a("two")])).is_err());
        }
        assert!(root(&p, edit(Some("bob"), "bob.example", Some(first + 1), vec![a("two")])).is_ok());
    }

    #[test]
    fn a_failure_changes_nothing() {
        let (p, d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        let state = || {
            let text = std::fs::read_to_string(d.path().join("state.json")).unwrap();
            // A number counts as used even if the account did not come about.
            text.lines().filter(|l| !l.contains("last_uid")).collect::<String>()
        };
        let before = state();
        p.inner.lock().unwrap().system.dns.fail = true;
        assert!(root(&p, edit(None, "bob.example", None, vec![a("one")])).is_err());
        assert!(root(&p, zone("new.example", None)).is_err());
        assert!(root(&p, Op::RemoveZone { zone: "bob.example".into() }).is_err());
        assert!(create(&p, "eve", "eve.example").is_err());
        assert_eq!(state(), before);
        assert!(!p.inner.lock().unwrap().system.users.contains_key("eve"));

        // The state file cannot be written: the name server gets the old zones back.
        p.inner.lock().unwrap().system.dns.fail = false;
        let zones = p.inner.lock().unwrap().system.dns.zones.clone();
        std::fs::create_dir(d.path().join("state.tmp")).unwrap();
        assert!(root(&p, edit(None, "bob.example", None, vec![a("one")])).is_err());
        assert_eq!(p.inner.lock().unwrap().system.dns.zones, zones);
    }

    #[test]
    fn each_operation_needs_its_privilege() {
        let (p, _d) = panel();
        create(&p, "bob", "bob.example").unwrap();
        let token = |acl: &str| {
            let (name, acls) = (acl.to_owned(), [acl.to_owned()].into());
            match any(&p, AnyOp::CreateToken { name, acls, expires_at: None, allowed_ips: vec![] }).unwrap() {
                AnyReply::Token { token, .. } => token.0,
                _ => panic!(),
            }
        };
        let mx = |mut op: Op| {
            if let Op::EditZone { add, .. } = &mut op {
                add[0].record_type = "MX".into();
                add[0].data = vec!["1".into(), "m.example".into()];
            }
            op
        };
        type Make = Box<dyn Fn() -> Op>;
        let bob = || "bob.example".to_owned();
        let ops: Vec<(&[&str], Make)> = vec![
            (&["manage-dns-records"], Box::new(|| Op::ListZones)),
            (&["manage-dns-records"], Box::new(move || Op::ParseZone { account: None, zone: bob() })),
            (&["cpanel-api"], Box::new(move || Op::ParseZone { account: Some("bob".into()), zone: bob() })),
            (&["manage-dns-records"], Box::new(move || Op::Records { account: None, zone: bob(), only_mx: false })),
            (&["edit-mx"], Box::new(move || Op::Records { account: None, zone: bob(), only_mx: true })),
            (&["manage-dns-records", "edit-dns"], Box::new(|| edit(None, "bob.example", Some(1), vec![a("x")]))),
            (
                &["manage-dns-records", "edit-dns", "edit-mx"],
                Box::new(move || mx(edit(None, "bob.example", Some(1), vec![a("x")]))),
            ),
            (&["cpanel-api"], Box::new(|| edit(Some("bob"), "bob.example", Some(1), vec![a("x")]))),
            (&["manage-dns-records"], Box::new(move || Op::ResetZone { zone: Some(bob()), owner: None })),
            (&["create-dns"], Box::new(|| zone("new.example", None))),
            (&["ns-config"], Box::new(|| Op::NameServers)),
            (&[], Box::new(|| Op::SetNameServers(Default::default()))),
            (&["kill-dns"], Box::new(move || Op::RemoveZone { zone: bob() })),
        ];
        let acls = ["manage-dns-records", "edit-dns", "edit-mx", "create-dns", "kill-dns", "ns-config", "cpanel-api"];
        let tokens = acls.map(|a| (a, token(a)));
        for (allowed, op) in &ops {
            for (acl, token) in &tokens {
                let auth = Auth::Token { user: "root".into(), token: token.clone(), ip: [192, 0, 2, 1].into() };
                let r = p.handle(Request { auth, op: AnyOp::Dns(op()) }, false);
                let refused = matches!(r, Err(Failure::MissingPrivilege(_)));
                assert_eq!(refused, !allowed.contains(acl), "{acl}: {:?}", op());
            }
        }
    }
}
