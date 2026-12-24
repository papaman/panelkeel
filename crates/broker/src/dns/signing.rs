//! Rules for signing a zone (DNSSEC). The keys live in the name server's
//! database only; the state file knows when the panel made them.

use super::{change_text, find, may_read, partners, today};
use crate::{Caller, Inner, internal, reject, system};
use panelkeel_proto::{Failure, Secret, dns::*};

/// Algorithms that the name server can sign with. DSA (6) is documented too, but PowerDNS has no code for it.
const ALGORITHMS: &[(u8, std::ops::RangeInclusive<u16>)] =
    &[(5, 1024..=4096), (7, 1024..=4096), (8, 1024..=4096), (10, 1024..=4096), (13, 256..=256), (14, 384..=384)];
/// PowerDNS refuses more, and resolvers treat such zones as not signed.
const MOST_ITERATIONS: u16 = 100;
const MOST_KEYS: usize = 10;
const RSA: &[&str] =
    &["Modulus", "PublicExponent", "PrivateExponent", "Prime1", "Prime2", "Exponent1", "Exponent2", "Coefficient"];

fn check_algorithm(key: &NewKey) -> Result<(), Failure> {
    let Some((_, bits)) = ALGORITHMS.iter().find(|(n, _)| *n == key.algorithm) else {
        return reject(format!("The name server cannot sign with the algorithm {}.", key.algorithm));
    };
    match key.bits {
        Some(b) if !bits.contains(&b) => {
            reject(format!("A key for this algorithm has {} to {} bits.", bits.start(), bits.end()))
        }
        _ => Ok(()),
    }
}

fn check_denial(nsec3: &Option<Nsec3>, algorithms: impl Iterator<Item = u8>) -> Result<(), Failure> {
    let Some(n) = nsec3 else { return Ok(()) };
    if n.iterations > MOST_ITERATIONS {
        return reject(format!(
            "The name server accepts at most {MOST_ITERATIONS} NSEC3 iterations. 0 is recommended."
        ));
    }
    // 255 bytes at most, by RFC 5155.
    if n.salt.len() > 510 || n.salt.len() % 2 != 0 || !n.salt.bytes().all(|b| b.is_ascii_hexdigit()) {
        return reject("The NSEC3 salt must be hexadecimal, with two digits for each byte.");
    }
    if algorithms.into_iter().any(|a| a == 5) {
        return reject("The algorithm 5 does not work with NSEC3. Use another algorithm, or NSEC.");
    }
    Ok(())
}

pub(super) fn read<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: Option<String>,
    zone: &str,
) -> Result<Reply, Failure> {
    may_read(caller, &account)?;
    let (name, ..) = find(p, account.as_deref(), zone)?;
    let mut signing = p.system.signing(&name).map_err(internal("read the zone's keys"))?;
    let made = p.store.state.dns.keys_made.get(&name);
    for key in &mut signing.keys {
        key.created = made.and_then(|m| m.get(&key.id)).copied().unwrap_or_default();
    }
    Ok(Reply::Signing(signing))
}

pub(super) fn private_key<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: Option<String>,
    zone: &str,
    id: u32,
) -> Result<Reply, Failure> {
    // Whoever has the key can forge the zone, also after a password was changed. Our choice.
    caller.need("all")?;
    let (name, ..) = find(p, account.as_deref(), zone)?;
    known(&p.system.signing(&name).map_err(internal("read the zone's keys"))?, id)?;
    Ok(Reply::PrivateKey(p.system.private_key(&name, id).map_err(internal("read the key"))?))
}

fn known(signing: &Signing, id: u32) -> Result<&Key, Failure> {
    let key = signing.keys.iter().find(|k| k.id == id);
    key.ok_or_else(|| Failure::Rejected(format!("The zone has no key with the number {id}.")))
}

/// Checks the form of a private key and returns it without what it does not need.
fn private_text(key: &Secret) -> Result<(u8, Secret), Failure> {
    let bad =
        || Failure::Rejected("This is not a private key in the format of BIND (Private-key-format: v1.2).".into());
    // The documentation's example has a shell's backslashes in it.
    let text = key.0.replace('\\', "").replace("\r\n", "\n");
    let fine = |l: &str| {
        l.split_once(": ").is_some_and(|(name, value)| {
            !value.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=.() -".contains(&b))
        })
    };
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if text.len() > 8 << 10
        || !lines.first().is_some_and(|l| l.starts_with("Private-key-format: v1."))
        || !lines.iter().all(|l| fine(l))
    {
        return Err(bad());
    }
    let algorithm = lines.iter().find_map(|l| l.strip_prefix("Algorithm: ")).ok_or_else(bad)?;
    let algorithm = algorithm.split(' ').next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
    // The name server takes a key that it cannot sign with, and then answers nothing for the zone.
    let length = |name: &str| lines.iter().find_map(|l| l.strip_prefix(name)?.strip_prefix(": ")).map_or(0, str::len);
    let complete = match algorithm {
        13 => length("PrivateKey") == 44,
        14 => length("PrivateKey") == 64,
        _ => RSA.iter().all(|name| length(name) > 0),
    };
    if !complete {
        return reject("The private key is not complete.");
    }
    Ok((algorithm, Secret(lines.join("\n") + "\n")))
}

pub(super) fn change<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: Option<String>,
    zone: &str,
    mut change: SigningChange,
) -> Result<Reply, Failure> {
    may_read(caller, &account)?;
    let (name, stored, old) = find(p, account.as_deref(), zone)?;
    if !p.system.can_sign() {
        return reject("The name server of this server is not set up for DNSSEC.");
    }
    let now = p.system.signing(&name).map_err(internal("read the zone's keys"))?;
    let algorithms = now.keys.iter().map(|k| k.algorithm);
    let room = |new: usize| {
        if now.keys.len() + new > MOST_KEYS {
            return reject(format!("A zone can have {MOST_KEYS} keys. Remove one first."));
        }
        Ok(())
    };
    if let SigningChange::Start { nsec3: Some(n), .. } | SigningChange::Denial(Some(n)) = &change
        && n.narrow
        && partners::sending(&p.store.state.dns)
    {
        return reject("The zone is copied to other servers, which does not work with NSEC3 in narrow mode.");
    }
    match &mut change {
        SigningChange::Start { keys, nsec3 } => {
            if !now.keys.is_empty() {
                return reject("DNSSEC is on for this zone already.");
            }
            if keys.is_empty() || keys.len() > 2 {
                return reject("A zone starts with one or two keys.");
            }
            keys.iter().try_for_each(check_algorithm)?;
            check_denial(nsec3, keys.iter().map(|k| k.algorithm))?;
        }
        SigningChange::Add(key) => {
            room(1)?;
            check_algorithm(key)?;
            check_denial(&now.nsec3, [key.algorithm].into_iter())?;
        }
        SigningChange::Import { key, .. } => {
            room(1)?;
            let (algorithm, text) = private_text(key)?;
            check_algorithm(&NewKey { kind: KeyKind::Ksk, algorithm, bits: None, active: true })?;
            check_denial(&now.nsec3, [algorithm].into_iter())?;
            *key = text;
        }
        SigningChange::Activate { id } | SigningChange::Deactivate { id } | SigningChange::Remove { id } => {
            known(&now, *id)?;
        }
        SigningChange::Denial(nsec3) => {
            if now.keys.is_empty() {
                return reject("DNSSEC is off for this zone.");
            }
            check_denial(nsec3, algorithms)?;
        }
        SigningChange::Stop if now.keys.is_empty() => return reject("DNSSEC is off for this zone."),
        SigningChange::Stop => {}
    }
    // A signed zone is served with a serial number that can be higher than ours.
    // Servers with a copy only notice the change if the next one is higher still.
    let new = old.touched(today()).map_err(Failure::Rejected)?;
    let mut zones = p.store.state.dns.zones.clone();
    zones.insert(name.clone(), change_text(stored, &new));
    let links = partners::links(&p.store.state.dns);
    let (id, _) =
        p.system.change_signing(&name, &change, &zones, &links).map_err(internal("change the zone's keys"))?;
    let time = crate::now();
    p.save(|s| {
        s.dns.zones = zones;
        let made = s.dns.keys_made.entry(name.clone()).or_default();
        match change {
            SigningChange::Stop => made.clear(),
            SigningChange::Remove { id } => {
                made.remove(&id);
            }
            // The second key of a pair is one more than the first.
            SigningChange::Start { keys, .. } => {
                made.extend(id.into_iter().flat_map(|id| id..id + keys.len() as u32).map(|id| (id, time)));
            }
            _ => made.extend(id.map(|id| (id, time))),
        }
        if made.is_empty() {
            s.dns.keys_made.remove(&name);
        }
    })?;
    Ok(Reply::SigningChanged { key: id })
}
