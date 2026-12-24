//! SPF, DKIM and DMARC: who may send mail for a domain. The records live in
//! the DNS part's zones, the keys here.

use super::{Dkim, domains_of};
use crate::certificates::{generate_key, read_key};
use crate::zone::{Zone, base64};
use crate::{Inner, dns, internal, reject, store, system};
use panelkeel_proto::ssl::KeyKind;
use panelkeel_proto::{Failure, Secret, mail::*};
use std::net::Ipv4Addr;

/// The name below the domain, and how the record's text begins.
type Kind = (&'static str, &'static str);
pub const SPF: Kind = ("", "v=spf1");
pub const DKIM: Kind = ("default._domainkey", "v=DKIM1");
pub const DMARC: Kind = ("_dmarc", "v=DMARC1");

const DEFAULT_DMARC: &str = "v=DMARC1; p=none;";

/// The records of one kind in the domain's zone here. None: there is no zone.
fn stored(state: &store::State, domain: &str, (below, _): Kind) -> Option<Vec<String>> {
    let zone = dns::holding(state, domain).and_then(|(name, z)| Zone::parse(name, &z.text).ok())?;
    let name = if below.is_empty() { format!("{domain}.") } else { format!("{below}.{domain}.") };
    let texts = zone.stored().into_iter().filter(|r| r.record_type == "TXT" && r.name == name);
    Some(texts.map(|r| r.data.concat()).collect())
}

fn is(text: &str, (_, start): Kind) -> bool {
    let end = text.get(..start.len()).is_some_and(|t| t.eq_ignore_ascii_case(start));
    end && !text[start.len()..].starts_with(|c: char| c.is_ascii_alphanumeric())
}

pub fn has(state: &store::State, domain: &str, kind: Kind) -> bool {
    stored(state, domain, kind).is_some_and(|all| all.iter().any(|t| is(t, kind)))
}

fn public(key: &str) -> Result<String, String> {
    Ok(format!("v=DKIM1; k=rsa; p={}", base64(&read_key(key)?.public_der())))
}

fn default_spf(ip: &str) -> String {
    usual_spf(ip)
}

pub fn default_dmarc(state: &store::State) -> String {
    state.mail.default_dmarc.clone().unwrap_or_else(|| DEFAULT_DMARC.into())
}

fn line(text: &str) -> Result<String, String> {
    // The documentation's own examples have quotes around the record.
    let text = text.trim().trim_matches('"').trim();
    let good = text.len() <= 2000 && text.bytes().all(|c| (b' '..=b'~').contains(&c) && c != b'"' && c != b'\\');
    if good {
        Ok(text.into())
    } else {
        Err("The record is too long or contains characters that are not possible.".into())
    }
}

/// Checks a DMARC record.
pub fn dmarc(text: &str) -> Result<String, String> {
    let record = line(text)?;
    let tags: Vec<_> =
        record.split(';').map(|t| t.split_once('=').map_or((t.trim(), ""), |(k, v)| (k.trim(), v.trim()))).collect();
    let policy = tags.get(1).is_some_and(|(k, v)| {
        k.eq_ignore_ascii_case("p") && ["none", "quarantine", "reject"].iter().any(|p| v.eq_ignore_ascii_case(p))
    });
    let complete = tags.iter().all(|(k, v)| k.is_empty() && v.is_empty() || !k.is_empty() && !v.is_empty());
    if tags[0] == ("v", "DMARC1") && policy && complete {
        return Ok(record);
    }
    Err("A DMARC record begins with “v=DMARC1; p=” and one of “none”, “quarantine” and “reject”.".into())
}

fn spf(text: &str) -> Result<String, String> {
    let record = line(text)?;
    if is(&record, SPF) && !record.contains(';') {
        Ok(record)
    } else {
        Err("An SPF record begins with “v=spf1”.".into())
    }
}

/// Which records a new domain gets.
#[derive(Clone, Copy)]
pub struct Wanted {
    pub spf: bool,
    pub dkim: bool,
    pub dmarc: bool,
}

/// For new domains: a key, and the records that say that this server may send.
pub fn first<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    domains: &[String],
    wanted: Wanted,
) -> Result<(), Failure> {
    p.account(user)?;
    for domain in domains {
        let key = match wanted.dkim {
            true => Some(generate_key(KeyKind::Rsa2048).map_err(Failure::Rejected)?.text),
            false => None,
        };
        let record = key.as_deref().map(public).transpose().map_err(Failure::Rejected)?;
        let all = [
            (SPF, wanted.spf.then(|| default_spf(&p.store.state.shared_ip))),
            (DKIM, record),
            (DMARC, wanted.dmarc.then(|| default_dmarc(&p.store.state))),
        ];
        dns::set_texts(p, user, domain, &all.map(|((name, start), text)| (name, start, text)))?;
        if let Some(key) = key {
            p.save(|s| {
                s.mail.dkim.insert(domain.clone(), Dkim { key: Secret(key), sign: true });
            })?;
        }
    }
    Ok(())
}

/// The domains and their accounts. A name that is not the caller's is not told apart from one that does not exist.
fn owners<S: system::System>(
    p: &Inner<S>,
    account: Option<&str>,
    domains: Vec<String>,
) -> Result<Vec<(String, Option<String>)>, Failure> {
    let accounts = &p.store.state.accounts;
    if domains.is_empty() {
        return match account {
            Some(a) => Ok(domains_of(&p.store.state, a).into_iter().map(|d| (d, Some(a.to_owned()))).collect()),
            // Undocumented for administrators. All domains of the server at once is hardly meant.
            None => reject("Name at least one domain."),
        };
    }
    let owner = |d: String| {
        let name = d.to_ascii_lowercase();
        let found = accounts.keys().find(|u| domains_of(&p.store.state, u).contains(&name)).cloned();
        (name, found.filter(|u| account.is_none_or(|a| a == u)))
    };
    Ok(domains.into_iter().map(owner).collect())
}

/// Domains of accounts here, or of this account. Any other is an error.
pub fn named<S: system::System>(
    p: &Inner<S>,
    account: Option<&str>,
    domains: Vec<String>,
) -> Result<Vec<String>, Failure> {
    let known = |(domain, owner): (String, Option<String>)| match owner {
        Some(o) if p.store.state.accounts.contains_key(&o) => Ok(domain),
        _ => reject(format!("There is no domain “{}” here.", domain.escape_debug())),
    };
    owners(p, account, domains)?.into_iter().map(known).collect()
}

/// The key in the form that is stored, if mail can be signed with it.
pub(super) fn usable_key(text: &str) -> Result<Secret, Failure> {
    let key = read_key(text).map_err(Failure::Rejected)?;
    if !matches!(key.public, panelkeel_proto::ssl::PublicKey::Rsa { .. }) {
        return reject("DKIM needs an RSA key.");
    }
    Ok(Secret(key.text))
}

/// Works through the domains. One that fails does not stop the others: each has its own result.
pub fn change<S: system::System>(
    p: &mut Inner<S>,
    account: Option<&str>,
    domains: Vec<String>,
    action: DomainAction,
) -> Result<Reply, Failure> {
    let owners = owners(p, account, domains)?;
    let count = match &action {
        DomainAction::InstallKeys(k) => k.len(),
        DomainAction::Spf(r) => r.len(),
        _ => owners.len(),
    };
    if count != owners.len() {
        return reject("Give one value for each domain.");
    }
    if let DomainAction::Keys = action {
        let key = |(d, o): (String, Option<String>)| {
            // Undocumented: a domain without a key has an empty one.
            let key = o.and_then(|_| Some(p.store.state.mail.dkim.get(&d)?.key.clone()));
            (d, key.unwrap_or_else(|| Secret(String::new())))
        };
        return Ok(Reply::Keys(owners.into_iter().map(key).collect()));
    }
    let mut results = vec![];
    for (i, (domain, owner)) in owners.into_iter().enumerate() {
        let done = match owner {
            Some(owner) => one(p, &owner, &domain, &action, i),
            None => reject(format!("There is no domain “{}” here.", domain.escape_debug())),
        };
        let (done, message) = match done {
            Ok(message) => (true, message),
            Err(Failure::Rejected(m)) => (false, m),
            Err(other) => return Err(other),
        };
        results.push(DomainResult { domain, done, message });
    }
    Ok(Reply::Domains(results))
}

fn one<S: system::System>(
    p: &mut Inner<S>,
    owner: &str,
    domain: &str,
    action: &DomainAction,
    i: usize,
) -> Result<String, Failure> {
    let refuse = Failure::Rejected;
    let set = |p: &mut Inner<S>, (name, start): Kind, text: Option<String>| {
        dns::set_texts(p, owner, domain, &[(name, start, text)])
    };
    match action {
        DomainAction::EnsureKeys => {
            if p.store.state.mail.dkim.contains_key(domain) {
                return Ok("The key exists.".into());
            }
            let key = generate_key(KeyKind::Rsa2048).map_err(refuse)?.text;
            put_key(p, domain, Dkim { key: Secret(key), sign: false })?;
            Ok("A new key was created.".into())
        }
        DomainAction::EnableDkim => {
            let key = match p.store.state.mail.dkim.get(domain) {
                Some(d) => d.key.clone(),
                None => Secret(generate_key(KeyKind::Rsa2048).map_err(refuse)?.text),
            };
            let record = public(&key.0).map_err(refuse)?;
            // The record first: a signature without one looks like a forgery.
            set(p, DKIM, Some(record))?;
            put_key(p, domain, Dkim { key, sign: true })?;
            Ok("The record was published, and mail is signed.".into())
        }
        DomainAction::DisableDkim => {
            if let Some(d) = p.store.state.mail.dkim.get(domain).cloned() {
                put_key(p, domain, Dkim { sign: false, ..d })?;
            }
            set(p, DKIM, None)?;
            Ok("The record was removed, and mail is not signed.".into())
        }
        DomainAction::InstallKeys(keys) => {
            let key = usable_key(&keys[i].0)?;
            let new = public(&key.0).map_err(refuse)?;
            // Signs only while the published record belongs to the key.
            let published = stored(&p.store.state, domain, DKIM).unwrap_or_default();
            let sign = published.iter().any(|t| same_key(t, &new));
            put_key(p, domain, Dkim { key, sign })?;
            Ok(if sign {
                "The key was installed.".into()
            } else {
                "The key was installed. Mail is signed with it once enable_dkim has published its record.".into()
            })
        }
        DomainAction::Spf(records) => {
            let record = spf(&records[i]).map_err(refuse)?;
            set(p, SPF, Some(record.clone()))?;
            Ok(format!("Published: {record}"))
        }
        DomainAction::UsualSpf | DomainAction::UsualDmarc => {
            let (kind, record) = match action {
                DomainAction::UsualSpf => (SPF, usual_spf(&p.account(owner)?.ip)),
                _ => (DMARC, default_dmarc(&p.store.state)),
            };
            if has(&p.store.state, domain, kind) {
                return Ok("The domain has a record already.".into());
            }
            set(p, kind, Some(record.clone()))?;
            Ok(format!("Published: {record}"))
        }
        DomainAction::RemoveSpf => {
            set(p, SPF, None)?;
            Ok("The record was removed.".into())
        }
        DomainAction::Dmarc(record) => {
            let record = dmarc(record).map_err(refuse)?;
            set(p, DMARC, Some(record.clone()))?;
            Ok(format!("Published: {record}"))
        }
        DomainAction::RemoveDmarc => {
            set(p, DMARC, None)?;
            Ok("The record was removed.".into())
        }
        DomainAction::Keys => Err(internal("answer")(std::io::ErrorKind::Unsupported.into())),
    }
}

fn put_key<S: system::System>(p: &mut Inner<S>, domain: &str, dkim: Dkim) -> Result<(), Failure> {
    let mut state = p.store.state.clone();
    state.mail.dkim.insert(domain.into(), dkim);
    p.record_mail(state)
}

/// The value of one tag of a DKIM record, without the spaces that are allowed in it.
fn tag(record: &str, name: &str) -> Option<String> {
    let found = record.split(';').filter_map(|t| t.split_once('=')).find(|(k, _)| k.trim() == name);
    found.map(|(_, v)| v.split_whitespace().collect())
}

fn same_key(a: &str, b: &str) -> bool {
    tag(a, "p").is_some_and(|p| !p.is_empty() && Some(p) == tag(b, "p"))
}

/// Compares the domains' zones on this server with what they should have.
pub fn check<S: system::System>(p: &Inner<S>, account: Option<&str>, domains: Vec<String>) -> Result<Reply, Failure> {
    let state = &p.store.state;
    let mut results = vec![];
    for domain in named(p, account, domains)? {
        let all =
            |kind: Kind| stored(state, &domain, kind).unwrap_or_default().into_iter().filter(move |t| is(t, kind));
        let zone = dns::holding(state, &domain).and_then(|(name, z)| Zone::parse(name, &z.text).ok());
        let expected = match state.mail.dkim.get(&domain) {
            Some(d) => Some(public(&d.key.0).map_err(Failure::Rejected)?),
            None => None,
        };
        let dmarcs: Vec<String> = all(DMARC).collect();
        results.push(DomainCheck {
            error: zone.is_none().then(|| {
                "There is no DNS zone for this domain on this server, and other name servers are not asked.".into()
            }),
            // Mail leaves from this one, whatever address the account has.
            ip: state.shared_ip.clone(),
            dkim_expected: expected,
            // Also records that are not in order: they are what is wrong.
            dkim: stored(state, &domain, DKIM).unwrap_or_default(),
            spf: all(SPF).map(|t| judge(&t, zone.as_ref(), &domain, &state.shared_ip)).collect(),
            spf_expected: format!("ip4:{}", state.shared_ip),
            dmarc_valid: dmarcs.len() == 1 && dmarc(&dmarcs[0]).is_ok(),
            dmarc: dmarcs,
            dmarc_suggested: default_dmarc(state),
            domain,
        });
    }
    Ok(Reply::Checks(results))
}

/// Whether an SPF record allows the server's address. Goes only as far as the zone here can tell.
fn judge(text: &str, zone: Option<&Zone>, domain: &str, ip: &str) -> SpfRecord {
    let result = |r: &str, why: Option<String>| SpfRecord { text: text.into(), result: r.into(), reason: why };
    let Some((zone, ours)) = zone.zip(ip.parse::<Ipv4Addr>().ok()) else { return result("TEMPERROR", None) };
    let address = |name: &str| zone.address(name.trim_end_matches('.')).and_then(|a| a.parse::<Ipv4Addr>().ok());
    let mut unknown = None;
    let mut redirect = false;
    for term in text.split_whitespace().skip(1) {
        let lower = term.to_ascii_lowercase();
        let (outcome, mechanism) = match lower.as_bytes().first() {
            Some(b'+') => ("PASS", &lower[1..]),
            Some(b'-') => ("FAIL", &lower[1..]),
            Some(b'~') => ("SOFTFAIL", &lower[1..]),
            Some(b'?') => ("NEUTRAL", &lower[1..]),
            _ => ("PASS", &lower[..]),
        };
        let (name, value) = mechanism.split_once(':').map_or((mechanism, None), |(n, v)| (n, Some(v)));
        let target = value.unwrap_or(domain);
        let matches = match name {
            "all" => Some(true),
            "ip4" => {
                match value.map(|v| v.parse::<ipnet::Ipv4Net>().or_else(|_| v.parse::<Ipv4Addr>().map(Into::into))) {
                    Some(Ok(net)) => Some(net.contains(&ours)),
                    _ => return result("PERMERROR", Some(format!("“{term}” is not a valid address."))),
                }
            }
            "ip6" => Some(false),
            "a" if !target.contains(['/', '%']) => address(target).map(|a| a == ours),
            "mx" if value.is_none() => {
                let root = format!("{domain}.");
                let names = zone.stored().into_iter().filter(|r| r.record_type == "MX" && r.name == root);
                let found: Vec<_> = names.filter_map(|r| r.data.get(1).map(|n| address(n))).collect();
                if found.contains(&Some(ours)) {
                    Some(true)
                } else if found.contains(&None) {
                    None
                } else {
                    Some(false)
                }
            }
            "a" | "mx" | "include" | "exists" | "ptr" => None,
            _ if name.starts_with("a/") || name.starts_with("mx/") => None,
            _ if name.starts_with("redirect=") => {
                redirect = true;
                continue;
            }
            _ if name.contains('=') => continue,
            _ => return result("PERMERROR", Some(format!("“{term}” is not known."))),
        };
        match matches {
            Some(true) if unknown.is_some() && outcome != "PASS" => break,
            Some(true) => {
                let why = (outcome != "PASS").then(|| format!("{ip} matches only “{term}”."));
                return result(outcome, why);
            }
            Some(false) => {}
            None => unknown = Some(term.to_owned()),
        }
    }
    match unknown {
        Some(term) => result("TEMPERROR", Some(format!("“{term}” depends on other domains, which are not asked."))),
        None if redirect => result("TEMPERROR", Some("The record leads to another domain, which is not asked.".into())),
        None => result("NEUTRAL", Some(format!("The record says nothing about {ip}."))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmarc_records() {
        for good in [
            "v=DMARC1; p=none;",
            "v=DMARC1;p=reject;pct=100;rua=mailto:postmaster@example.com",
            "\"v=DMARC1; p=quarantine\"",
        ] {
            assert!(dmarc(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "p=none",
            "v=DMARC1",
            "v=DMARC1; p=maybe",
            "v=DMARC1; p=none\nx",
            "v=DMARC1; rua=x; p=none",
            "v=DMARC1; p=none; x",
        ] {
            assert!(dmarc(bad).is_err(), "{bad:?}");
        }
    }
}
