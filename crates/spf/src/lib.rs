//! Which mail servers a domain names in its public SPF record.

pub mod dns;

use dns::{Kind, Record, Resolver};
use ipnet::IpNet;
use std::net::IpAddr;

/// For lists of large providers, twice what the standard allows, because some need it.
const MOST_INCLUDED: usize = 20;
const MOST_NETS: usize = 2000;
/// The standard's limit for one check.
const MOST_LOOKUPS: usize = 10;

/// The terms of a domain's record, without the first one. `None`: it has none.
fn terms(domain: &str, dns: &dyn Resolver) -> Result<Option<Vec<String>>, String> {
    let found = dns.records(domain, Kind::Txt).map_err(|e| format!("{domain}: {e}"))?;
    let mut records = found.into_iter().filter_map(|r| match r {
        Record::Text(text) => {
            let mut words = text.split_whitespace().map(str::to_ascii_lowercase);
            (words.next()? == "v=spf1").then(|| words.collect())
        }
        _ => None,
    });
    let first = records.next();
    if records.next().is_some() { Err(format!("{domain} has more than one record")) } else { Ok(first) }
}

fn network(term: &str) -> Option<IpNet> {
    let text = term.strip_prefix("ip4:").or(term.strip_prefix("ip6:"))?;
    text.parse::<IpNet>().or_else(|_| text.parse::<IpAddr>().map(IpNet::from)).ok()
}

/// Every network that a record and those it includes name directly.
pub fn networks(domain: &str, dns: &dyn Resolver) -> Result<Vec<IpNet>, String> {
    let (mut waiting, mut seen, mut nets) = (vec![domain.to_owned()], vec![], vec![]);
    while let Some(name) = waiting.pop() {
        if seen.contains(&name) {
            continue;
        }
        if seen.len() >= MOST_INCLUDED {
            return Err("its record includes too many others".into());
        }
        let all = terms(&name, dns)?.ok_or_else(|| format!("{name} has no such record"))?;
        seen.push(name);
        for term in &all {
            let term = term.strip_prefix('+').unwrap_or(term);
            let other = term.strip_prefix("include:").or(term.strip_prefix("redirect="));
            // Records can contain variables, which only the check of one message can fill in.
            waiting.extend(other.filter(|o| !o.contains('%')).map(str::to_owned));
            // Nobody has more than this, and a record with a mistake must not open everything.
            let widest = |n: &IpNet| if n.addr().is_ipv4() { 9 } else { 20 };
            nets.extend(network(term).filter(|n| n.prefix_len() >= widest(n)).map(|n| n.trunc()));
        }
        if nets.len() > MOST_NETS {
            return Err("it names too many networks".into());
        }
    }
    if nets.is_empty() { Err("it names no networks".into()) } else { Ok(IpNet::aggregate(&nets)) }
}

/// Whether the domain clearly allows mail from this address. Everything that
/// this does not understand counts as no.
pub fn allows(domain: &str, ip: IpAddr, dns: &dyn Resolver) -> bool {
    Check { ip: ip.to_canonical(), dns, lookups: 0 }.record(domain) == Some(true)
}

struct Check<'a> {
    ip: IpAddr,
    dns: &'a dyn Resolver,
    lookups: usize,
}

impl Check<'_> {
    fn count(&mut self) -> Option<()> {
        self.lookups += 1;
        (self.lookups <= MOST_LOOKUPS).then_some(())
    }

    /// `None`: the record cannot be judged. Otherwise the first term that fits decides.
    fn record(&mut self, domain: &str) -> Option<bool> {
        let all = terms(domain, self.dns).ok()??;
        let mut redirect = None;
        for term in &all {
            if let Some(other) = term.strip_prefix("redirect=") {
                redirect = Some(other);
                continue;
            }
            let plain = term.trim_start_matches(['+', '-', '~', '?']);
            if plain.contains('=') && !plain.contains([':', '/']) {
                continue;
            }
            if self.fits(plain, domain)? {
                return Some(plain == *term || term.starts_with('+'));
            }
        }
        let other = redirect?;
        self.count()?;
        self.record(other)
    }

    fn fits(&mut self, term: &str, domain: &str) -> Option<bool> {
        if term.contains('%') {
            return None;
        }
        if term == "all" {
            return Some(true);
        }
        if term.starts_with("ip4:") || term.starts_with("ip6:") {
            return Some(network(term)?.contains(&self.ip));
        }
        if let Some(other) = term.strip_prefix("include:") {
            self.count()?;
            return self.record(other);
        }
        // a, a:domain, a/24, a:domain/24//64, and the same with mx.
        let (name, length) = term.split_once('/').map_or((term, ""), |(n, l)| (n, l));
        let (what, of) = name.split_once(':').unwrap_or((name, domain));
        let (v4, v6) = length.split_once("//").unwrap_or(match length.strip_prefix('/') {
            Some(v6) => ("", v6),
            None => (length, ""),
        });
        let (v4, v6) = (if v4.is_empty() { "32" } else { v4 }, if v6.is_empty() { "128" } else { v6 });
        let (length, kind) = match self.ip {
            IpAddr::V4(_) => (v4.parse().ok()?, Kind::A),
            IpAddr::V6(_) => (v6.parse().ok()?, Kind::Aaaa),
        };
        let hosts = match what {
            "a" => vec![of.to_owned()],
            "mx" => {
                let servers = self.dns.records(of, Kind::Mx).ok()?.into_iter();
                servers.filter_map(|r| if let Record::Server(s) = r { Some(s) } else { None }).take(10).collect()
            }
            // "ptr" is discouraged, and "exists" is made for variables.
            _ => return None,
        };
        self.count()?;
        for host in hosts {
            for record in self.dns.records(&host, kind).ok()? {
                if let Record::Address(address) = record
                    && IpNet::new(address, length).is_ok_and(|n| n.contains(&self.ip))
                {
                    return Some(true);
                }
            }
        }
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct Table(&'static [(&'static str, Kind, &'static str)]);

    impl Resolver for Table {
        fn records(&self, name: &str, kind: Kind) -> io::Result<Vec<Record>> {
            let rows = self.0.iter().filter(|(n, k, _)| *n == name && *k == kind);
            Ok(rows
                .map(|(.., v)| match kind {
                    Kind::Txt => Record::Text((*v).into()),
                    Kind::Mx => Record::Server((*v).into()),
                    _ => Record::Address(v.parse().unwrap()),
                })
                .collect())
        }
    }

    const ALL: Table = Table(&[
        ("one.example", Kind::Txt, "something else"),
        ("one.example", Kind::Txt, "v=spf1 include:Two.example ip4:192.0.2.0/25 ip4:192.0.2.128/25 ~all"),
        ("two.example", Kind::Txt, "v=spf1 +ip6:2001:db8::/32 ip4:203.0.113.9 ip4:0.0.0.0/0 -all"),
        ("wide.example", Kind::Txt, "v=spf1 ip4:0.0.0.0/0 -all"),
        ("a.example", Kind::Txt, "v=spf1 -ip4:192.0.2.66 a/24 mx:mail.example//64 exp=x.example redirect=c.example"),
        ("a.example", Kind::A, "192.0.2.1"),
        ("mail.example", Kind::Mx, "mx.mail.example"),
        ("mx.mail.example", Kind::Aaaa, "2001:db8::1"),
        ("c.example", Kind::Txt, "v=spf1 ip4:198.51.100.7 ?ip4:198.51.100.8 -all"),
        ("odd.example", Kind::Txt, "v=spf1 exists:%{i}.x.example ip4:192.0.2.1 -all"),
        ("circle.example", Kind::Txt, "v=spf1 include:circle.example -all"),
        ("double.example", Kind::Txt, "v=spf1 +all"),
        ("double.example", Kind::Txt, "v=spf1 +all"),
        ("no.example", Kind::Txt, "v=spf10 +all"),
    ]);

    #[test]
    fn a_record_leads_to_all_its_networks() {
        let shown = |n: Vec<IpNet>| n.iter().map(ToString::to_string).collect::<Vec<_>>();
        let nets = networks("one.example", &ALL).unwrap();
        assert_eq!(shown(nets), ["192.0.2.0/24", "203.0.113.9/32", "2001:db8::/32"]);
        assert!(networks("wide.example", &ALL).unwrap_err().contains("no networks"));
        assert!(networks("no.example", &ALL).unwrap_err().contains("no such record"));
        struct Endless;
        impl Resolver for Endless {
            fn records(&self, name: &str, _: Kind) -> io::Result<Vec<Record>> {
                Ok(vec![Record::Text(format!("v=spf1 include:x{name}"))])
            }
        }
        assert!(networks("a.example", &Endless).unwrap_err().contains("too many"));
        assert!(!allows("a.example", [192, 0, 2, 1].into(), &Endless));
    }

    #[test]
    fn a_domain_allows_only_what_it_says() {
        let yes = |domain: &str, ip: &str| allows(domain, ip.parse().unwrap(), &ALL);
        for (domain, ip) in [
            ("a.example", "192.0.2.200"),
            ("a.example", "::ffff:192.0.2.200"),
            ("a.example", "2001:db8::99"),
            ("a.example", "198.51.100.7"),
            ("one.example", "2001:db8::1"),
            ("one.example", "192.0.2.1"),
        ] {
            assert!(yes(domain, ip), "{domain} {ip}");
        }
        for (domain, ip) in [
            ("a.example", "192.0.2.66"),
            ("a.example", "198.51.100.8"),
            ("a.example", "203.0.113.1"),
            ("c.example", "2001:db8::1"),
            ("odd.example", "192.0.2.1"),
            ("circle.example", "192.0.2.1"),
            ("double.example", "192.0.2.1"),
            ("no.example", "192.0.2.1"),
            ("nowhere.example", "192.0.2.1"),
        ] {
            assert!(!yes(domain, ip), "{domain} {ip}");
        }
    }
}
