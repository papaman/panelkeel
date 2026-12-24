//! What a new zone holds: templates with variables, ours and the administrator's.
//!
//! A template gives values only. Each record that it describes is checked and
//! written like one that a caller sends, so a template cannot do more than a caller.

use super::{Input, MAX_ZONE, NS_TTL, Ready, Result, Row, TTL, Zone, tokenize};
use crate::validate;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_TEMPLATE: usize = 32 << 10;

/// Ours. The administrator can replace each of them.
pub const STANDARD: &str = "standard";
pub const SIMPLE: &str = "simple";
pub const BUILT_IN: &[(&str, &str)] = &[
    (SIMPLE, include_str!("simple.zone")),
    (STANDARD, include_str!("standard.zone")),
    ("standardvirtualftp", include_str!("standardvirtualftp.zone")),
];

pub struct Defaults {
    pub ip: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub shared_ip: Ipv4Addr,
    pub nameservers: Vec<String>,
    /// Their addresses, as far as this server knows them. Empty if not.
    pub addresses: Vec<String>,
    /// The text of the template.
    pub template: String,
}

fn inside(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone).is_some_and(|p| p.ends_with('.'))
}

impl Defaults {
    /// The value of a variable, empty if there is none. `None` if nobody knows the variable.
    fn value(&self, name: &str, zone: &str, nameservers: &[String]) -> Option<String> {
        let known = match name {
            "domain" | "maildomain" => Some(zone.into()),
            "ip" => Some(self.ip.to_string()),
            "ipv6" => Some(self.ipv6.map(|i| i.to_string()).unwrap_or_default()),
            "ftpip" => Some(self.shared_ip.to_string()),
            "rpemail" => Some(format!("hostmaster.{zone}")),
            "serial" => Some("0".into()),
            "ttl" => Some(TTL.to_string()),
            "nsttl" => Some(NS_TTL.to_string()),
            _ => None,
        };
        if known.is_some() {
            return known;
        }
        let kind = name.trim_end_matches(['2', '3', '4']);
        let at = match &name[kind.len()..] {
            "" => 0,
            number => number.parse::<usize>().ok().filter(|n| *n <= 4)? - 1,
        };
        let ns = nameservers.get(at).cloned().unwrap_or_default();
        match kind {
            "nameserver" => Some(ns),
            // Undocumented: only a name server inside the zone has a record in it.
            "nameserverentry" => Some(if inside(&ns, zone) { ns } else { String::new() }),
            "nameservera" if inside(&ns, zone) => Some(self.shared_ip.to_string()),
            "nameservera" => Some(self.addresses.get(at).cloned().unwrap_or_default()),
            _ => None,
        }
    }

    /// Puts the values in. A line with a variable that has no value is left out.
    fn filled(&self, zone: &str, nameservers: &[String]) -> Result<String> {
        let mut out = String::new();
        'lines: for line in self.template.lines().filter(|l| !l.trim_start().starts_with(';')) {
            let mut parts = line.split('%');
            let mut new = parts.next().unwrap_or_default().to_owned();
            let mut open = false;
            for part in parts {
                open = !open;
                if open && part.is_empty() {
                    // “%%” is a plain “%”, which SPF records can need.
                    new.push('%');
                    continue;
                }
                let variable = !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
                if !open {
                    new += part;
                } else if !variable {
                    return Err("A “%” must begin the name of a variable, such as %domain%.".into());
                } else {
                    match self.value(part, zone, nameservers) {
                        Some(v) if v.is_empty() => continue 'lines,
                        Some(v) => new += &v,
                        None => return Err(format!("There is no variable “%{part}%”.")),
                    }
                }
            }
            if open {
                return Err("The name of a variable needs a “%” on both sides.".into());
            }
            out += &new;
            out.push('\n');
        }
        Ok(out)
    }

    /// `taken` names have records that a CNAME could not stand next to.
    pub(super) fn text(&self, zone: &str, serial: u32, taken: &BTreeSet<&str>) -> Result<String> {
        validate::domain(zone)?;
        // Without a configured name server the zone names this server, which is the one that answers.
        let ns = if self.nameservers.is_empty() { vec![zone.to_owned()] } else { self.nameservers.clone() };
        let mut records = records(zone, &self.filled(zone, &ns)?)?;
        let address = |name: &str, ip: String| {
            let kind = if ip.contains(':') { "AAAA" } else { "A" };
            let input = Input {
                line_index: None,
                dname: format!("{name}."),
                ttl: TTL,
                record_type: kind.into(),
                data: vec![ip],
            };
            Ready::new(&input, zone)
        };
        let own = [Some(self.ip.to_string()), self.ipv6.map(|i| i.to_string())];
        for i in (0..records.len()).rev() {
            let r = &records[i];
            let blocked = taken.contains(r.name.as_str()) || ns.contains(&r.name);
            if r.rtype == "CNAME" && r.data == [format!("{zone}.")] && blocked {
                let name = r.name.clone();
                let new = own.iter().flatten().map(|ip| address(&name, ip.clone())).collect::<Result<Vec<_>>>()?;
                records.splice(i..=i, new);
            }
        }
        // Name servers inside the zone need an address here, or nobody could find them.
        for n in ns.iter().filter(|n| inside(n, zone)) {
            if !records.iter().any(|r| r.name == *n && r.rtype == "A") {
                records.push(address(n, self.shared_ip.to_string())?);
            }
        }
        for r in records.iter_mut().filter(|r| r.rtype == "SOA") {
            r.data[2] = serial.to_string();
        }
        let mut out = format!("; Written by the panel. Changes to this file are overwritten.\n$TTL {TTL}\n");
        let mut seen = BTreeSet::new();
        for r in &records {
            let text = r.write(if r.rtype == "SOA" { 6 } else { 1 });
            // Two variables can have the same value.
            if seen.insert(text.clone()) {
                out += &text;
            }
        }
        if out.len() > MAX_ZONE { Err("The zone is too large.".into()) } else { Ok(out) }
    }
}

fn records(zone: &str, text: &str) -> Result<Vec<Ready>> {
    let mut default_ttl = Some(TTL);
    let mut out = vec![];
    for Row { span, tokens, .. } in tokenize(text)? {
        let raw = &text[span];
        let Some(first) = tokens.first() else { continue };
        // The numbers of lines would be those of the filled text, so an error shows the line.
        let place = |e: String| format!("“{}”: {e}", raw.trim().chars().take(100).collect::<String>().escape_debug());
        let word = |t: &super::Token| String::from_utf8(t.text.clone()).ok();
        if raw.starts_with('$') {
            let ttl = tokens.get(1).and_then(word).and_then(|t| t.parse().ok());
            if first.text != b"$TTL" || tokens.len() != 2 || ttl.is_none() {
                return Err(place("this directive is not supported.".into()));
            }
            default_ttl = ttl;
            continue;
        }
        if raw.starts_with([' ', '\t', '\r', '(']) {
            return Err(place("the record has no name.".into()));
        }
        let read = Zone::record(zone, tokens, default_ttl).map_err(place)?;
        let data: Option<Vec<String>> = read.data.iter().map(word).collect();
        let data = data.ok_or_else(|| place("the text is not UTF-8.".into()))?;
        let input =
            Input { line_index: None, dname: format!("{}.", read.name), ttl: read.ttl, record_type: read.rtype, data };
        out.push(Ready::new(&input, zone).map_err(place)?);
    }
    Ok(out)
}

/// Tries a template with everything that a server can know, and with as little as possible.
/// Returns the zones that it makes, for the name server's own check.
pub fn check(text: &str) -> Result<[(&'static str, Zone); 2]> {
    if text.len() > MAX_TEMPLATE {
        return Err(format!("A template can have {} KB.", MAX_TEMPLATE >> 10));
    }
    let ns = |zone: &str| (1..=4).map(|n| format!("ns{n}.{zone}")).collect::<Vec<_>>();
    let made = |zone: &'static str, ipv6, nameservers| {
        let defaults = Defaults {
            ip: Ipv4Addr::new(192, 0, 2, 1),
            ipv6,
            shared_ip: Ipv4Addr::new(192, 0, 2, 2),
            nameservers,
            addresses: vec![],
            template: text.into(),
        };
        Zone::new(zone, &defaults, 20000101).map(|z| (zone, z))
    };
    let ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    Ok([
        made("one.example", Some(ipv6), ns("one.example"))?,
        made("two.example", None, vec!["ns1.host.example".into()])?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "@ IN SOA %nameserver%. %rpemail%. (%serial% 1 2 3 4)\n@ IN NS %nameserver%.\n";

    fn made(more: &str) -> Result<Zone> {
        check(&format!("{BASE}{more}")).map(|[(_, z), _]| z)
    }

    #[test]
    fn ours_are_fine() {
        for (name, text) in BUILT_IN {
            check(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn variables_and_short_forms() {
        let more = "$TTL 77\nshop IN A %ip%\nshop 5 AAAA %ipv6%\ntxt IN TXT \"for %domain%; 100\" two\nspf IN TXT \"exists:%%{i}.a\"\n%nameserverentry2%. A %nameservera2%\n; %nothing%\n";
        let z = made(more).unwrap();
        let all = z.stored();
        let find = |name: &str, kind: &str| {
            let r = all.iter().find(|r| r.name == format!("{name}.one.example.") && r.record_type == kind).unwrap();
            (r.ttl, r.data.clone())
        };
        assert_eq!(find("shop", "A"), (77, vec!["192.0.2.1".into()]));
        assert_eq!(find("shop", "AAAA").0, 5);
        assert_eq!(find("txt", "TXT").1, ["for one.example; 100", "two"]);
        assert_eq!(find("spf", "TXT").1, ["exists:%{i}.a"]);
        assert_eq!(find("ns2", "A").1, ["192.0.2.2"]);
        // With one name server and no IPv6 address these lines are gone.
        let few = check(&format!("{BASE}{more}")).unwrap()[1].1.stored();
        assert!(!few.iter().any(|r| r.record_type == "AAAA" || r.name.starts_with("ns2")));
        // The text cannot choose the serial number.
        let z = check("@ IN SOA a. b. (4000000000 1 2 3 4)\n@ IN NS a.\n").unwrap();
        assert_eq!(z[1].1.serial(), 2000010100);
    }

    #[test]
    fn what_a_caller_may_not_write_a_template_may_not_either() {
        for bad in [
            "x IN LUA A \"os.exit()\"",
            "x IN ALIAS other.example.",
            "$INCLUDE /etc/shadow",
            "$ORIGIN other.example.",
            "$GENERATE 1-9 a$ A 192.0.2.1",
            "other.example. IN A 192.0.2.1",
            "x IN A 192.0.2.300",
            "x IN A %ip",
            "x IN A %IP%",
            "x IN A %secret%",
            "x IN A %ip5%",
            "%domain% IN CNAME other.example.",
            " IN A 192.0.2.1",
            "x IN CNAME a.example.\nx IN A %ip%",
            "x IN TXT \"open",
            "x IN TXT (a",
        ] {
            assert!(made(bad).is_err(), "{bad}");
        }
        assert!(check("").is_err());
        assert!(check("@ IN A %ip%\n").is_err());
        // Only works if there are two name servers.
        assert!(check("@ IN SOA a. b. (0 1 2 3 4)\n@ IN NS %nameserver2%.\n").is_err());
        assert!(check(&format!("{BASE}{}", "; long\n".repeat(5000))).is_err());
    }
}
