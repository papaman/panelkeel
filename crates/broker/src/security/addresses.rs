//! Addresses and ranges, in the forms that the documentation lists.

use ipnet::{IpNet, Ipv4Net, Ipv4Subnets, Ipv6Subnets};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// From the first address to the last one, both of the same family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Range {
    first: IpAddr,
    last: IpAddr,
}

impl Range {
    pub fn contains(&self, ip: IpAddr) -> bool {
        // Addresses of the two families also compare, but never lie between two of the other.
        let ip = ip.to_canonical();
        self.first <= ip && ip <= self.last
    }

    pub fn meets(&self, other: &IpNet) -> bool {
        self.first <= other.broadcast() && other.network() <= self.last
    }

    /// The same addresses as networks.
    pub fn nets(&self) -> Vec<IpNet> {
        match (self.first, self.last) {
            (IpAddr::V4(a), IpAddr::V4(b)) => Ipv4Subnets::new(a, b, 0).map(IpNet::V4).collect(),
            (IpAddr::V6(a), IpAddr::V6(b)) => Ipv6Subnets::new(a, b, 0).map(IpNet::V6).collect(),
            _ => Vec::new(),
        }
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last { write!(f, "{}", self.first) } else { write!(f, "{}-{}", self.first, self.last) }
    }
}

impl From<Range> for String {
    fn from(r: Range) -> Self {
        r.to_string()
    }
}

impl TryFrom<String> for Range {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        parse(&text)
    }
}

/// `10.` and `10.5.`: every address that begins like this.
fn beginning(text: &str) -> Option<Range> {
    let parts: Vec<u8> = text.strip_suffix('.')?.split('.').map(number).collect::<Option<_>>()?;
    let fill = |rest: u8| -> Option<Ipv4Addr> {
        let mut all = [rest; 4];
        all.get_mut(..parts.len())?.copy_from_slice(&parts);
        Some(all.into())
    };
    (parts.len() < 4).then_some(())?;
    Some(Range { first: fill(0)?.into(), last: fill(255)?.into() })
}

fn number(text: &str) -> Option<u8> {
    text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse().ok())?
}

pub fn parse(text: &str) -> Result<Range, String> {
    let text = text.trim();
    let wrong = || format!("“{}” is not an IP address or a range of them.", text.escape_debug());
    let ip = |t: &str| t.trim().parse::<IpAddr>().map(|i| i.to_canonical()).ok();
    let range = if let Some(one) = ip(text) {
        Range { first: one, last: one }
    } else if let Some((a, b)) = text.split_once('-') {
        let first = ip(a).ok_or_else(wrong)?;
        let last = match (ip(b), first, number(b.trim())) {
            (Some(last), ..) => last,
            // 10.5.3.3-40 ends at 10.5.3.40.
            (None, IpAddr::V4(v4), Some(end)) => {
                let [a, b, c, _] = v4.octets();
                Ipv4Addr::new(a, b, c, end).into()
            }
            _ => return Err(wrong()),
        };
        Range { first, last }
    } else if text.contains('/') {
        let net = text.parse::<IpNet>().map_err(|_| wrong())?;
        // The same addresses in the shorter form, so that they compare with others.
        let net = match net {
            IpNet::V6(v6) => match (v6.network().to_ipv4_mapped(), v6.prefix_len().checked_sub(96)) {
                (Some(v4), Some(length)) => Ipv4Net::new(v4, length).map(IpNet::V4).map_err(|_| wrong())?,
                _ => net,
            },
            v4 => v4,
        };
        Range { first: net.network(), last: net.broadcast() }
    } else {
        beginning(text).ok_or_else(wrong)?
    };
    if range.first.is_ipv4() != range.last.is_ipv4() || range.first > range.last {
        return Err(wrong());
    }
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_documented_form() {
        for (text, shown) in [
            ("10.5.3.33", "10.5.3.33"),
            (" 10.5.3.3-10.5.3.40 ", "10.5.3.3-10.5.3.40"),
            ("10.5.3.3-40", "10.5.3.3-10.5.3.40"),
            ("10.5.3.3/32", "10.5.3.3"),
            ("10.5.3.9/24", "10.5.3.0-10.5.3.255"),
            ("10.", "10.0.0.0-10.255.255.255"),
            ("10.5.3.", "10.5.3.0-10.5.3.255"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8::/64", "2001:db8::-2001:db8::ffff:ffff:ffff:ffff"),
            ("::ffff:10.1.2.3", "10.1.2.3"),
            ("::ffff:10.1.2.0/120", "10.1.2.0-10.1.2.255"),
            ("0.0.0.0/0", "0.0.0.0-255.255.255.255"),
        ] {
            assert_eq!(parse(text).unwrap().to_string(), shown, "{text}");
        }
        for text in
            ["", ".", "10", "10.1.2.3.", "10.5.3.40-3", "10.0.0.1-::1", "a.example", "10.0.0.0/33", "1.2.3.4-+5"]
        {
            assert!(parse(text).is_err(), "{text}");
        }
        let nets = |t: &str| parse(t).unwrap().nets().iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(nets("203.0.113.96-203.0.113.128"), ["203.0.113.96/27", "203.0.113.128/32"]);
        assert!(parse("10.").unwrap().contains("::ffff:10.9.9.9".parse().unwrap()));
        assert!(!parse("0.0.0.0/0").unwrap().contains("2001:db8::1".parse().unwrap()));
    }
}
