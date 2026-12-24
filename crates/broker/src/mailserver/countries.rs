//! Which addresses belong to a country: a tree of bits, in the files of the
//! package geoip-database. Each node is two numbers of three bytes. A number
//! from `COUNTRY` on is a country, and every other one is the next node.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

const COUNTRY: usize = 0xff_ff00;

/// The countries in the order of their numbers in the files. `--` is none:
/// also for "somewhere in Europe" and the like, which are no countries.
const CODES: &str = "\
-- -- -- AD AE AF AG AI AL AM CW AO AQ AR AS AT AU AW AZ BA BB BD BE BF BG BH BI BJ BM BN BO BR BS \
BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CX CY CZ DE DJ DK DM DO DZ EC EE EG EH \
ER ES ET FI FJ FK FM FO FR SX GA GB GD GE GF GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT \
HU ID IE IL IN IO IQ IR IS IT JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU \
LV LY MA MC MD MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR \
NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RU RW SA SB SC SD SE SG SH SI SJ SK SL \
SM SN SO SR ST SV SY SZ TC TD TF TG TH TJ TK TM TN TO TL TR TT TV TW TZ UA UG UM US UY UZ VA VC VE \
VG VI VN VU WF WS YE YT RS ZA ZM ME ZW -- -- -- AX GG IM JE BL MF BQ SS";

/// Documented: addresses of no known country, private ones included.
pub const UNKNOWN: &str = "ZZ";

pub fn known() -> BTreeSet<&'static str> {
    CODES.split(' ').filter(|c| *c != "--").chain([UNKNOWN]).collect()
}

/// The networks of these countries in one of the files.
pub fn networks(file: &[u8], v6: bool, wanted: &BTreeSet<String>) -> io::Result<Vec<IpNet>> {
    let numbers: Vec<bool> =
        CODES.split(' ').map(|c| if c == "--" { UNKNOWN } else { c }).map(|c| wanted.contains(c)).collect();
    let bits = if v6 { 128 } else { 32 };
    let mut found = vec![];
    let mut pending = vec![(0usize, 0u128, 0u8)];
    while let Some((node, address, depth)) = pending.pop() {
        // The first half last, so that it comes out first.
        for half in [1usize, 0] {
            let at = node * 6 + half * 3;
            let broken = || io::Error::other("the list of addresses by country is damaged");
            let number = file.get(at..at + 3).ok_or_else(broken)?;
            let next = usize::from(number[0]) | usize::from(number[1]) << 8 | usize::from(number[2]) << 16;
            let address = address | (half as u128) << (127 - depth);
            if next < COUNTRY {
                if depth + 1 >= bits {
                    return Err(broken());
                }
                pending.push((next, address, depth + 1));
            } else if numbers.get(next - COUNTRY).copied().unwrap_or(false) {
                let net = if v6 {
                    Ipv6Net::new(Ipv6Addr::from_bits(address), depth + 1).map(IpNet::V6)
                } else {
                    Ipv4Net::new(Ipv4Addr::from_bits((address >> 96) as u32), depth + 1).map(IpNet::V4)
                };
                found.push(net.map_err(io::Error::other)?);
            }
        }
    }
    Ok(IpNet::aggregate(&found))
}

/// Lines for Exim's lookup, by the part of an address before the first dot or colon.
pub fn by_first_part(networks: &[IpNet]) -> BTreeMap<String, String> {
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    let mut add =
        |first: String, net: &dyn std::fmt::Display| *all.entry(first).or_default() += &format!("\"{net}\": 1\n");
    for net in networks {
        match net {
            IpNet::V4(net) => {
                let (from, to) = (net.network().octets()[0], net.broadcast().octets()[0]);
                (from..=to).for_each(|n| add(n.to_string(), net));
            }
            // The internet has only these. Among the others are the IPv4 addresses in another form.
            IpNet::V6(net) => {
                let (from, to) = (net.network().segments()[0], net.broadcast().segments()[0]);
                (from.max(0x2000)..=to.min(0x3fff)).for_each(|n| add(format!("{n:x}"), net));
            }
        }
    }
    all
}

/// What a file says about itself, such as a name and a day.
pub fn source(file: &[u8]) -> Option<String> {
    let end = &file[file.len().saturating_sub(400)..];
    let text: Vec<_> = end.split(|b| !(b' '..=b'~').contains(b)).filter(|t| t.len() > 8).collect();
    text.last().map(|t| String::from_utf8_lossy(t).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tree_is_read() {
        let node = |a: usize, b: usize| [a, b].map(|n| [n as u8, (n >> 8) as u8, (n >> 16) as u8]).concat();
        let number = |code: &str| COUNTRY + CODES.split(' ').position(|c| c == code).unwrap();
        // 0/1 is Greece, 128/2 nobody's, 192/2 Cyprus.
        let file = [node(number("GR"), 1), node(COUNTRY, number("CY"))].concat();
        let of = |codes: &[&str]| {
            let wanted = codes.iter().map(|c| c.to_string()).collect();
            networks(&file, false, &wanted).unwrap().iter().map(|n| n.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(of(&["GR"]), ["0.0.0.0/1"]);
        assert_eq!(of(&["CY", "ZZ"]), ["128.0.0.0/1"], "neighbours become one");
        assert_eq!(of(&["DE"]), [""; 0]);
        assert_eq!(networks(&file, true, &["CY".to_owned()].into()).unwrap()[0].to_string(), "c000::/2");
        // A node that leads to itself does not hang.
        assert!(networks(&node(0, 0), false, &["CY".to_owned()].into()).is_err());
        assert!(networks(b"", false, &BTreeSet::new()).is_err());
    }

    #[test]
    fn a_network_is_found_by_its_first_part() {
        let nets = ["2.0.0.0/7", "192.0.2.0/24", "2a02:580::/29", "::ffff:0:0/96", "2001::/16"];
        let all = by_first_part(&nets.map(|n| n.parse().unwrap()));
        assert_eq!(all.keys().collect::<Vec<_>>(), ["192", "2", "2001", "2a02", "3"]);
        assert_eq!(all["3"], "\"2.0.0.0/7\": 1\n");
    }

    #[test]
    fn countries_have_their_place() {
        let all: Vec<_> = CODES.split(' ').collect();
        assert_eq!((all.len(), all[3], all[77], all[225]), (255, "AD", "GB", "US"));
        assert!(known().contains("ZZ") && !known().contains("--"));
    }
}
