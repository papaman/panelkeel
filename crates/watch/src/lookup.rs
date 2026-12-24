//! Looks up addresses with the name servers of the system's configuration, and
//! text records with the servers of a zone itself: those of others remember
//! old answers.

use panelkeel_proto::watch::{Own, Text};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::{Duration, Instant};

const A: u16 = 1;
const NS: u16 = 2;
const TXT: u16 = 16;
const AAAA: u16 = 28;

/// A name server can need a moment to read a changed zone.
const WAIT_FOR_RECORD: Duration = Duration::from_secs(6);

#[derive(Debug, PartialEq)]
pub enum Data {
    Address(IpAddr),
    Name(String),
    Text(String),
}

/// Whether anybody on the internet could be meant. An account could otherwise
/// look into the server's own network by sending its domain there.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            let special = ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && b & 0xfe == 18);
            !special
        }
        // Global unicast, without documentation and without the ranges that hold an IPv4 address.
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000 && a != 0x2002 && !(a == 0x2001 && (b < 0x200 || b == 0xdb8)) && a != 0x3fff
        }
    }
}

/// Where to connect to for this address, or nothing if that is not allowed.
pub fn reachable(ip: IpAddr, own: &[Own]) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    match own.iter().find(|o| o.public == ip) {
        Some(o) => Some(o.local),
        None => is_public(ip).then_some(ip),
    }
}

/// The name servers of the system, which the administrator chose.
pub fn system_servers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    text.lines().filter_map(|l| l.strip_prefix("nameserver")?.trim().parse().ok()).take(3).collect()
}

/// The addresses of a name. IPv4 first, because more servers can reach it.
pub fn addresses(name: &str, servers: &[IpAddr]) -> io::Result<Vec<IpAddr>> {
    let mut all = ask_any(servers, name, A)?;
    // Many names have none, and many servers cannot use them.
    all.extend(ask_any(servers, name, AAAA).unwrap_or_default());
    Ok(all.into_iter().filter_map(|d| if let Data::Address(ip) = d { Some(ip) } else { None }).collect())
}

fn ask_any(servers: &[IpAddr], name: &str, kind: u16) -> io::Result<Vec<Data>> {
    let mut problem = io::Error::other("this server has no name servers in its configuration");
    for s in servers {
        match ask(*s, name, kind, true) {
            Ok(all) => return Ok(all),
            Err(e) => problem = e,
        }
    }
    Err(problem)
}

/// What the zone's own servers have under the name, and what is wrong if it is not the wanted text.
pub fn text(t: &Text, own: &[Own], servers: &[IpAddr]) -> (Vec<String>, Option<String>) {
    let end = Instant::now() + WAIT_FOR_RECORD;
    // A zone below another one can have no servers of its own.
    let mut zone = t.zone.as_str();
    let names = loop {
        let found = match ask_any(servers, zone, NS) {
            Ok(all) => all,
            Err(e) => return (vec![], Some(format!("The name servers of {zone} could not be looked up: {e}."))),
        };
        let names: Vec<String> =
            found.into_iter().filter_map(|d| if let Data::Name(n) = d { Some(n) } else { None }).collect();
        match zone.split_once('.') {
            Some((_, above)) if names.is_empty() && above.contains('.') => zone = above,
            _ => break names,
        }
    };
    if names.is_empty() {
        return (vec![], Some(format!("The DNS has no name servers for {}.", t.zone)));
    }
    let found = names.iter().take(8).flat_map(|n| addresses(n, servers).unwrap_or_default());
    let asked: BTreeSet<IpAddr> = found.filter_map(|ip| reachable(ip, own)).take(8).collect();
    if asked.is_empty() {
        return (vec![], Some(format!("The name servers of {zone} have no public address.")));
    }
    loop {
        let mut seen = BTreeSet::new();
        let mut problem = None;
        let mut lacking = false;
        for server in &asked {
            match ask(*server, &t.name, TXT, false) {
                Ok(all) => {
                    let texts = all.into_iter().filter_map(|d| if let Data::Text(t) = d { Some(t) } else { None });
                    let texts: Vec<String> = texts.collect();
                    lacking |= !texts.contains(&t.wanted);
                    seen.extend(texts);
                }
                Err(e) => problem = Some(e.to_string()),
            }
            if Instant::now() > end {
                break;
            }
        }
        if seen.contains(&t.wanted) && !(t.everywhere && lacking) {
            return (seen.into_iter().collect(), None);
        }
        if Instant::now() > end {
            let why = problem.filter(|_| seen.is_empty()).map(|p| format!(" ({p})")).unwrap_or_default();
            let some = if seen.contains(&t.wanted) { "Some name servers" } else { "The name servers" };
            let text = format!("{some} of {zone} do not have the test record at {}{why}.", t.name);
            return (seen.into_iter().collect(), Some(text));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// One question to one server. A name that does not exist has no data.
fn ask(server: IpAddr, name: &str, kind: u16, recurse: bool) -> io::Result<Vec<Data>> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(io::Error::other)?;
    let question = question(id, name, kind, recurse)?;
    let from: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((from, 0))?;
    socket.connect((server, 53))?;
    let mut buffer = [0; 4096];
    for _ in 0..2 {
        socket.send(&question)?;
        let end = Instant::now() + Duration::from_millis(1500);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left))?;
            let n = match socket.recv(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    return Err(io::Error::other("a name server does not answer"));
                }
                Err(_) => break,
            };
            let answer = &buffer[..n];
            // Anything else is not the answer to this question, perhaps not from this server.
            if n < question.len()
                || answer[..2] != id
                || answer[2] & 0x80 == 0
                || !same(&answer[12..question.len()], &question[12..])
            {
                continue;
            }
            return match answer[3] & 15 {
                0 => read(answer, kind).ok_or_else(|| io::Error::other("a name server gave a damaged answer")),
                3 => Ok(vec![]),
                _ => Err(io::Error::other("a name server refuses to answer")),
            };
        }
    }
    Err(io::Error::other("a name server does not answer"))
}

/// Servers may answer in capital letters.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn question(id: [u8; 2], name: &str, kind: u16, recurse: bool) -> io::Result<Vec<u8>> {
    let mut all = vec![id[0], id[1], recurse as u8, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if name.len() > 253 {
        return Err(io::Error::other("the name is too long"));
    }
    for part in name.trim_end_matches('.').split('.') {
        if part.is_empty() || part.len() > 63 {
            return Err(io::Error::other("the name is not valid"));
        }
        all.push(part.len() as u8);
        all.extend(part.bytes());
    }
    all.push(0);
    all.extend(kind.to_be_bytes());
    all.extend([0, 1]);
    Ok(all)
}

/// The records of this kind in an answer to one question.
fn read(all: &[u8], kind: u16) -> Option<Vec<Data>> {
    let number = |at: usize| Some(u16::from_be_bytes(all.get(at..at + 2)?.try_into().ok()?));
    let mut at = name_at(all, 12)?.1 + 4;
    let mut found = vec![];
    for _ in 0..number(6)? {
        at = name_at(all, at)?.1;
        let (this, length) = (number(at)?, number(at + 8)? as usize);
        let start = at + 10;
        let data = all.get(start..start + length)?;
        at = start + length;
        if this != kind {
            continue;
        }
        found.push(match kind {
            A => Data::Address(<[u8; 4]>::try_from(data).ok()?.into()),
            AAAA => Data::Address(<[u8; 16]>::try_from(data).ok()?.into()),
            NS => Data::Name(name_at(all, start)?.0),
            _ => {
                let (mut text, mut rest) = (vec![], data);
                while let Some((n, more)) = rest.split_first() {
                    text.extend(more.get(..*n as usize)?);
                    rest = &more[*n as usize..];
                }
                Data::Text(String::from_utf8_lossy(&text).into_owned())
            }
        });
    }
    Some(found)
}

/// A name, and where the message goes on after it.
fn name_at(all: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut parts, mut after) = (vec![], None);
    // Each step is one part or one jump. A damaged message could lead in circles.
    for _ in 0..128 {
        match *all.get(at)? as usize {
            0 => return Some((parts.join("."), after.unwrap_or(at + 1))),
            n if n < 64 => {
                parts.push(String::from_utf8_lossy(all.get(at + 1..at + 1 + n)?).to_ascii_lowercase());
                at += n + 1;
            }
            n if n >= 192 => {
                after.get_or_insert(at + 2);
                at = (n & 63) << 8 | *all.get(at + 1)? as usize;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.19.0.1",
            "192.0.0.8",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2002:7f00:1::1",
            "64:ff9b::7f00:1",
            "2001::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(reachable(bad.parse().unwrap(), &[]), None, "{bad}");
        }
        for good in
            ["8.8.8.8", "100.128.0.1", "172.32.0.1", "2606:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]
        {
            assert!(reachable(good.parse().unwrap(), &[]).is_some(), "{good}");
        }
        let (public, local) = ("203.0.113.9".parse().unwrap(), "10.0.0.5".parse().unwrap());
        assert_eq!(reachable(public, &[Own { public, local }]), Some(local));
        assert_eq!(reachable(local, &[Own { public, local }]), None, "only by its public address");
    }

    #[test]
    fn answers_are_read_and_damaged_ones_are_not() {
        let mut all = question([1, 2], "a.example", NS, true).unwrap();
        (all[2], all[7]) = (0x81, 3);
        let mut add = |kind: u16, data: &[u8]| {
            all.extend([0xc0, 12]);
            all.extend(kind.to_be_bytes());
            all.extend([0, 1, 0, 0, 0, 60]);
            all.extend((data.len() as u16).to_be_bytes());
            all.extend(data);
        };
        add(NS, b"\x02ns\xc0\x0c");
        add(TXT, b"\x03one\x03two");
        add(A, &[192, 0, 2, 1]);
        assert_eq!(read(&all, NS), Some(vec![Data::Name("ns.a.example".into())]));
        assert_eq!(read(&all, TXT), Some(vec![Data::Text("onetwo".into())]));
        assert_eq!(read(&all, A), Some(vec![Data::Address("192.0.2.1".parse().unwrap())]));
        for n in 12..all.len() {
            assert_eq!(read(&all[..n], A), None, "cut at {n}");
        }
        // A name that points at itself.
        let circle = [0; 12].into_iter().chain([0xc0, 12, 0, 0, 0, 0]).collect::<Vec<u8>>();
        assert_eq!(name_at(&circle, 12), None);
    }
}
