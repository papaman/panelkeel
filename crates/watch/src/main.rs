//! Sees the network for the broker, which has none.
//!
//! systemd starts it for one question from root, on standard input, and it
//! ends after the answer. It runs as a user of its own without any rights, and
//! contacts only ports of this server, the name servers of its configuration,
//! the providers of firewall rules and of sign-ins that an administrator chose,
//! the programs that links lead to, the way to a customer's own computer, and for a domain that is being checked,
//! public web and name servers.

mod rules;

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;
use panelkeel_proto::watch::{Answer, Fetched, Found, MOST_AT_ONCE, Question};
use panelkeel_proto::{Secret, read_message, write_message};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

mod dns;
mod fetch;
mod lookup;
mod route;
mod web;

const PATIENCE: Duration = Duration::from_secs(5);

/// Documented name, port, what to say, and how the answer begins. Without an
/// expected answer, an open port is enough.
const PROBES: &[(&str, u16, &str, &str)] = &[
    ("cpsrvd", 2086, "HEAD / HTTP/1.0\r\n\r\n", "HTTP/"),
    ("exim", 25, "QUIT\r\n", "220"),
    ("ftpd", 21, "QUIT\r\n", "220"),
    ("httpd", 80, "HEAD / HTTP/1.0\r\n\r\n", "HTTP/"),
    ("imap", 143, "a LOGOUT\r\n", "* OK"),
    ("pop", 110, "QUIT\r\n", "+OK"),
    ("spamd", 783, "PING SPAMC/1.2\r\n\r\n", "SPAMD/"),
];

fn main() -> anyhow::Result<()> {
    let question: Question = read_message(io::stdin(), 1 << 20)?;
    let answer = match question {
        Question::Addresses => Answer::Addresses(addresses()?),
        Question::Gateways => {
            let routes = match std::fs::read_to_string("/proc/net/ipv6_route") {
                // A kernel without IPv6.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                routes => routes?,
            };
            Answer::Gateways(gateways(&routes))
        }
        Question::Services(names) => Answer::Services(services(&names)),
        Question::Senders(domains) => senders(&domains)?,
        Question::RuleSet { url, rules } => Answer::RuleSet(rules::fetch(&url, rules).map(Box::new)),
        Question::Report { url, report } => Answer::Report(rules::report(&url, &report)),
        Question::Resolvers => Answer::Resolvers(resolvers(&std::fs::read_to_string("/etc/resolv.conf")?)),
        Question::Fetch { pages, agent, redirects, own } => {
            let servers = lookup::system_servers();
            let failed = || Fetched { problem: Some("The check failed.".into()), ..Default::default() };
            Answer::Fetched(together(&pages, |p| fetch::page(p, &agent, redirects, &own, &servers), failed))
        }
        Question::Texts { texts, own } => {
            let servers = lookup::system_servers();
            let failed = || (vec![], Some("The check failed.".into()));
            Answer::Texts(together(&texts, |t| lookup::text(t, &own, &servers), failed))
        }
        Question::Records { name, server_addresses } => Answer::Records(dns::records(&name, &server_addresses)),
        Question::Lookup { names, own } => Answer::Lookup(dns::look_up(&names, &own)),
        Question::Web(ask) => {
            Answer::Web(web::ask(&ask, &lookup::system_servers()).map(|(status, text)| (status, Secret(text))))
        }
        Question::Route(to) => {
            let (hops, reached) = route::trace(to)?;
            Answer::Route(hops, reached)
        }
        Question::Obstacles => {
            let (ipv6, udp) = dns::obstacles();
            Answer::Obstacles { ipv6, udp }
        }
    };
    write_message(io::stdout(), &answer)?;
    Ok(())
}

/// Side by side, because one that hangs costs the whole time.
fn together<T: Sync, A: Send>(all: &[T], ask: impl Fn(&T) -> A + Sync, failed: impl Fn() -> A) -> Vec<A> {
    std::thread::scope(|scope| {
        let ask = &ask;
        let threads: Vec<_> = all.iter().take(MOST_AT_ONCE).map(|one| scope.spawn(move || ask(one))).collect();
        threads.into_iter().map(|t| t.join().unwrap_or_else(|_| failed())).collect()
    })
}

/// The interface that the kernel's list of ways names for every address.
fn outward(routes: &str) -> Option<&str> {
    let lines = routes.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>());
    lines.filter(|f| f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000")).find_map(|f| f.first().copied())
}

/// An address as the kernel writes it: 32 digits without colons.
fn address6(hex: &str) -> Option<Ipv6Addr> {
    (hex.len() == 32).then(|| u128::from_str_radix(hex, 16).ok()).flatten().map(Ipv6Addr::from_bits)
}

/// The next stations of every IPv6 way. Those with a link-local address are in no range.
fn gateways(routes: &str) -> Vec<Ipv6Addr> {
    let next = routes.lines().filter_map(|l| address6(l.split_whitespace().nth(4)?));
    let mut all: Vec<_> = next.filter(|a| !a.is_unspecified() && !a.is_unicast_link_local()).collect();
    all.sort();
    all.dedup();
    all
}

/// The IPv6 addresses that the kernel does not use, because another machine on the network has them.
fn duplicates(list: &str) -> Vec<Ipv6Addr> {
    const DAD_FAILED: u32 = 0x08;
    let one = |line: &str| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let flags = u32::from_str_radix(fields.get(4)?, 16).ok()?;
        address6(fields.first()?).filter(|_| flags & DAD_FAILED != 0)
    };
    list.lines().filter_map(one).collect()
}

fn addresses() -> anyhow::Result<Vec<Found>> {
    let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let way = outward(&routes);
    let duplicates = duplicates(&std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default());
    let mut all = vec![];
    for a in getifaddrs()? {
        let (Some(address), Some(mask)) = (a.address, a.netmask) else { continue };
        let (address, prefix) = if let (Some(ip), Some(mask)) = (address.as_sockaddr_in(), mask.as_sockaddr_in()) {
            (IpAddr::V4(ip.ip()), mask.ip().to_bits().count_ones())
        } else if let (Some(ip), Some(mask)) = (address.as_sockaddr_in6(), mask.as_sockaddr_in6()) {
            (IpAddr::V6(ip.ip()), mask.ip().to_bits().count_ones())
        } else {
            continue;
        };
        let device = a.interface_name.split(':').next();
        all.push(Found {
            address,
            prefix: prefix as u8,
            up: a.flags.contains(InterfaceFlags::IFF_UP) && !duplicates.iter().any(|d| address == *d),
            outward: device == way,
            interface: a.interface_name,
        });
    }
    Ok(all)
}

fn services(names: &[String]) -> Vec<(String, String)> {
    let known: Vec<_> = PROBES.iter().filter(|(name, ..)| names.iter().any(|n| n == name)).collect();
    // Side by side, because a service that hangs costs the whole time.
    std::thread::scope(|scope| {
        let all: Vec<_> = known.iter().map(|probe| (probe.0, scope.spawn(|| ask(probe)))).collect();
        let problem = |r: std::thread::Result<io::Result<()>>| match r {
            Ok(Ok(())) => String::new(),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the check failed".into(),
        };
        all.into_iter().map(|(name, check)| (name.to_owned(), problem(check.join()))).collect()
    })
}

fn ask(&(_, port, say, expected): &(&str, u16, &str, &str)) -> io::Result<()> {
    let place = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let end = Instant::now() + PATIENCE;
    let describe = |e: io::Error| match e.kind() {
        io::ErrorKind::ConnectionRefused => io::Error::other(format!("nothing listens on port {port}")),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            io::Error::other(format!("no answer on port {port} within {} seconds", PATIENCE.as_secs()))
        }
        _ => e,
    };
    let talk = || -> io::Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&place, PATIENCE)?;
        stream.set_write_timeout(Some(PATIENCE))?;
        stream.write_all(say.as_bytes())?;
        let mut heard = vec![];
        while heard.len() < expected.len() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(left))?;
            let mut part = [0; 64];
            match stream.read(&mut part)? {
                0 => break,
                n => heard.extend_from_slice(&part[..n]),
            }
        }
        Ok(heard)
    };
    if talk().map_err(describe)?.starts_with(expected.as_bytes()) {
        return Ok(());
    }
    // Without what it said, which could be anything.
    Err(io::Error::other(format!("an unexpected answer on port {port}")))
}

fn senders(domains: &[String]) -> io::Result<Answer> {
    // Together. This program may run for 30 seconds.
    let dns = panelkeel_spf::dns::Servers::new(Duration::from_secs(16))?;
    Ok(Answer::Senders(domains.iter().map(|d| (d.clone(), panelkeel_spf::networks(d, &dns))).collect()))
}

/// Asks each name server for the servers of the root zone, which every one knows.
fn resolvers(configuration: &str) -> Vec<(String, String)> {
    let servers = configuration.lines().filter_map(|l| l.strip_prefix("nameserver")).map(str::trim);
    let ask = |server: &str| -> io::Result<()> {
        let ip: IpAddr = server.parse().map_err(|_| io::Error::other("this is not an address"))?;
        let from: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind((from, 0))?;
        socket.connect((ip, 53))?;
        // Number 0x504b, recursion wanted, one question: the name servers of ".".
        let question = [0x50, 0x4b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
        let mut answer = [0; 1500];
        for _ in 0..2 {
            socket.send(&question)?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            match socket.recv(&mut answer) {
                // An answer to this question, without an error, that names at least one.
                Ok(n) if n > 12 && answer[..2] == question[..2] && answer[3] & 15 == 0 && answer[6..8] != [0, 0] => {
                    return Ok(());
                }
                Ok(_) => return Err(io::Error::other("it refuses to answer")),
                Err(_) => {}
            }
        }
        Err(io::Error::other("it does not answer"))
    };
    servers.map(|s| (s.to_owned(), ask(s).err().map(|e| e.to_string()).unwrap_or_default())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn the_way_out_is_the_one_for_every_address() {
        let head = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
        let line = |i: &str, to: &str, mask: &str| format!("{i}\t{to}\t0100000A\t0003\t0\t0\t0\t{mask}\t0\t0\t0\n");
        let routes = head.to_owned() + &line("eth1", "0000000A", "00FFFFFF") + &line("eth0", "00000000", "00000000");
        assert_eq!(outward(&routes), Some("eth0"));
        assert_eq!(outward(head), None);
    }

    #[test]
    fn the_kernels_ipv6_lists_are_read() {
        let zero = "0".repeat(32);
        let line = |next: &str| format!("{zero} 00 {zero} 00 {next} 00000400 00000001 00000000 00000003     eth0\n");
        let gateway = "20010db8000000000000000000000001";
        let routes = line(&zero) + &line("fe800000000000000000000000000001") + &line(gateway) + &line(gateway);
        assert_eq!(gateways(&routes), ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(gateways("nonsense\n\n"), [] as [Ipv6Addr; 0]);
        let list = format!("{gateway} 02 40 00 80     eth0\n20010db8000000000000000000000002 02 80 00 a8     eth0\n");
        assert_eq!(duplicates(&list), ["2001:db8::2".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn only_the_right_answer_counts() {
        let answering = |text: &'static str| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || listener.accept().unwrap().0.write_all(text.as_bytes()));
            ask(&("x", port, "QUIT\r\n", "220"))
        };
        answering("220 ready\r\n").unwrap();
        assert!(answering("554 no\r\n").unwrap_err().to_string().contains("unexpected"));
        assert!(answering("22").is_err());
        assert!(ask(&("x", 1, "", "")).unwrap_err().to_string().contains("nothing listens"));
    }

    #[test]
    fn this_machine_has_an_address() {
        assert!(addresses().unwrap().iter().any(|a| a.address == Ipv4Addr::LOCALHOST && a.prefix == 8 && a.up));
    }
}
