//! Questions to the name servers of the system's own configuration.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    A = 1,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Address(IpAddr),
    Server(String),
    Text(String),
}

/// Anything that answers. A name that does not exist has no records.
pub trait Resolver {
    fn records(&self, name: &str, kind: Kind) -> io::Result<Vec<Record>>;
}

/// The name servers, for one piece of work that has to end in time.
pub struct Servers {
    servers: Vec<IpAddr>,
    end: Instant,
}

impl Servers {
    pub fn new(time: Duration) -> io::Result<Self> {
        let text = fs::read_to_string("/etc/resolv.conf")?;
        let servers = text.lines().filter_map(|l| l.strip_prefix("nameserver")?.trim().parse().ok()).take(3).collect();
        Ok(Self { servers, end: Instant::now() + time })
    }
}

impl Resolver for Servers {
    fn records(&self, name: &str, kind: Kind) -> io::Result<Vec<Record>> {
        let mut id = [0; 2];
        fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
        let question = question(id, name, kind)?;
        let mut last = io::Error::other("no name server is configured");
        for server in &self.servers {
            let left = self.end.saturating_duration_since(Instant::now()).min(PATIENCE);
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let answered = over_udp(&question, *server, left).and_then(|a| answers(&question, kind, &a));
            // Too long for one packet.
            let answered = match answered {
                Ok(None) => over_tcp(&question, *server, left).and_then(|a| answers(&question, kind, &a)),
                other => other,
            };
            match answered {
                Ok(found) => return Ok(found.unwrap_or_default()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// The question without its additional record ends here.
const ADDITIONAL: usize = 11;

fn question(id: [u8; 2], name: &str, kind: Kind) -> io::Result<Vec<u8>> {
    let name = name.trim_end_matches('.');
    // Recursion wanted, one question, and one additional record: packets up to 1232 bytes are fine.
    let mut q = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || name.len() > 253 {
            return Err(io::Error::other("this is not a domain name"));
        }
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, kind as u8, 0, 1]);
    q.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    Ok(q)
}

fn over_udp(question: &[u8], server: IpAddr, time: Duration) -> io::Result<Vec<u8>> {
    let from: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((from, 0))?;
    socket.connect((server, 53))?;
    socket.set_read_timeout(Some(time))?;
    socket.send(question)?;
    let mut answer = vec![0; 4096];
    let length = socket.recv(&mut answer)?;
    answer.truncate(length);
    Ok(answer)
}

fn over_tcp(question: &[u8], server: IpAddr, time: Duration) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(server, 53), time)?;
    stream.set_read_timeout(Some(time))?;
    stream.write_all(&[&(question.len() as u16).to_be_bytes()[..], question].concat())?;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer)?;
    Ok(answer)
}

/// Reads a name that can continue elsewhere in the answer. Also says where it ends.
fn name_at(answer: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut end) = (String::new(), None);
    // A name has at most 127 labels. The limit ends circles.
    for _ in 0..200 {
        match usize::from(*answer.get(at)?) {
            0 => return Some((name, end.unwrap_or(at + 1))),
            n if n >= 0xc0 => {
                end = end.or(Some(at + 2));
                at = (n & 0x3f) << 8 | usize::from(*answer.get(at + 1)?);
            }
            n => {
                if !name.is_empty() {
                    name.push('.');
                }
                name += &String::from_utf8_lossy(answer.get(at + 1..at + 1 + n)?).to_ascii_lowercase();
                at += 1 + n;
            }
        }
    }
    None
}

/// The records in an answer to this question, or nothing if it was cut off.
fn answers(question: &[u8], kind: Kind, answer: &[u8]) -> io::Result<Option<Vec<Record>>> {
    let wrong = || io::Error::other("the name server's answer makes no sense");
    let number = |at: usize| Some(usize::from(u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?])));
    let asked = question.get(12..question.len() - ADDITIONAL).ok_or_else(wrong)?;
    let (head, body) = answer.split_at_checked(12).ok_or_else(wrong)?;
    if head[..2] != question[..2] || head[2] & 0x80 == 0 {
        return Err(wrong());
    }
    match head[3] & 15 {
        0 => {}
        // There is no such name.
        3 => return Ok(Some(vec![])),
        code => return Err(io::Error::other(format!("the name server refused with code {code}"))),
    }
    if head[2] & 2 != 0 {
        return Ok(None);
    }
    if !body.get(..asked.len()).is_some_and(|a| a.eq_ignore_ascii_case(asked)) {
        return Err(wrong());
    }
    let mut found = vec![];
    let mut at = 12 + asked.len();
    for _ in 0..number(6).ok_or_else(wrong)? {
        (_, at) = name_at(answer, at).ok_or_else(wrong)?;
        let (this, length) = (number(at).ok_or_else(wrong)?, number(at + 8).ok_or_else(wrong)?);
        let data = answer.get(at + 10..at + 10 + length).ok_or_else(wrong)?;
        // Others are aliases on the way to the name that has the records.
        if this == kind as usize {
            found.push(record(answer, kind, at + 10, data).ok_or_else(wrong)?);
        }
        at += 10 + length;
    }
    Ok(Some(found))
}

fn record(answer: &[u8], kind: Kind, at: usize, mut data: &[u8]) -> Option<Record> {
    Some(match kind {
        Kind::A => Record::Address(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
        Kind::Aaaa => Record::Address(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
        Kind::Mx => Record::Server(name_at(answer, at + 2)?.0),
        Kind::Txt => {
            // One text comes in pieces of up to 255 bytes.
            let mut text = vec![];
            while let Some((n, rest)) = data.split_first() {
                let (piece, rest) = rest.split_at_checked(usize::from(*n))?;
                text.extend(piece);
                data = rest;
            }
            Record::Text(String::from_utf8_lossy(&text).into_owned())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_answer_to_the_question_counts() {
        let q = question([7, 8], "a.example", Kind::Txt).unwrap();
        let mut a = q[..q.len() - ADDITIONAL].to_vec();
        (a[2], a[3], a[7], a[11]) = (0x81, 0x80, 2, 0);
        // An alias, which is skipped, then a text in two pieces.
        a.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
        a.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 9, 0, 7, 2, b'v', b'=', 3, b's', b'p', b'f']);
        assert_eq!(answers(&q, Kind::Txt, &a).unwrap().unwrap(), [Record::Text("v=spf".into())]);
        for length in 0..a.len() {
            assert!(answers(&q, Kind::Txt, &a[..length]).is_err(), "{length}");
        }
        a[2] |= 2;
        assert!(answers(&q, Kind::Txt, &a).unwrap().is_none());
        a[0] = 9;
        assert!(answers(&q, Kind::Txt, &a).is_err());
        assert!(question([0, 0], "a..b", Kind::A).is_err());
    }

    #[test]
    fn names_can_continue_elsewhere_but_not_in_circles() {
        let q = question([7, 8], "a.example", Kind::Mx).unwrap();
        let mut a = q[..q.len() - ADDITIONAL].to_vec();
        (a[2], a[7], a[11]) = (0x81, 1, 0);
        a.extend([0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 9, 0, 7, 0, 10, 2, b'M', b'x', 0xc0, 12]);
        assert_eq!(answers(&q, Kind::Mx, &a).unwrap().unwrap(), [Record::Server("mx.a.example".into())]);
        assert_eq!(name_at(&[0xc0, 0], 0), None);
    }
}
