//! The way from this server to one address: packets with a short life, and who reports their end.
//!
//! Without any rights: the kernel gives the reports for a program's own packets to that program.

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt};
use panelkeel_proto::watch::Hop;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

const MOST_HOPS: u8 = 30;
/// Ports where nothing listens, so that the last computer says so. The usual ones for this.
const FIRST_PORT: u16 = 33434;
const PATIENCE: Duration = Duration::from_millis(1500);
/// Routers answer only so many at a time, so the silent ones are asked again.
const ROUNDS: usize = 3;
const PORT_UNREACHABLE: [(u8, u8); 2] = [(3, 3), (1, 4)];

struct Probe {
    hop: u8,
    socket: UdpSocket,
    sent: Instant,
}

/// Every station that said something, in order, and whether the last one is the address itself.
pub fn trace(to: IpAddr) -> io::Result<(Vec<Hop>, bool)> {
    let to = to.to_canonical();
    let mut found: Vec<Option<(IpAddr, Duration, bool)>> = vec![None; MOST_HOPS.into()];
    for _ in 0..ROUNDS {
        let end = found.iter().position(|h| h.is_some_and(|h| h.2)).map_or(MOST_HOPS, |i| i as u8);
        let silent: Vec<u8> = (0..end).filter(|h| found[usize::from(*h)].is_none()).collect();
        if silent.is_empty() {
            break;
        }
        let mut probes = silent.into_iter().map(|hop| send(to, hop)).collect::<io::Result<Vec<_>>>()?;
        let until = Instant::now() + PATIENCE;
        while !probes.is_empty() && Instant::now() < until {
            let left = until.saturating_duration_since(Instant::now()).as_millis() as u16;
            let mut waiting: Vec<PollFd> =
                probes.iter().map(|p| PollFd::new(p.socket.as_fd(), PollFlags::empty())).collect();
            poll(&mut waiting, PollTimeout::from(left.max(1)))?;
            let ready: Vec<bool> = waiting.iter().map(|w| w.any().unwrap_or(false)).collect();
            let mut ready = ready.into_iter();
            probes.retain(|p| {
                if !ready.next().unwrap_or(false) {
                    return true;
                }
                let report = report(&p.socket).map(|(from, last)| (from, p.sent.elapsed(), last));
                found[usize::from(p.hop)] = report;
                false
            });
        }
    }
    let last = found.iter().position(|h| h.is_some_and(|h| h.2));
    let end = last.or_else(|| found.iter().rposition(Option::is_some)).map_or(0, |i| i + 1);
    found.truncate(end);
    let hop = |h: Option<(IpAddr, Duration, bool)>| Hop {
        address: h.map(|h| h.0),
        milliseconds: h.map_or(0.0, |h| (h.1.as_secs_f64() * 10_000.0).round() / 10.0),
    };
    Ok((found.into_iter().map(hop).collect(), last.is_some()))
}

fn send(to: IpAddr, hop: u8) -> io::Result<Probe> {
    let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0))?;
    socket.set_nonblocking(true)?;
    if to.is_ipv4() {
        setsockopt(&socket, sockopt::Ipv4RecvErr, &true)?;
        socket.set_ttl(u32::from(hop) + 1)?;
    } else {
        setsockopt(&socket, sockopt::Ipv6RecvErr, &true)?;
        setsockopt(&socket, sockopt::Ipv6Ttl, &(i32::from(hop) + 1))?;
    }
    socket.connect(SocketAddr::new(to, FIRST_PORT + u16::from(hop)))?;
    let sent = Instant::now();
    // A network that is not there says so at once, and that is an answer too.
    let _ = socket.send(b"PanelKeel route");
    Ok(Probe { hop, socket, sent })
}

/// Who reported the end of this packet, and whether it had arrived.
fn report(socket: &UdpSocket) -> Option<(IpAddr, bool)> {
    let mut space = nix::cmsg_space!(nix::libc::sock_extended_err, nix::libc::sockaddr_in6);
    let mut data = [0; 64];
    let mut parts = [io::IoSliceMut::new(&mut data)];
    let flags = MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT;
    let message = recvmsg::<SockaddrStorage>(socket.as_raw_fd(), &mut parts, Some(&mut space), flags).ok()?;
    let last = |e: &nix::libc::sock_extended_err| PORT_UNREACHABLE.contains(&(e.ee_type, e.ee_code));
    message.cmsgs().ok()?.find_map(|c| match c {
        ControlMessageOwned::Ipv4RecvErr(e, Some(from)) if e.ee_origin == nix::libc::SO_EE_ORIGIN_ICMP => {
            Some((Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr)).into(), e.ee_type == 3 && last(&e)))
        }
        ControlMessageOwned::Ipv6RecvErr(e, Some(from)) if e.ee_origin == nix::libc::SO_EE_ORIGIN_ICMP6 => {
            Some((Ipv6Addr::from(from.sin6_addr.s6_addr).into(), e.ee_type == 1 && last(&e)))
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_is_one_step_away() {
        let (hops, reached) = trace(Ipv4Addr::LOCALHOST.into()).unwrap();
        assert!(reached && hops.len() == 1 && hops[0].address == Some(Ipv4Addr::LOCALHOST.into()), "{hops:?}");
    }
}
