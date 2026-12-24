//! Passes visitors on from the web server's socket to that of a web application.
//!
//! The application opens its socket itself, in the home directory. The web
//! server must not connect there, because the customer could put a link to
//! somebody else's socket in its place. This runs as the customer, who may only
//! reach what is their own. One thread for all connections, because threads
//! count against the account's limit of processes.

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// Visitors at the same time. Each needs two of the process's open files.
const MOST: usize = 1000;
const BUFFER: usize = 32 << 10;
/// For the visitor to take the page that says that nothing runs.
const SORRY_TIME: Duration = Duration::from_secs(2);
const PAGE: &str = "The application of this website is not running at the moment. Please try again later.\n";

/// One direction of a connection.
#[derive(Default)]
struct Way {
    waiting: Vec<u8>,
    /// Nothing more comes.
    ended: bool,
    /// The other side knows that.
    told: bool,
}

struct Visit {
    visitor: UnixStream,
    /// Nothing if the application does not answer.
    app: Option<UnixStream>,
    there: Way,
    back: Way,
    since: Instant,
}

/// A connection to a socket, without waiting for a program that takes none.
pub fn reach(path: &Path) -> io::Result<UnixStream> {
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let socket = socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

fn sorry() -> Vec<u8> {
    format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nRetry-After: 60\r\nConnection: close\r\n\r\n{PAGE}",
        PAGE.len()
    )
    .into_bytes()
}

/// Takes what is there. Returns whether the connection is still good.
fn fill(from: &mut UnixStream, way: &mut Way) -> bool {
    let mut buffer = [0; BUFFER];
    match from.read(&mut buffer) {
        Ok(0) => way.ended = true,
        Ok(n) => way.waiting.extend_from_slice(&buffer[..n]),
        Err(e) if [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted].contains(&e.kind()) => {}
        Err(_) => return false,
    }
    true
}

fn drain(to: &mut UnixStream, way: &mut Way) -> bool {
    if !way.waiting.is_empty() {
        match to.write(&way.waiting) {
            Ok(n) => drop(way.waiting.drain(..n)),
            Err(e) if [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted].contains(&e.kind()) => {}
            Err(_) => return false,
        }
    }
    if way.ended && way.waiting.is_empty() && !way.told {
        way.told = true;
        return to.shutdown(Shutdown::Write).is_ok();
    }
    true
}

impl Visit {
    fn new(visitor: UnixStream, socket: &Path) -> Self {
        let app = reach(socket).ok();
        let mut back = Way::default();
        if app.is_none() {
            back = Way { waiting: sorry(), ended: true, told: false };
        }
        Self { visitor, app, there: Way::default(), back, since: Instant::now() }
    }

    fn wishes(&self) -> (PollFlags, PollFlags) {
        let wish = |read: bool, write: bool| {
            let mut flags = PollFlags::empty();
            flags.set(PollFlags::IN, read);
            flags.set(PollFlags::OUT, write);
            flags
        };
        let open = |w: &Way| !w.ended && w.waiting.len() < BUFFER;
        let ready = |w: &Way| !w.waiting.is_empty();
        (wish(open(&self.there), ready(&self.back)), wish(open(&self.back), ready(&self.there)))
    }

    /// Returns whether it goes on.
    fn go(&mut self, visitor: PollFlags, app: PollFlags) -> bool {
        // Also after the other side has gone, to take what it left behind.
        let readable = |f: PollFlags| f.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
        // It has closed both ways, so nobody is there for an answer.
        if visitor.contains(PollFlags::HUP) {
            return false;
        }
        if readable(visitor) && !self.there.ended && !fill(&mut self.visitor, &mut self.there) {
            return false;
        }
        let Some(program) = &mut self.app else {
            self.there.waiting.clear();
            let good = drain(&mut self.visitor, &mut self.back);
            return good && !(self.there.ended && self.back.told) && self.since.elapsed() < SORRY_TIME;
        };
        if readable(app) && !self.back.ended && !fill(program, &mut self.back) {
            return false;
        }
        // A program may stop listening to the visitor and still answer.
        let _ = drain(program, &mut self.there);
        drain(&mut self.visitor, &mut self.back) && !self.back.told
    }
}

pub fn run(listener: &UnixListener, socket: &Path) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut visits: Vec<Visit> = Vec::new();
    loop {
        let mut all = Vec::with_capacity(visits.len() * 2 + 1);
        // Others wait in the socket's queue.
        let room = visits.len() < MOST;
        all.push(PollFd::new(listener, if room { PollFlags::IN } else { PollFlags::empty() }));
        for v in &visits {
            let (visitor, app) = v.wishes();
            all.push(PollFd::new(&v.visitor, visitor));
            // One that has closed would wake us again and again while the visitor is slow.
            if let Some(a) = v.app.as_ref().filter(|_| !app.is_empty()) {
                all.push(PollFd::new(a, app));
            }
        }
        // The page for visitors of a program that does not run has a time limit.
        match poll(&mut all, Some(&Timespec { tv_sec: 1, tv_nsec: 0 })) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let asked: Vec<bool> = visits.iter().map(|v| v.app.is_some() && !v.wishes().1.is_empty()).collect();
        let mut asked = asked.into_iter();
        let mut found = all.iter().map(PollFd::revents).collect::<Vec<_>>().into_iter();
        drop(all);
        let new = found.next().is_some_and(|f| !f.is_empty());
        visits.retain_mut(|v| {
            let visitor = found.next().unwrap_or(PollFlags::empty());
            let app = asked.next().unwrap_or(false).then(|| found.next()).flatten().unwrap_or(PollFlags::empty());
            v.go(visitor, app)
        });
        if new && let Ok((visitor, _)) = listener.accept() {
            visitor.set_nonblocking(true)?;
            visits.push(Visit::new(visitor, socket));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visitors_reach_the_program_or_a_page() {
        let dir = tempfile::tempdir().unwrap();
        let (front, back) = (dir.path().join("front"), dir.path().join("back"));
        let listener = UnixListener::bind(&front).unwrap();
        let to = back.clone();
        std::thread::spawn(move || run(&listener, &to));
        let visit = |text: &[u8]| {
            let mut s = UnixStream::connect(&front).unwrap();
            s.write_all(text).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut all = Vec::new();
            s.read_to_end(&mut all).unwrap();
            all
        };
        assert!(visit(b"GET / HTTP/1.1\r\n\r\n").starts_with(b"HTTP/1.1 503 "));
        // More than any buffer on the way holds, in both directions.
        let program = UnixListener::bind(&back).unwrap();
        std::thread::spawn(move || {
            for stream in program.incoming() {
                let mut stream = stream.unwrap();
                let mut all = Vec::new();
                stream.read_to_end(&mut all).unwrap();
                all.reverse();
                stream.write_all(&all).unwrap();
            }
        });
        let much: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let mut wanted = much.clone();
        wanted.reverse();
        assert!(visit(&much) == wanted);
        std::thread::scope(|s| {
            for _ in 0..20 {
                s.spawn(|| assert_eq!(visit(b"abc"), b"cba"));
            }
        });
    }
}
