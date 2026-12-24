//! Fetches a page as a certificate authority does, and says what it saw.

use crate::lookup;
use panelkeel_proto::watch::{Fetched, Own, Page, Step};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// For one page with everything it leads to.
const PATIENCE: Duration = Duration::from_secs(12);
const MOST_READ: usize = 64 * 1024;
const MOST_SHOWN: usize = 1000;
/// What "without a limit" means.
const MOST_REDIRECTS: u32 = 20;

#[derive(Debug, Clone, PartialEq)]
struct Url {
    https: bool,
    host: String,
    path: String,
}

impl Url {
    fn text(&self) -> String {
        format!("{}://{}{}", if self.https { "https" } else { "http" }, self.host, self.path)
    }

    /// Where a link on this page leads.
    fn follow(&self, to: &str) -> Result<Self, String> {
        let to = to.split('#').next().unwrap_or_default().trim();
        if to.is_empty() || !to.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("It leads to an address that is not valid.".into());
        }
        if let Some(rest) = to.strip_prefix("//") {
            return Self::read(&format!("{}://{rest}", if self.https { "https" } else { "http" }));
        }
        if to.starts_with('/') {
            return Ok(Self { path: to.into(), ..self.clone() });
        }
        if to.split(['/', '?']).next().is_some_and(|p| p.contains(':')) {
            return Self::read(to);
        }
        let path = self.path.split('?').next().unwrap_or("/");
        let folder = &path[..=path.rfind('/').unwrap_or(0)];
        Ok(Self { path: format!("{folder}{to}"), ..self.clone() })
    }

    fn read(text: &str) -> Result<Self, String> {
        let (scheme, rest) = text.split_once("://").ok_or("This is not an address of a website.")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return Err("It leads to an address that is not of a website.".into()),
        };
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, path) = rest.split_at(at);
        let host = host.to_ascii_lowercase();
        // Authorities use no others, and other ports could belong to anything.
        let host = host.strip_suffix(if https { ":443" } else { ":80" }).unwrap_or(&host).trim_end_matches('.');
        let good = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_';
        if host.is_empty() || !host.bytes().all(good) {
            return Err("It leads to a host or a port that is not allowed.".into());
        }
        let path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
        Ok(Self { https, host: host.into(), path })
    }
}

/// Authorities accept any certificate here: the domain is about to get its first good one.
#[derive(Debug)]
struct Anything;

impl ServerCertVerifier for Anything {
    fn verify_server_cert(
        &self,
        _: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

pub fn page(page: &Page, agent: &str, redirects: u32, own: &[Own], servers: &[IpAddr]) -> Fetched {
    let end = Instant::now() + PATIENCE;
    let most = if redirects == 0 { MOST_REDIRECTS } else { redirects.min(MOST_REDIRECTS) };
    let mut all = Fetched::default();
    let mut url = match Url::read(&page.url) {
        Ok(url) => url,
        Err(e) => return Fetched { problem: Some(e), ..all },
    };
    loop {
        let (mut step, body) = match one(&url, agent, own, servers, end) {
            Ok(answer) => answer,
            Err(e) => {
                all.problem = Some(format!("{} could not be fetched: {e}.", url.text()));
                return all;
            }
        };
        step.content = String::from_utf8_lossy(&body[..body.len().min(MOST_SHOWN)]).into_owned();
        let status = step.status;
        let to = step.headers.iter().find(|(n, _)| n == "location").map(|(_, v)| v.clone());
        all.steps.push(step);
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            let same = String::from_utf8_lossy(&body).trim() == page.wanted;
            all.problem = match status {
                200..=299 if same => None,
                200..=299 => Some(format!("{} has another content than the test file.", url.text())),
                _ => Some(format!("The web server answered {status} for {}.", url.text())),
            };
            return all;
        }
        let next = to.ok_or("It leads nowhere.".to_owned()).and_then(|to| url.follow(&to));
        match next {
            Err(e) => all.problem = Some(format!("{} redirects. {e}", url.text())),
            Ok(_) if all.steps.len() > most as usize => {
                all.problem = Some(format!("The address of the test file redirects more than {most} times."));
            }
            Ok(next) => {
                url = next;
                continue;
            }
        }
        return all;
    }
}

/// Every read and write ends in time, also with a server that sends one byte a second.
struct Timed(TcpStream, Instant);

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        match self.1.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(io::ErrorKind::TimedOut.into()),
            left => Ok(left),
        }
    }
}

impl Read for Timed {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.left()?))?;
        self.0.read(to)
    }
}

impl Write for Timed {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.left()?))?;
        self.0.write(from)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn describe(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "the web server did not answer in time".into(),
        io::ErrorKind::ConnectionRefused => "nothing answers there".into(),
        _ => e.to_string().chars().filter(|c| !c.is_control()).take(200).collect(),
    }
}

fn one(url: &Url, agent: &str, own: &[Own], servers: &[IpAddr], end: Instant) -> Result<(Step, Vec<u8>), String> {
    let found = match url.host.parse() {
        Ok(ip) => vec![ip],
        Err(_) => lookup::addresses(&url.host, servers).map_err(|e| format!("{} was not found: {e}", url.host))?,
    };
    if found.is_empty() {
        return Err(format!("{} has no address in the DNS", url.host));
    }
    // Checked here and used here: a second look into the DNS could give something else.
    let good: Vec<IpAddr> = found.iter().filter_map(|ip| lookup::reachable(*ip, own)).take(4).collect();
    if good.is_empty() {
        return Err(format!("{} leads to {}, which is not a public address", url.host, found[0]));
    }
    let mut problem = String::new();
    for ip in good {
        let left = end.saturating_duration_since(Instant::now()).min(Duration::from_secs(4));
        if left.is_zero() {
            return Err("the web server did not answer in time".into());
        }
        match TcpStream::connect_timeout(&(ip, if url.https { 443 } else { 80 }).into(), left) {
            Ok(stream) => return talk(url, agent, Timed(stream, end)).map_err(describe),
            Err(e) => problem = describe(e),
        }
    }
    Err(problem)
}

fn talk(url: &Url, agent: &str, stream: Timed) -> io::Result<(Step, Vec<u8>)> {
    let ask = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.host
    );
    if !url.https {
        return exchange(url, &ask, stream);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anything))
        .with_no_client_auth();
    let name = ServerName::try_from(url.host.clone()).map_err(io::Error::other)?;
    let session = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    exchange(url, &ask, StreamOwned::new(session, stream))
}

fn exchange(url: &Url, ask: &str, mut stream: impl Read + Write) -> io::Result<(Step, Vec<u8>)> {
    stream.write_all(ask.as_bytes())?;
    stream.flush()?;
    let mut all = vec![];
    let mut part = [0; 4096];
    while all.len() < MOST_READ {
        match stream.read(&mut part) {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&part[..n]),
            // Some servers end a connection without saying so.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !all.is_empty() => break,
            Err(e) => return Err(e),
        }
        if complete(&all) {
            break;
        }
    }
    read(url, &all).ok_or_else(|| io::Error::other("the answer is not that of a web server"))
}

fn split(all: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = all.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&all[..at], &all[at + 4..]))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn headers(head: &str) -> Vec<(String, String)> {
    let line = |l: &str| l.split_once(':').map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()));
    head.lines().skip(1).filter_map(line).take(100).collect()
}

/// Whether everything is there that the server announced, for one that keeps the connection open.
fn complete(all: &[u8]) -> bool {
    let Some((head, body)) = split(all) else { return false };
    let headers = headers(&String::from_utf8_lossy(head));
    if header(&headers, "transfer-encoding").is_some() {
        return body.ends_with(b"0\r\n\r\n");
    }
    header(&headers, "content-length").and_then(|n| n.parse::<usize>().ok()).is_some_and(|n| body.len() >= n)
}

fn read(url: &Url, all: &[u8]) -> Option<(Step, Vec<u8>)> {
    let (head, body) = split(all)?;
    let head = String::from_utf8_lossy(head);
    let mut first = head.lines().next()?.splitn(3, ' ');
    let protocol = first.next().filter(|p| p.starts_with("HTTP/") && p.len() < 12)?;
    let status = first.next()?.parse().ok()?;
    let reason = first.next().unwrap_or_default();
    let headers = headers(&head);
    let body = match header(&headers, "transfer-encoding") {
        Some(_) => pieces(body),
        None => body.to_vec(),
    };
    let step = Step {
        url: url.text(),
        protocol: protocol.into(),
        status,
        reason: reason.into(),
        headers,
        content: String::new(),
    };
    Some((step, body))
}

/// The content of an answer that comes in pieces, each after its size.
fn pieces(mut from: &[u8]) -> Vec<u8> {
    let mut all = vec![];
    while let Some(at) = from.windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(&from[..at]);
        let Ok(size) = usize::from_str_radix(size.split(';').next().unwrap_or_default().trim(), 16) else { break };
        let rest = &from[at + 2..];
        let piece = &rest[..size.min(rest.len())];
        all.extend_from_slice(piece);
        if size == 0 || rest.len() < size.saturating_add(2) {
            break;
        }
        from = &rest[size + 2..];
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_followed_to_websites_only() {
        let at = Url::read("http://A.example/x/y?z").unwrap();
        let to = |t: &str| at.follow(t).map(|u| u.text());
        assert_eq!(to("/b").unwrap(), "http://a.example/b");
        assert_eq!(to("b").unwrap(), "http://a.example/x/b");
        assert_eq!(to("//b.example").unwrap(), "http://b.example/");
        assert_eq!(to("https://b.example:443/c#d").unwrap(), "https://b.example/c");
        assert_eq!(to("http://b.example?c").unwrap(), "http://b.example/?c");
        for bad in [
            "http://b.example:2086/",
            "http://b.example:443/",
            "file:///etc/passwd",
            "ftp://b.example/",
            "http://u@b.example/",
            "http://[::1]/",
            "/a b",
            "/a\r\nX: y",
            "",
            "javascript:x",
            "http://",
        ] {
            assert!(to(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn answers_are_read() {
        let url = Url::read("http://a.example/").unwrap();
        let get = |t: &str| read(&url, t.as_bytes()).map(|(s, b)| (s.status, s.reason, String::from_utf8(b).unwrap()));
        let ok = |t: &str| Some((200, "OK".to_owned(), t.to_owned()));
        assert_eq!(get("HTTP/1.1 200 OK\r\nA: b\r\n\r\nhello"), ok("hello"));
        assert_eq!(
            get("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x\r\nlo\r\n0\r\n\r\n"),
            ok("hello")
        );
        assert_eq!(get("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhel"), ok("hel"));
        assert_eq!(get("220 mail\r\n\r\n"), None);
        assert_eq!(get("HTTP/1.1 200 OK"), None);
        assert!(complete(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nab"));
        assert!(!complete(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nab"));
    }

    #[test]
    fn a_page_inside_the_network_is_not_fetched() {
        let page = |url: &str| {
            let page = Page { url: url.into(), wanted: String::new() };
            super::page(&page, "test", 1, &[], &[])
        };
        for url in ["http://127.0.0.1/", "http://169.254.169.254/latest", "http://2130706433/"] {
            let answer = page(url);
            assert!(answer.steps.is_empty() && answer.problem.is_some(), "{url}: {answer:?}");
        }
    }
}
