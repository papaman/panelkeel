//! The web disk (WebDAV) on ports 2077 and 2078, and calendars and address
//! books (CalDAV, CardDAV) on 2080. This side speaks the protocols. The broker
//! checks every request again, and chooses the folder.

mod calendars;
mod digest;
mod disk;
mod ical;
mod locks;
mod xml;

use crate::record::Record;
use crate::site;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use digest::{Checked, Nonces};
use futures_util::StreamExt;
use locks::Locks;
use panelkeel_proto::files::Reply as FilesReply;
use panelkeel_proto::files::dav::{Act, Item, Reply, When, Why};
use panelkeel_proto::webdisk::REALM;
use panelkeel_proto::{Auth, DavService, Failure, Op, Outcome, Proof, Reply as AnyReply, Secret, encode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// The XML of a request.
const MAX_BODY: usize = 1 << 20;
/// How long a sender may be silent.
const STILL: Duration = Duration::from_secs(60);
/// Files come in this form, so it holds the most that `ReadAll` gives.
const MOST_ANSWER: u64 = 64 << 20;
/// The same for a stranger's file as in the file manager: it must not run or open anything here.
const FILE_POLICY: &str = "default-src 'none'; sandbox; frame-ancestors 'none'";

pub struct Server {
    pub socket: String,
    pub service: DavService,
    /// Without encryption, no password may cross the network.
    pub encrypted: bool,
    nonces: Nonces,
    locks: Arc<Locks>,
}

impl Server {
    pub fn new(socket: String, service: DavService, encrypted: bool, locks: Arc<Locks>) -> io::Result<Self> {
        Ok(Self { socket, service, encrypted, nonces: Nonces::new()?, locks })
    }
}

/// The two ports of the web disk know each other's locks.
pub fn locks() -> Arc<Locks> {
    Arc::default()
}

/// Why a request ends without what it asked for.
enum Stop {
    Why(Why),
    Status(StatusCode),
    /// A rule of the standards, by its name.
    Rule(StatusCode, &'static str, &'static str),
    NotSignedIn {
        stale: bool,
    },
}

impl From<StatusCode> for Stop {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

type Result<T, E = Stop> = std::result::Result<T, E>;

fn status(why: Why) -> StatusCode {
    match why {
        Why::Missing => StatusCode::NOT_FOUND,
        Why::NoParent => StatusCode::CONFLICT,
        Why::Exists | Why::Changed => StatusCode::PRECONDITION_FAILED,
        Why::Forbidden | Why::ReadOnly => StatusCode::FORBIDDEN,
        Why::IsFolder => StatusCode::METHOD_NOT_ALLOWED,
        Why::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Why::OutOfRange => StatusCode::RANGE_NOT_SATISFIABLE,
        Why::Full => StatusCode::INSUFFICIENT_STORAGE,
        Why::Cut => StatusCode::BAD_REQUEST,
        Why::Failed => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// For whoever opens the address with a browser.
fn plain(status: StatusCode) -> Response {
    let text = match status {
        StatusCode::UNAUTHORIZED => "Sign in to open this.",
        StatusCode::METHOD_NOT_ALLOWED => "Open this address with a program for web disks or calendars.",
        _ => status.canonical_reason().unwrap_or("Failed"),
    };
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{text}\n")).into_response()
}

pub async fn serve(
    State(server): State<Arc<Server>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let record = Record::begin(&format!("{:?}", server.service), &parts, peer.ip());
    let mut response = match answer(&server, &parts, body, peer.ip()).await {
        Ok(response) => response,
        Err(Stop::Why(why)) => plain(status(why)),
        Err(Stop::Status(status)) => plain(status),
        Err(Stop::Rule(status, space, rule)) => xml::broken(status, space, rule),
        Err(Stop::NotSignedIn { stale }) => {
            let mut response = plain(StatusCode::UNAUTHORIZED);
            let ask = match server.encrypted {
                true => format!("Basic realm=\"{REALM}\", charset=\"UTF-8\""),
                false => server.nonces.challenge(stale),
            };
            if let Ok(ask) = HeaderValue::from_str(&ask) {
                response.headers_mut().insert(header::WWW_AUTHENTICATE, ask);
            }
            response
        }
    };
    if response.status() == StatusCode::METHOD_NOT_ALLOWED {
        let all = HeaderValue::from_static(methods(server.service));
        response.headers_mut().insert(header::ALLOW, all);
    }
    site::finish(&mut response, record);
    response
}

fn methods(service: DavService) -> &'static str {
    match service {
        DavService::Disk => "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK",
        DavService::Calendars => {
            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MKCALENDAR, REPORT, COPY, MOVE"
        }
    }
}

async fn answer(server: &Arc<Server>, parts: &Parts, body: Body, ip: IpAddr) -> Result<Response> {
    // Clients ask this first, some without a name and password.
    if parts.method.as_str() == "OPTIONS" {
        let classes = match server.service {
            DavService::Disk => "1, 2",
            DavService::Calendars => "1, 3, extended-mkcol, calendar-access, addressbook",
        };
        // Without the last one, some clients of the web disk open it only for reading.
        let headers = [("dav", classes), ("allow", methods(server.service)), ("ms-author-via", "DAV")];
        return Ok((StatusCode::OK, headers).into_response());
    }
    let visit = Visit { path: decode(parts.uri.path())?, auth: server.who(parts, ip)?, server, parts };
    match server.service {
        DavService::Disk => disk::answer(&visit, body).await,
        DavService::Calendars => calendars::answer(&visit, body).await,
    }
}

impl Server {
    /// What the client says about itself. The broker decides whether it is true.
    fn who(&self, parts: &Parts, ip: IpAddr) -> Result<Auth> {
        let sent = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let none = Stop::NotSignedIn { stale: false };
        let Some((scheme, rest)) = sent.and_then(|s| s.split_once(' ')) else { return Err(none) };
        let service = self.service;
        if scheme.eq_ignore_ascii_case("basic") && self.encrypted {
            let decoded = base64::engine::general_purpose::STANDARD.decode(rest.trim()).ok();
            let text = decoded.and_then(|d| String::from_utf8(d).ok()).ok_or(none)?;
            let (user, password) = text.split_once(':').ok_or(Stop::NotSignedIn { stale: false })?;
            let proof = Proof::Password(Secret(password.to_owned()));
            return Ok(Auth::Dav { user: user.trim().to_ascii_lowercase(), proof, service, ip });
        }
        if scheme.eq_ignore_ascii_case("digest") && service == DavService::Disk {
            return match self.nonces.check(rest, &parts.method, &parts.uri, &parts.headers) {
                Checked::Good(a) => {
                    let proof = Proof::Digest { question: a.question, answer: a.response };
                    // The name is a part of the digest, so it must be written in small letters.
                    Ok(Auth::Dav { user: a.user, proof, service, ip })
                }
                Checked::Stale => Err(Stop::NotSignedIn { stale: true }),
                Checked::Bad => Err(none),
            };
        }
        Err(none)
    }
}

/// The names in an address, joined with slashes, without one in front or at the end.
fn decode(path: &str) -> Result<String> {
    let mut all = vec![];
    for part in path.split('/').filter(|p| !p.is_empty()) {
        let name = percent_decode_str(part).decode_utf8().map_err(|_| StatusCode::BAD_REQUEST)?;
        // The second would be another folder than the one that the client means.
        if name == "." || name == ".." || name.contains('/') || name.chars().any(char::is_control) {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        all.push(name.into_owned());
    }
    Ok(all.join("/"))
}

/// What needs no code in an address. The others are shorter to read this way.
const CODED: &AsciiSet =
    &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~').remove(b'/').remove(b'@');

fn encode_path(path: &str) -> String {
    format!("/{}", utf8_percent_encode(path, CODED))
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim)
}

/// The versions in `If-Match` and `If-None-Match`.
fn versions(headers: &HeaderMap, name: header::HeaderName) -> Option<Vec<String>> {
    let mut all = headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).peekable();
    all.peek()?;
    let clean = |v: &str| v.trim().trim_start_matches("W/").trim_matches('"').to_owned();
    // Our versions have no comma.
    Some(all.flat_map(|v| v.split(',')).map(clean).filter(|v| !v.is_empty()).collect())
}

fn when(headers: &HeaderMap) -> When {
    When { is: versions(headers, header::IF_MATCH), is_not: versions(headers, header::IF_NONE_MATCH) }
}

fn etag(version: &str) -> String {
    format!("\"{version}\"")
}

fn date(time: i64) -> String {
    let time = UNIX_EPOCH + Duration::from_secs(u64::try_from(time).unwrap_or(0));
    // The crate knows no years with five digits.
    std::panic::catch_unwind(|| httpdate::fmt_http_date(time)).unwrap_or_default()
}

/// 0 or 1. The whole tree at once would be too much work for one request.
fn depth(headers: &HeaderMap) -> Result<bool> {
    match text(headers, "depth") {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        None => Err(Stop::Rule(StatusCode::FORBIDDEN, xml::DAV, "propfind-finite-depth")),
        Some(d) if d.eq_ignore_ascii_case("infinity") => {
            Err(Stop::Rule(StatusCode::FORBIDDEN, xml::DAV, "propfind-finite-depth"))
        }
        Some(_) => Err(StatusCode::BAD_REQUEST.into()),
    }
}

async fn small_body(body: Body) -> Result<String> {
    let bytes = timeout(STILL, to_bytes(body, MAX_BODY)).await.map_err(|_| StatusCode::REQUEST_TIMEOUT)?;
    let bytes = bytes.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    String::from_utf8(bytes.into()).map_err(|_| StatusCode::BAD_REQUEST.into())
}

/// One request of somebody who says who they are.
struct Visit<'a> {
    server: &'a Arc<Server>,
    parts: &'a Parts,
    auth: Auth,
    path: String,
}

fn broken(e: impl std::fmt::Display) -> Stop {
    panelkeel_log::error!("work on a web disk or calendar broke off: {e}");
    StatusCode::SERVICE_UNAVAILABLE.into()
}

async fn outcome(from: &mut (impl AsyncBufReadExt + Unpin)) -> Result<AnyReply> {
    let mut line = Vec::new();
    from.take(MOST_ANSWER).read_until(b'\n', &mut line).await.map_err(broken)?;
    match serde_json::from_slice::<Outcome>(&line).map_err(broken)? {
        Ok(reply) => Ok(reply),
        Err(Failure::AccessDenied | Failure::MissingPrivilege(_)) => Err(Stop::NotSignedIn { stale: false }),
        // Such as too much work at once.
        Err(Failure::Rejected(why)) => {
            panelkeel_log::warn!("work on a web disk or calendar was refused: {why}");
            Err(StatusCode::SERVICE_UNAVAILABLE.into())
        }
    }
}

fn files(reply: AnyReply) -> Result<Reply> {
    match reply {
        AnyReply::Files(FilesReply::Dav(Reply::Refused(why))) => Err(Stop::Why(why)),
        AnyReply::Files(FilesReply::Dav(reply)) => Ok(reply),
        _ => Err(broken("an unexpected answer")),
    }
}

impl Visit<'_> {
    fn headers(&self) -> &HeaderMap {
        &self.parts.headers
    }

    /// The name that was used, for what this side keeps.
    fn login(&self) -> &str {
        match &self.auth {
            Auth::Dav { user, .. } => user,
            _ => "",
        }
    }

    async fn send(&self, op: Op) -> Result<(BufReader<UnixStream>, AnyReply)> {
        let request = panelkeel_proto::Request { auth: self.auth.clone(), op };
        let request = encode(&request).map_err(broken)?;
        let mut stream = BufReader::new(UnixStream::connect(&self.server.socket).await.map_err(broken)?);
        stream.write_all(&request).await.map_err(broken)?;
        let first = outcome(&mut stream).await?;
        Ok((stream, first))
    }

    async fn ask(&self, of: Option<&str>, act: Act) -> Result<Reply> {
        files(self.send(Op::Dav { of: of.map(Into::into), act }).await?.1)
    }

    async fn look(&self, of: Option<&str>, path: &str, children: bool) -> Result<Vec<Item>> {
        match self.ask(of, Act::Look { path: path.into(), children }).await? {
            Reply::Items(items) if !items.is_empty() => Ok(items),
            _ => Err(broken("an unexpected answer")),
        }
    }

    /// Whether something is there. The answer also proves that the client is who it says.
    async fn find(&self, of: Option<&str>, path: &str) -> Result<Option<Item>> {
        match self.look(of, path, false).await {
            Ok(mut items) => Ok(Some(items.remove(0))),
            Err(Stop::Why(Why::Missing)) => Ok(None),
            Err(stop) => Err(stop),
        }
    }

    /// Where COPY and MOVE go. Only on this server.
    fn destination(&self) -> Result<String> {
        let to = text(self.headers(), "destination").ok_or(StatusCode::BAD_REQUEST)?;
        self.local(to)
    }

    fn local(&self, address: &str) -> Result<String> {
        let path = match address.split_once("://") {
            None => address,
            Some((_, rest)) => {
                let (host, _) = rest.split_once('/').unwrap_or((rest, ""));
                let here = text(self.headers(), "host").or(self.parts.uri.authority().map(|a| a.as_str()));
                if !here.is_some_and(|h| h.eq_ignore_ascii_case(host)) {
                    return Err(StatusCode::BAD_GATEWAY.into());
                }
                &rest[host.len()..]
            }
        };
        decode(path.split(['?', '#']).next().unwrap_or_default())
    }

    /// A header with T or F.
    fn overwrite(&self) -> bool {
        text(self.headers(), "overwrite").is_none_or(|o| !o.eq_ignore_ascii_case("f"))
    }

    /// Sends a file, or only what is known about it.
    async fn get(&self, of: Option<&str>, path: &str, kind: Option<&'static str>) -> Result<Response> {
        let when = when(self.headers());
        let fits = |item: &Item| {
            let is = |all: &Vec<String>| all.iter().any(|v| v == "*" || *v == item.version);
            if when.is.as_ref().is_some_and(|w| !is(w)) {
                Err(Stop::Status(StatusCode::PRECONDITION_FAILED))
            } else {
                Ok(!when.is_not.as_ref().is_some_and(is))
            }
        };
        let (mut response, item) = if self.parts.method == "HEAD" {
            let item = self.find(of, path).await?.ok_or(Stop::Why(Why::Missing))?;
            if item.entry.kind != panelkeel_proto::files::Kind::File {
                return Err(Stop::Why(Why::IsFolder));
            }
            // A body of the right length that nobody sends: it sets the header.
            let mut response = Response::new(Body::empty());
            response.headers_mut().insert(header::CONTENT_LENGTH, item.entry.size.into());
            if !fits(&item)? {
                *response.status_mut() = StatusCode::NOT_MODIFIED;
            }
            (response, item)
        } else {
            // With `If-Range` the whole file is always right.
            let part = text(self.headers(), "range").filter(|_| !self.headers().contains_key(header::IF_RANGE));
            let part = part.and_then(range);
            let (from, to) = part.unwrap_or((0, None));
            let act = Act::Send { path: path.into(), from, to };
            let (stream, first) = self.send(Op::Dav { of: of.map(Into::into), act }).await?;
            let Reply::Sending { item, from, length } = files(first)? else {
                return Err(broken("an unexpected answer"));
            };
            if fits(&item)? {
                let stream = tokio_util::io::ReaderStream::with_capacity(stream.take(length), 64 * 1024);
                let mut response = Response::new(Body::from_stream(stream));
                response.headers_mut().insert(header::CONTENT_LENGTH, length.into());
                if part.is_some() && length > 0 {
                    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let text = format!("bytes {from}-{}/{}", from + length - 1, item.entry.size);
                    response.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&text).map_err(broken)?);
                }
                (response, *item)
            } else {
                (StatusCode::NOT_MODIFIED.into_response(), *item)
            }
        };
        let headers = response.headers_mut();
        let kind = kind.unwrap_or(&item.entry.mime);
        for (name, value) in [
            (header::CONTENT_TYPE, kind),
            (header::ETAG, &etag(&item.version)),
            (header::LAST_MODIFIED, &date(item.entry.mtime)),
            (header::ACCEPT_RANGES, "bytes"),
            (header::CONTENT_SECURITY_POLICY, FILE_POLICY),
            (header::CACHE_CONTROL, "private, no-cache"),
        ] {
            headers.insert(name, HeaderValue::from_str(value).map_err(broken)?);
        }
        Ok(response)
    }

    /// Stores the body. `begins` is what a calendar or a contact must start with.
    async fn put(&self, of: Option<&str>, path: &str, body: Body, begins: Option<&'static str>) -> Result<Response> {
        // A part of a file would otherwise take the place of the whole one.
        if self.headers().contains_key(header::CONTENT_RANGE) {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let size = text(self.headers(), "content-length").and_then(|n| n.parse().ok());
        self.store(of, path, when(self.headers()), size, body, begins).await
    }

    async fn store(
        &self,
        of: Option<&str>,
        path: &str,
        when: When,
        size: Option<u64>,
        body: Body,
        begins: Option<&'static str>,
    ) -> Result<Response> {
        let mut body = body.into_data_stream();
        let mut next = async || match timeout(STILL, body.next()).await {
            Ok(None) => Ok(None),
            Ok(Some(Ok(piece))) => Ok(Some(piece)),
            _ => Err(Stop::Status(StatusCode::BAD_REQUEST)),
        };
        let mut first = Bytes::new();
        if let Some(begins) = begins {
            let mut start = Vec::new();
            while start.len() < 64 {
                let Some(piece) = next().await? else { break };
                start.extend_from_slice(&piece);
            }
            let text = start.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&start).trim_ascii_start();
            if !text.get(..begins.len()).is_some_and(|t| t.eq_ignore_ascii_case(begins.as_bytes())) {
                let (space, rule) = match begins {
                    ical::VCARD => (xml::CARDDAV, "valid-address-data"),
                    _ => (xml::CALDAV, "valid-calendar-data"),
                };
                return Err(Stop::Rule(StatusCode::FORBIDDEN, space, rule));
            }
            first = start.into();
        }
        let act = Act::Receive { path: path.into(), when, most: None, size };
        let (mut stream, reply) = self.send(Op::Dav { of: of.map(Into::into), act }).await?;
        files(reply)?;
        let mut piece = Some(first);
        while let Some(bytes) = &piece {
            let mut sent = Ok(());
            // An empty piece would be the end.
            if !bytes.is_empty() {
                if size.is_none() {
                    let length = u32::try_from(bytes.len()).map_err(broken)?;
                    sent = stream.write_all(&length.to_be_bytes()).await;
                }
                if sent.is_ok() {
                    sent = stream.write_all(bytes).await;
                }
            }
            if sent.is_err() {
                // The answer says why it does not want more.
                break;
            }
            // Without its end the file is not stored.
            piece = next().await?;
        }
        if piece.is_none() && size.is_none() {
            let _ = stream.write_all(&[0; 4]).await;
        }
        let _ = stream.shutdown().await;
        let Reply::Stored { new, version } = files(outcome(&mut stream).await?)? else {
            return Err(broken("an unexpected answer"));
        };
        let status = if new { StatusCode::CREATED } else { StatusCode::NO_CONTENT };
        Ok((status, [(header::ETAG, etag(&version))]).into_response())
    }
}

/// The first and the last byte of `bytes=1-2`. Other forms are not wrong, and get the whole file.
fn range(text: &str) -> Option<(u64, Option<u64>)> {
    let (from, to) = text.strip_prefix("bytes=")?.split_once('-')?;
    let from = from.parse().ok()?;
    let to = if to.is_empty() { None } else { Some(to.parse().ok().filter(|to| *to >= from)?) };
    Some((from, to))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_mean_one_place() {
        let good = |p: &str| decode(p).ok();
        assert_eq!(good("//a%20b/%CE%B1/").as_deref(), Some("a b/α"));
        assert_eq!(good("/").as_deref(), Some(""));
        for bad in ["/a/../b", "/%2e%2e/b", "/a%2Fb", "/a%00", "/%ff", "/a%0Ab", "/./a"] {
            assert_eq!(good(bad), None, "{bad}");
        }
        assert_eq!(encode_path("a b/α&~x@y.z"), "/a%20b/%CE%B1%26~x@y.z");
        assert_eq!(decode(&encode_path("100% #?<>")).ok().as_deref(), Some("100% #?<>"));
    }

    #[test]
    fn headers_are_read() {
        assert_eq!(range("bytes=2-5"), Some((2, Some(5))));
        assert_eq!(range("bytes=2-"), Some((2, None)));
        for other in ["bytes=-5", "bytes=5-2", "bytes=1-2,4-5", "lines=1-2", "bytes=x-"] {
            assert_eq!(range(other), None, "{other}");
        }
        let mut headers = HeaderMap::new();
        assert_eq!(when(&headers), When::default());
        headers.insert(header::IF_MATCH, HeaderValue::from_static("\"a-1\", W/\"b\""));
        headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert_eq!(when(&headers), When { is: Some(vec!["a-1".into(), "b".into()]), is_not: Some(vec!["*".into()]) });
        assert_eq!(date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(date(i64::MAX), "");
    }
}
