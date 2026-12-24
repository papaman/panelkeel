//! The web disk: WebDAV with locks (RFC 4918).

use super::locks::{Change, Condition, LONGEST, Lock, conditions};
use super::xml::{self, DAV, Many, Name, Property, Wanted, property};
use super::{Result, Stop, Visit, date, depth, encode_path, etag, small_body, text, when};
use axum::body::Body;
use axum::http::{HeaderName, StatusCode, header};
use axum::response::{IntoResponse, Response};
use panelkeel_proto::files::Kind;
use panelkeel_proto::files::dav::{Act, Item, Reply, When, Why};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use std::time::{Duration, Instant};

pub async fn answer(visit: &Visit<'_>, body: Body) -> Result<Response> {
    let path = &visit.path;
    match visit.parts.method.as_str() {
        "GET" | "HEAD" => visit.get(None, path, None).await,
        "PROPFIND" => {
            let children = depth(visit.headers())?;
            let wanted = Wanted::read(&small_body(body).await?)?;
            let items = visit.look(None, path, children).await?;
            let mut many = Many::new();
            for (n, item) in items.iter().enumerate() {
                let path = if n == 0 { path.clone() } else { below(path, &item.entry.name) };
                let (usual, rare) = properties(visit, &path, item);
                many.add(&address(&path, item), &wanted, &usual, &rare);
            }
            Ok(many.finish())
        }
        "PROPPATCH" => remember(visit, body).await,
        "PUT" => {
            // Such as the addresses of folders.
            if visit.parts.uri.path().ends_with('/') {
                return Err(StatusCode::METHOD_NOT_ALLOWED.into());
            }
            let old = visit.find(None, path).await?;
            allow(visit, &[Change { path, deep: false, member: old.is_none() }]).await?;
            visit.put(None, path, body, None).await
        }
        "DELETE" => {
            visit.find(None, path).await?.ok_or(Stop::Why(Why::Missing))?;
            allow(visit, &[Change { path, deep: true, member: true }]).await?;
            visit.ask(None, Act::Delete { path: path.clone(), when: when(visit.headers()) }).await?;
            visit.server.locks.gone(visit.login(), path);
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "MKCOL" => {
            if !small_body(body).await?.is_empty() {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into());
            }
            if visit.find(None, path).await?.is_some() {
                return Err(StatusCode::METHOD_NOT_ALLOWED.into());
            }
            allow(visit, &[Change { path, deep: false, member: true }]).await?;
            visit.ask(None, Act::MakeDir { path: path.clone() }).await?;
            Ok(StatusCode::CREATED.into_response())
        }
        "COPY" | "MOVE" => copy(visit).await,
        "LOCK" => lock(visit, &small_body(body).await?).await,
        "UNLOCK" => {
            visit.find(None, path).await?;
            let token = text(visit.headers(), "lock-token").and_then(|t| t.strip_prefix('<')?.strip_suffix('>'));
            let token = token.ok_or(StatusCode::BAD_REQUEST)?;
            if visit.server.locks.remove(visit.login(), path, token) {
                Ok(StatusCode::NO_CONTENT.into_response())
            } else {
                Err(Stop::Rule(StatusCode::CONFLICT, DAV, "lock-token-matches-request-uri"))
            }
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED.into()),
    }
}

fn below(folder: &str, name: &str) -> String {
    if folder.is_empty() { name.to_owned() } else { format!("{folder}/{name}") }
}

/// Folders end with a slash.
fn address(path: &str, item: &Item) -> String {
    let folder = item.entry.kind == Kind::Dir && !path.is_empty();
    format!("{}{}", encode_path(path), if folder { "/" } else { "" })
}

/// Those that everything has, and those that a client must name.
fn properties(visit: &Visit<'_>, path: &str, item: &Item) -> (Vec<Property>, Vec<Property>) {
    let entry = &item.entry;
    let folder = entry.kind == Kind::Dir;
    let mut locks = String::new();
    for lock in visit.server.locks.on(visit.login(), path) {
        locks.push_str(&lock.xml(&encode_path(&lock.path)));
    }
    let lock = |scope: &str| {
        format!("<D:lockentry><D:lockscope><D:{scope}/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>")
    };
    let mut usual = vec![
        property(DAV, "resourcetype", if folder { "<D:collection/>" } else { "" }),
        property(DAV, "displayname", xml::escape(&entry.name)),
        property(DAV, "getlastmodified", date(entry.mtime)),
        property(DAV, "supportedlock", lock("exclusive") + &lock("shared")),
        property(DAV, "lockdiscovery", locks),
    ];
    if !folder {
        usual.push(property(DAV, "getcontentlength", entry.size.to_string()));
        usual.push(property(DAV, "getcontenttype", xml::escape(&entry.mime)));
        usual.push(property(DAV, "getetag", xml::escape(&etag(&item.version))));
    }
    usual.extend(item.properties.iter().filter_map(|(name, inner)| Some((Name::from_key(name)?, inner.clone()))));
    (usual, vec![])
}

async fn remember(visit: &Visit<'_>, body: Body) -> Result<Response> {
    let path = &visit.path;
    let body = small_body(body).await?;
    let (changes, own) = {
        let document = xml::parse(&body)?;
        let root = document.root_element();
        if !xml::is(root, DAV, "propertyupdate") {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let changes = xml::changes(root);
        // What this server says itself. All of the changes happen, or none.
        let own: Vec<_> = changes.iter().filter(|(n, _)| n.space == DAV).map(|(n, _)| n.clone()).collect();
        (changes, own)
    };
    let item = visit.find(None, path).await?.ok_or(Stop::Why(Why::Missing))?;
    allow(visit, &[Change { path, deep: false, member: false }]).await?;
    let names: Vec<_> = changes.iter().map(|(n, _)| n.clone()).filter(|n| !own.contains(n)).collect();
    let mut many = Many::new();
    let address = address(path, &item);
    if !own.is_empty() {
        many.changed(&address, &[(StatusCode::FORBIDDEN, own), (StatusCode::FAILED_DEPENDENCY, names)]);
        return Ok(many.finish());
    }
    let set: BTreeMap<_, _> = changes.into_iter().map(|(n, v)| (n.key(), v.map(|v| v.xml))).collect();
    let status = match visit.ask(None, Act::Remember { path: path.clone(), set }).await {
        Ok(_) => StatusCode::OK,
        Err(Stop::Why(why @ (Why::Full | Why::Forbidden))) => super::status(why),
        Err(stop) => return Err(stop),
    };
    many.changed(&address, &[(status, names)]);
    Ok(many.finish())
}

async fn copy(visit: &Visit<'_>) -> Result<Response> {
    let (from, to) = (visit.path.clone(), visit.destination()?);
    let moves = visit.parts.method == "MOVE";
    let shallow = match text(visit.headers(), "depth") {
        Some("0") if !moves => true,
        None => false,
        Some(d) if d.eq_ignore_ascii_case("infinity") => false,
        Some(_) => return Err(StatusCode::BAD_REQUEST.into()),
    };
    visit.find(None, &from).await?.ok_or(Stop::Why(Why::Missing))?;
    let target = Change { path: &to, deep: true, member: true };
    let source = Change { path: &from, deep: true, member: true };
    let all = [target, source];
    allow(visit, if moves { &all } else { &all[..1] }).await?;
    let overwrite = visit.overwrite();
    let act = match moves {
        true => Act::Move { from: from.clone(), to: to.clone(), overwrite },
        false => Act::Copy { from: from.clone(), to: to.clone(), overwrite, shallow },
    };
    let Reply::Done(replaced) = visit.ask(None, act).await? else { return Err(super::broken("an unexpected answer")) };
    visit.server.locks.gone(visit.login(), &to);
    if moves {
        visit.server.locks.gone(visit.login(), &from);
    }
    Ok(if replaced { StatusCode::NO_CONTENT } else { StatusCode::CREATED }.into_response())
}

/// The tokens that the client names, if what it says about them and about versions is true.
async fn tokens(visit: &Visit<'_>) -> Result<HashSet<String>> {
    let Some(header) = text(visit.headers(), "if") else { return Ok(HashSet::new()) };
    let lists = conditions(header).ok_or(StatusCode::BAD_REQUEST)?;
    let mut named = HashSet::new();
    let mut good = false;
    for list in lists {
        let path = match &list.about {
            // On another server nothing is true, but the lock can still be named.
            Some(address) => visit.local(address).ok(),
            None => Some(visit.path.clone()),
        };
        let locks = path.as_ref().map(|p| visit.server.locks.on(visit.login(), p)).unwrap_or_default();
        let mut all = true;
        for (wanted, condition) in list.all {
            let is = match condition {
                Condition::Token(token) => {
                    let is = locks.iter().any(|l| l.token == token);
                    if wanted {
                        named.insert(token);
                    }
                    is
                }
                Condition::Version(version) => match &path {
                    Some(path) => visit.find(None, path).await?.is_some_and(|i| etag(&i.version) == version),
                    None => false,
                },
            };
            all &= is == wanted;
        }
        good |= all;
    }
    if good { Ok(named) } else { Err(StatusCode::PRECONDITION_FAILED.into()) }
}

/// Call this only for somebody whom the broker knows: the answer tells about locks.
async fn allow(visit: &Visit<'_>, changes: &[Change<'_>]) -> Result<()> {
    let tokens = tokens(visit).await?;
    match changes.iter().all(|c| visit.server.locks.allow(visit.login(), *c, &tokens)) {
        true => Ok(()),
        false => Err(Stop::Rule(StatusCode::LOCKED, DAV, "lock-token-submitted")),
    }
}

/// `Second-600, Infinite`: the first that fits, and never longer than ours.
fn time(visit: &Visit<'_>) -> Duration {
    let wanted = text(visit.headers(), "timeout").unwrap_or_default().split(',');
    let mut wanted = wanted.filter_map(|t| t.trim().strip_prefix("Second-")?.parse::<u64>().ok());
    Duration::from_secs(wanted.next().unwrap_or(LONGEST).clamp(1, LONGEST))
}

async fn lock(visit: &Visit<'_>, body: &str) -> Result<Response> {
    let (path, login) = (&visit.path, visit.login());
    let there = visit.find(None, path).await?;
    let show = |lock: &Lock, status: StatusCode| {
        let mut text = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop xmlns:D=\"DAV:\">");
        let _ = write!(text, "<D:lockdiscovery>{}</D:lockdiscovery></D:prop>", lock.xml(&encode_path(&lock.path)));
        xml::answer(status, text)
    };
    if body.trim().is_empty() {
        let tokens = tokens(visit).await?;
        let lock = visit.server.locks.renew(login, path, &tokens, time(visit));
        return lock.map(|l| show(&l, StatusCode::OK)).ok_or(StatusCode::PRECONDITION_FAILED.into());
    }
    let (shared, owner) = {
        let document = xml::parse(body)?;
        let root = document.root_element();
        let scope = xml::child(root, DAV, "lockscope").ok_or(StatusCode::BAD_REQUEST)?;
        let kind = xml::child(root, DAV, "locktype").and_then(|t| xml::child(t, DAV, "write"));
        if !xml::is(root, DAV, "lockinfo") || kind.is_none() {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let owner = xml::child(root, DAV, "owner").map(xml::inside).unwrap_or_default();
        (xml::child(scope, DAV, "shared").is_some(), owner)
    };
    if owner.len() > 4096 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE.into());
    }
    let deep = match text(visit.headers(), "depth") {
        Some("0") => false,
        None => true,
        Some(d) if d.eq_ignore_ascii_case("infinity") => true,
        Some(_) => return Err(StatusCode::BAD_REQUEST.into()),
    };
    if there.is_some() {
        // Changes nothing, and tells whether this login may write.
        visit.ask(None, Act::Remember { path: path.clone(), set: Default::default() }).await?;
    }
    let tokens = tokens(visit).await?;
    // A lock that is in the way stays there, also for whoever holds it.
    if there.is_none() && !visit.server.locks.allow(login, Change { path, deep: false, member: true }, &tokens) {
        return Err(Stop::Rule(StatusCode::LOCKED, DAV, "lock-token-submitted"));
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(super::broken)?;
    let h: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let token = format!("urn:uuid:{}-{}-4{}-a{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..]);
    let lock = Lock { token, path: path.clone(), deep, shared, owner, until: Instant::now() + time(visit) };
    if !visit.server.locks.add(login, lock.clone()) {
        return Err(Stop::Rule(StatusCode::LOCKED, DAV, "no-conflicting-lock"));
    }
    let status = if there.is_none() {
        // As the standard says: the name is taken by an empty file.
        let when = When { is: None, is_not: Some(vec!["*".into()]) };
        if let Err(stop) = visit.store(None, path, when, Some(0), Body::empty(), None).await {
            visit.server.locks.remove(login, path, &lock.token);
            return Err(stop);
        }
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut response = show(&lock, status);
    let token = format!("<{}>", lock.token).parse().map_err(super::broken)?;
    response.headers_mut().insert(HeaderName::from_static("lock-token"), token);
    response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    Ok(response)
}
