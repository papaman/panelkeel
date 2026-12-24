//! The web tools for databases, on their own port: they are programs of others
//! and show customers' data, so a mistake in one must not reach the panel's pages.
//!
//! The panel gives the browser an address that works once and names one account
//! and one tool. It starts a session here, which holds the panel's session: the
//! broker is asked before every page, so the tool ends when the panel's session does.

use crate::fastcgi;
use crate::record::Record;
use crate::site::{Site, see};
use crate::{assets, host_name, pages};
use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Response},
};
use panelkeel_proto::{Auth, Failure, Op, Reply, db, session::Service};
use std::collections::HashMap;
use std::fmt::Write;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The panel's cookies must stay apart from the tools' own, which are the only ones that reach PHP.
const COOKIE: &str = "__Secure-panelkeel_database";
const TICKET_LIFE: Duration = Duration::from_secs(60);
/// Without a request. The panel's session can end sooner.
const IDLE: Duration = Duration::from_secs(4 * 60 * 60);
/// Open tools for one session of the panel. The oldest makes room.
const MOST: usize = 20;
/// A little more than the largest file that PHP accepts.
const MAX_BODY: u64 = 520 * 1024 * 1024;

const ADMINER: &str = "/var/lib/panelkeel-databases/tools/adminer.php";

#[derive(Clone)]
struct Open {
    account: String,
    tool: db::Tool,
    socket: String,
    /// The panel's session. Every use names the visitor's current address.
    id: String,
    security_token: String,
    service: Service,
    /// The first page: what follows `?`.
    query: String,
    secret: String,
    used: Instant,
}

#[derive(Default)]
struct Kept {
    /// By the secret of the address that works once.
    tickets: HashMap<String, Open>,
    /// By the name in the address.
    sessions: HashMap<String, Open>,
}

#[derive(Default)]
pub struct Tools {
    kept: Mutex<Kept>,
}

pub struct Server {
    pub site: Site,
    pub tools: Arc<Tools>,
    pub port: u16,
}

fn random() -> io::Result<String> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().fold(String::new(), |mut all, b| {
        let _ = write!(all, "{b:02x}");
        all
    }))
}

/// Takes the same time wherever the first difference is.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |all, (x, y)| all | (x ^ y)) == 0
}

fn make_room(all: &mut HashMap<String, Open>, id: &str, life: Duration) {
    all.retain(|_, o| o.used.elapsed() < life);
    while all.values().filter(|o| o.id == id).count() >= MOST {
        let oldest = all.iter().filter(|(_, o)| o.id == id).min_by_key(|(_, o)| o.used).map(|(k, _)| k.clone());
        oldest.and_then(|k| all.remove(&k));
    }
}

fn encode(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// The tool's page for a task of the panel. It checks the name of the database itself.
fn first_page(tool: db::Tool, database: Option<&str>, task: Option<&str>) -> String {
    let name = database.map(encode);
    match (tool, name) {
        (db::Tool::PhpMyAdmin, name) => {
            let (part, name) = match &name {
                Some(n) => ("database", format!("&db={n}")),
                None => ("server", String::new()),
            };
            match task {
                Some(task @ ("import" | "export")) => format!("route=/{part}/{task}{name}"),
                _ if name.is_empty() => "route=/".into(),
                _ => format!("route=/database/structure{name}"),
            }
        }
        (db::Tool::Adminer, name) => {
            let task = match task {
                Some("import") => "&import=",
                Some("export") => "&dump=",
                _ => "",
            };
            format!("db={}&ns=public{task}", name.unwrap_or_default())
        }
    }
}

/// The host in the visitor's address. HTTP/2 puts it in the address itself.
fn host(parts: &Parts) -> Option<String> {
    let named = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok());
    host_name(named.or_else(|| parts.uri.authority().map(axum::http::uri::Authority::as_str))?).map(str::to_owned)
}

impl Tools {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Called on the panel's own ports, for somebody who is signed in there.
    pub fn open(&self, site: &Site, parts: &Parts, auth: Auth, account: String, tool: db::Tool, port: u16) -> Response {
        let query = panelkeel_api::Params::new(
            form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes()).into_owned(),
        );
        let page = first_page(tool, query.text("db"), query.text("page"));
        let Auth::Session { id, security_token, service, ip } = auth else {
            return StatusCode::FORBIDDEN.into_response();
        };
        let auth = Auth::Session { id: id.clone(), security_token: security_token.clone(), service, ip };
        let opened = site.call(auth, Op::Db(db::Op::OpenTool { account: account.clone(), tool }));
        let socket = match opened {
            Ok(Reply::Db(db::Reply::Tool { socket })) => socket,
            Err(Failure::AccessDenied) => return see("/login/".into(), None),
            Err(Failure::Rejected(why)) => {
                return (StatusCode::CONFLICT, Html(pages::refusal(site.service, "message.notool", &why)))
                    .into_response();
            }
            _ => return site.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy"),
        };
        let (Some(host), Ok(ticket)) = (host(parts), random()) else { return StatusCode::BAD_REQUEST.into_response() };
        let (query, used) = (page, Instant::now());
        let open = Open { account, tool, socket, id, security_token, service, query, secret: String::new(), used };
        let mut kept = self.kept();
        make_room(&mut kept.tickets, &open.id, TICKET_LIFE);
        kept.tickets.insert(ticket.clone(), open);
        see(format!("https://{host}:{port}/open?ticket={ticket}"), None)
    }

    /// Starts a session with an address that works once.
    fn start(&self, ticket: &str) -> Option<Response> {
        let mut kept = self.kept();
        let mut open = kept.tickets.remove(ticket).filter(|o| o.used.elapsed() < TICKET_LIFE)?;
        let name = random().ok()?;
        open.secret = random().ok()? + &random().ok()?;
        open.used = Instant::now();
        let folder = match open.tool {
            db::Tool::PhpMyAdmin => "phpmyadmin",
            db::Tool::Adminer => "adminer",
        };
        let to = format!("/{name}/{folder}/index.php?{}", open.query);
        // `Lax`, because the panel's own address counts as another one for the first page.
        let cookie = format!("{COOKIE}={}; Path=/{name}/; Secure; HttpOnly; SameSite=Lax", open.secret);
        make_room(&mut kept.sessions, &open.id, IDLE);
        kept.sessions.insert(name, open);
        Some(see(to, Some(cookie)))
    }

    fn session(&self, name: &str, headers: &HeaderMap) -> Option<Open> {
        let secret = cookies(headers).find(|(n, _)| *n == COOKIE)?.1;
        let mut kept = self.kept();
        let open = kept.sessions.get_mut(name)?;
        if !same(&open.secret, secret) || open.used.elapsed() >= IDLE {
            return None;
        }
        open.used = Instant::now();
        Some(open.clone())
    }
}

fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    let all = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok());
    all.flat_map(|v| v.split(';')).filter_map(|c| c.trim().split_once('='))
}

/// Cookies that a tool may see and set. PHP runs as the customer, so it must
/// never see one of the panel's: an administrator can be the visitor.
fn is_tools_cookie(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && (["goto", "back", "goto_https", "back_https"].contains(&name)
            || ["phpMyAdmin", "pma", "adminer_"].iter().any(|start| name.starts_with(start)))
}

/// A tool's cookie, held to the address of its session. Nothing for any other cookie.
fn own_cookie(sent: &str, session: &str) -> Option<String> {
    let mut parts = sent.split(';').map(str::trim);
    let first = parts.next()?;
    is_tools_cookie(first.split_once('=')?.0).then_some(())?;
    let life = parts.filter(|p| {
        let name = p.split('=').next().unwrap_or_default().to_ascii_lowercase();
        name == "expires" || name == "max-age"
    });
    let life: String = life.map(|p| format!("; {p}")).collect();
    Some(format!("{first}; Path=/{session}/; Secure; HttpOnly; SameSite=Lax{life}"))
}

/// Headers of the visitor that a tool needs, by the name PHP gives them.
const TO_PHP: &[(&str, &str)] = &[
    ("user-agent", "HTTP_USER_AGENT"),
    ("accept", "HTTP_ACCEPT"),
    ("accept-language", "HTTP_ACCEPT_LANGUAGE"),
    ("accept-encoding", "HTTP_ACCEPT_ENCODING"),
    ("x-requested-with", "HTTP_X_REQUESTED_WITH"),
];

const FROM_PHP: &[&str] = &[
    "content-type",
    "content-disposition",
    "content-encoding",
    "content-description",
    "content-security-policy",
    "location",
    "last-modified",
    "expires",
    "pragma",
    "vary",
    "x-xss-protection",
    "x-ob_mode",
];

/// A file of the tool that every visitor may read, or nothing.
fn file(place: &[&str]) -> Option<(PathBuf, &'static str)> {
    let plain = |p: &&str| {
        !p.starts_with('.') && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !p.is_empty()
    };
    if !place.iter().all(plain) || !matches!(place, ["js" | "themes", _, ..] | ["favicon.ico"]) {
        return None;
    }
    let kind = match place.last()?.rsplit_once('.')?.1 {
        "js" => "text/javascript",
        "css" => "text/css",
        "png" => "image/png",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "map" => "application/json",
        _ => return None,
    };
    Some((PathBuf::from(panelkeel_places::here().phpmyadmin).join(place.join("/")), kind))
}

pub async fn serve(
    State(server): State<Arc<Server>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let record = Record::begin("Databases", &parts, peer.ip());
    let mut response = answer(&server, &parts, body, peer.ip()).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    record.end(&mut response);
    response
}

async fn answer(server: &Arc<Server>, parts: &Parts, body: Body, ip: IpAddr) -> Response {
    let error = |status, text| server.site.error(status, text);
    let ended = || error(StatusCode::FORBIDDEN, "message.toolended");
    let post = parts.method == Method::POST;
    if !post && parts.method != Method::GET {
        return error(StatusCode::METHOD_NOT_ALLOWED, "message.method");
    }
    // Pages of a customer on this host name count as “same-site”, so only the tool's own forms pass.
    if post && parts.headers.get("sec-fetch-site").is_some_and(|v| v != "same-origin") {
        return error(StatusCode::FORBIDDEN, "message.elsewhere");
    }
    let path = parts.uri.path();
    let mut place = path.split('/').skip(1);
    let first = place.next().unwrap_or_default();
    let rest: Vec<&str> = place.collect();
    match (first, rest.as_slice()) {
        ("open", []) if !post => {
            let query = parts.uri.query().unwrap_or_default();
            let started = query.strip_prefix("ticket=").and_then(|t| server.tools.start(t));
            return started.unwrap_or_else(|| error(StatusCode::FORBIDDEN, "message.used"));
        }
        ("assets", [version, name @ ..]) if !post => return assets::serve(version, &name.join("/")),
        _ => {}
    }
    let Some(open) = server.tools.session(first, &parts.headers) else { return ended() };
    let script = match (open.tool, rest.as_slice()) {
        (db::Tool::PhpMyAdmin, ["phpmyadmin", "" | "index.php"]) => "index.php",
        (db::Tool::PhpMyAdmin, ["phpmyadmin", "url.php"]) => "url.php",
        // The texts of its scripts.
        (db::Tool::PhpMyAdmin, ["phpmyadmin", "js", "messages.php"]) => "js/messages.php",
        (db::Tool::Adminer, ["adminer", "" | "index.php"]) => ADMINER,
        (db::Tool::PhpMyAdmin, ["phpmyadmin", place @ ..]) if !post => {
            let Some((path, kind)) = file(place) else { return error(StatusCode::NOT_FOUND, "message.missing") };
            let read = tokio::task::spawn_blocking(|| std::fs::read(path)).await;
            let Ok(Ok(content)) = read else { return error(StatusCode::NOT_FOUND, "message.missing") };
            return ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "private, max-age=86400")], content)
                .into_response();
        }
        _ => return error(StatusCode::NOT_FOUND, "message.missing"),
    };
    let auth =
        Auth::Session { id: open.id.clone(), security_token: open.security_token.clone(), service: open.service, ip };
    let op = Op::Db(db::Op::ToolInUse { account: open.account.clone() });
    let asked = server.clone();
    match tokio::task::spawn_blocking(move || asked.site.call(auth, op)).await {
        Ok(Ok(_)) => {}
        Ok(Err(Failure::AccessDenied)) => return ended(),
        Ok(Err(Failure::Rejected(why))) => {
            let page = pages::refusal(server.site.service, "message.notool", &why);
            return (StatusCode::FORBIDDEN, Html(page)).into_response();
        }
        _ => return error(StatusCode::SERVICE_UNAVAILABLE, "message.busy"),
    }
    php(server, parts, body, ip, &open, first, script).await
}

async fn php(
    server: &Server,
    parts: &Parts,
    body: Body,
    ip: IpAddr,
    open: &Open,
    session: &str,
    script: &str,
) -> Response {
    let text = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    let length = text("content-length");
    if parts.method == Method::POST {
        match length.parse::<u64>() {
            // PHP needs to know it beforehand.
            Err(_) => return StatusCode::LENGTH_REQUIRED.into_response(),
            Ok(n) if n > MAX_BODY => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            Ok(_) => {}
        }
    }
    let Some(host) = host(parts) else { return StatusCode::BAD_REQUEST.into_response() };
    let query = parts.uri.query().unwrap_or_default();
    let path = parts.uri.path();
    let address = if query.is_empty() { path.to_owned() } else { format!("{path}?{query}") };
    let own: Vec<String> =
        cookies(&parts.headers).filter(|(n, _)| is_tools_cookie(n)).map(|(n, v)| format!("{n}={v}")).collect();
    let file = if script.starts_with('/') {
        script.to_owned()
    } else {
        format!("{}/{script}", panelkeel_places::here().phpmyadmin)
    };
    let name = if path.ends_with('/') { format!("{path}index.php") } else { path.to_owned() };
    let mut params = vec![
        ("GATEWAY_INTERFACE", "CGI/1.1".to_owned()),
        ("SERVER_SOFTWARE", crate::PRODUCT_NAME.to_owned()),
        ("SERVER_PROTOCOL", "HTTP/1.1".to_owned()),
        ("REQUEST_METHOD", parts.method.to_string()),
        ("REQUEST_URI", address),
        ("QUERY_STRING", query.to_owned()),
        ("SCRIPT_NAME", name),
        ("SCRIPT_FILENAME", file),
        ("REMOTE_ADDR", ip.to_canonical().to_string()),
        ("SERVER_NAME", host.clone()),
        ("SERVER_PORT", server.port.to_string()),
        ("HTTP_HOST", format!("{host}:{}", server.port)),
        ("HTTPS", "on".to_owned()),
        // PHP refuses to run without it when it is built to expect a web server's redirect.
        ("REDIRECT_STATUS", "200".to_owned()),
        ("CONTENT_TYPE", text("content-type")),
        ("CONTENT_LENGTH", length),
        ("HTTP_COOKIE", own.join("; ")),
    ];
    for (from, to) in TO_PHP {
        params.push((to, text(from)));
    }
    params.retain(|(_, value)| !value.is_empty());
    let answer = match fastcgi::call(&open.socket, &params, body, ()).await {
        Ok(answer) => answer,
        Err(e) => {
            panelkeel_log::error!("the database tool of {} does not answer: {e}", open.account);
            return server.site.error(StatusCode::BAD_GATEWAY, "message.busy");
        }
    };
    let mut response = Response::new(answer.body);
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, value) in answer.headers {
        let value = match name.as_str() {
            "set-cookie" => own_cookie(&value, session),
            n if FROM_PHP.contains(&n) => Some(value),
            _ => None,
        };
        if let (Ok(name), Some(Ok(value))) =
            (HeaderName::try_from(name), value.map(|v| HeaderValue::from_bytes(v.as_bytes())))
        {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_tools_cookies_pass() {
        for name in ["phpMyAdmin_https", "pma_lang_https", "adminer_sid", "goto_https"] {
            assert!(is_tools_cookie(name), "{name}");
        }
        for name in [COOKIE, "__Secure-panelkeel_session", "panelkeel_x", "PHPSESSID", "pma\u{e9}", ""] {
            assert!(!is_tools_cookie(name), "{name}");
        }
        assert_eq!(
            own_cookie("pma_lang=en; expires=Thu; path=/; domain=example.com; secure", "n").unwrap(),
            "pma_lang=en; Path=/n/; Secure; HttpOnly; SameSite=Lax; expires=Thu"
        );
        assert_eq!(own_cookie("__Secure-panelkeel_session=x; path=/", "n"), None);
        assert_eq!(own_cookie("pma_lang", "n"), None);
    }

    #[test]
    fn only_files_of_the_screens_are_served() {
        assert!(file(&["js", "dist", "main.js"]).is_some());
        assert!(file(&["favicon.ico"]).is_some());
        for bad in [
            &["js", "messages.php"][..],
            &["js", "..", "x.js"],
            &["js", "%2e%2e", "x.js"],
            &["js", "", "x.js"],
            &["config.inc.js"],
            &["libraries", "x.js"],
            &["js"],
        ] {
            assert!(file(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn names_of_databases_stay_values() {
        assert_eq!(
            first_page(db::Tool::PhpMyAdmin, Some("a&b=c"), Some("import")),
            "route=/database/import&db=a%26b%3Dc"
        );
        assert_eq!(first_page(db::Tool::Adminer, Some("x"), Some("export")), "db=x&ns=public&dump=");
        assert_eq!(first_page(db::Tool::PhpMyAdmin, Some("x"), Some("../y")), "route=/database/structure&db=x");
    }

    #[test]
    fn a_ticket_works_once_and_its_session_needs_the_cookie() {
        let tools = Tools::default();
        let open = |used| Open {
            account: "bob".into(),
            tool: db::Tool::Adminer,
            socket: String::new(),
            id: "bob:x".into(),
            security_token: String::new(),
            service: Service::Customer,
            query: "db=x".into(),
            secret: String::new(),
            used,
        };
        tools.kept().tickets.insert("t".into(), open(Instant::now()));
        tools.kept().tickets.insert("old".into(), open(Instant::now().checked_sub(TICKET_LIFE).unwrap()));
        assert!(tools.start("old").is_none() && tools.start("x").is_none());
        let started = tools.start("t").unwrap();
        assert!(tools.start("t").is_none());
        let name = tools.kept().sessions.keys().next().unwrap().clone();
        let to = started.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(to, format!("/{name}/adminer/index.php?db=x"));
        let sent = started.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
        let with = |c: &str| HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_str(c).unwrap())]);
        assert!(tools.session(&name, &with(&sent)).is_some());
        assert!(tools.session(&name, &with(&format!("{sent}0"))).is_none());
        assert!(tools.session(&name, &with("a=b")).is_none());
        assert!(tools.session("other", &with(&sent)).is_none());
        for _ in 0..MOST + 5 {
            tools.kept().tickets.insert("t".into(), open(Instant::now()));
            tools.start("t").unwrap();
        }
        assert_eq!(tools.kept().sessions.len(), MOST);
    }
}
