//! Port 2096: the webmail program, behind the panel's own sign-in.
//!
//! The program never sees a stranger. Each request needs a session of the
//! broker first, and only then reaches PHP, with a secret that opens this one
//! mailbox. A session that the broker ends is over with the next request.

use crate::fastcgi;
use crate::site::{COOKIE, Site, sign_in_page};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use panelkeel_proto::{
    Failure, Op, Reply,
    session::{self as broker, Webmail, is_security_token},
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

/// A little more than Exim takes, 50 MB, so that the program can say what is wrong.
const MAX_BODY: u64 = 52 * 1024 * 1024;
/// At the same time, for all mailboxes of an account. PHP has 40 workers for everybody.
const REQUESTS_PER_ACCOUNT: usize = 10;

/// What a browser may tell the program. Nothing else gets through.
const PASSED_ON: [HeaderName; 7] = [
    header::ACCEPT,
    header::ACCEPT_LANGUAGE,
    header::USER_AGENT,
    header::IF_MODIFIED_SINCE,
    header::RANGE,
    HeaderName::from_static("x-requested-with"),
    AJAX,
];
const AJAX: HeaderName = HeaderName::from_static("x-roundcube-request");

/// The program needs scripts in its pages. Those can still talk to nobody but this server,
/// except for pictures, which the reader of a message can allow.
const POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; \
    style-src 'self' 'unsafe-inline'; img-src * data: blob:; font-src 'self' data:; media-src 'self' blob:; \
    connect-src 'self'; form-action 'self'; frame-src 'self' blob:; frame-ancestors 'self'; object-src 'none'; \
    base-uri 'self'";

pub struct Program {
    pub socket: String,
    /// The folder with the program's two public files.
    pub root: String,
    pub turns: Turns,
}

/// Who may ask PHP now. A browser asks for many files at once, so the others wait.
#[derive(Default)]
pub struct Turns(Mutex<HashMap<String, Arc<Semaphore>>>);

impl Turns {
    async fn take(&self, account: &str, patience: Duration) -> Option<OwnedSemaphorePermit> {
        let mine = {
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            // Whoever has a turn or waits for one holds a copy.
            all.retain(|_, turns| Arc::strong_count(turns) > 1);
            all.entry(account.into()).or_insert_with(|| Arc::new(Semaphore::new(REQUESTS_PER_ACCOUNT))).clone()
        };
        timeout(patience, mine.acquire_owned()).await.ok()?.ok()
    }
}

/// The security token and the rest of a path that is the program's. All others are the panel's.
pub fn is_for_program(path: &str) -> Option<(&str, &str)> {
    let (token, rest) = path.strip_prefix('/')?.split_once('/')?;
    (is_security_token(token) && script(rest).is_some()).then_some((token, rest))
}

/// The script and what follows it. Anything else does not exist.
fn script(rest: &str) -> Option<(&'static str, &str)> {
    match rest {
        "" | "index.php" => Some(("/index.php", "")),
        _ => {
            let file = rest.strip_prefix("static.php")?;
            // None of the program's files needs an encoded character.
            let plain = file.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b));
            (file.starts_with('/') && plain && !file.contains("..")).then_some(("/static.php", file))
        }
    }
}

/// All cookies but the panel's own: the program has no use for the session itself.
fn cookies(headers: &HeaderMap) -> String {
    let all = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'));
    let others = all.map(str::trim).filter(|c| c.split_once('=').is_some_and(|(name, _)| name != COOKIE));
    others.collect::<Vec<_>>().join("; ")
}

/// Leads to the sign-in page. The program's own scripts expect to be told in their way.
fn over(headers: &HeaderMap) -> Response {
    if !headers.contains_key(AJAX) {
        return sign_in_page();
    }
    let tell = r#"{"action":"refresh","exec":"this.session_error('/login/');"}"#;
    ([(header::CONTENT_TYPE, "application/json; charset=UTF-8")], tell).into_response()
}

pub async fn serve(site: Arc<Site>, program: &Program, parts: Parts, body: Body, ip: IpAddr) -> Response {
    let Some((token, rest)) = is_for_program(parts.uri.path()) else {
        return site.error(StatusCode::NOT_FOUND, "message.missing");
    };
    if parts.method != Method::GET && parts.method != Method::POST {
        return site.error(StatusCode::METHOD_NOT_ALLOWED, "message.method");
    }
    let Some(auth) = site.session(&parts.headers, token, ip) else { return over(&parts.headers) };
    let Some((name, file)) = script(rest) else {
        return site.error(StatusCode::NOT_FOUND, "message.missing");
    };
    let length = parts.headers.get(header::CONTENT_LENGTH).map(|v| v.to_str().ok()?.parse::<u64>().ok());
    let length = match (&parts.method, length) {
        (&Method::GET, _) => None,
        (_, Some(Some(n))) if n <= MAX_BODY => Some(n),
        (_, Some(Some(_))) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        _ => return StatusCode::LENGTH_REQUIRED.into_response(),
    };
    let asked = {
        let site = site.clone();
        tokio::task::spawn_blocking(move || site.call(auth, Op::Session(broker::Op::Webmail))).await
    };
    let mailbox = match asked {
        Ok(Ok(Reply::Session(broker::Reply::Webmail(w)))) => w,
        Ok(Err(Failure::AccessDenied)) => return over(&parts.headers),
        _ => return site.error(StatusCode::SERVICE_UNAVAILABLE, "message.webmail"),
    };
    let Some(turn) = program.turns.take(&mailbox.account, Duration::from_secs(30)).await else {
        return site.error(StatusCode::TOO_MANY_REQUESTS, "message.busy");
    };
    tokio::time::sleep(Duration::from_millis(mailbox.ready_in_ms.min(2000))).await;
    let params = params(program, &parts, &mailbox, (token, name, file), length, ip);
    let body = if length.is_some() { body } else { Body::empty() };
    let answer = match fastcgi::call(&program.socket, &params, body, turn).await {
        Ok(answer) => answer,
        Err(e) => {
            panelkeel_log::error!("webmail: no answer from the program: {e}");
            return site.error(StatusCode::BAD_GATEWAY, "message.webmail");
        }
    };
    let mut response = Response::new(answer.body);
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = response.headers_mut();
    for (name, value) in answer.headers {
        let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) else { continue };
        // How the two sides here talk is not the program's to say.
        if ![header::CONNECTION, header::TRANSFER_ENCODING, header::UPGRADE, header::SERVER].contains(&name) {
            headers.append(name, value);
        }
    }
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    response
}

fn params(
    program: &Program,
    parts: &Parts,
    mailbox: &Webmail,
    (token, name, file): (&str, &str, &str),
    length: Option<u64>,
    ip: IpAddr,
) -> Vec<(String, String)> {
    let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok());
    let host = host.or_else(|| parts.uri.authority().map(|a| a.as_str())).unwrap_or_default();
    let bare = crate::host_name(host).unwrap_or("localhost");
    let host = if bare == "localhost" { bare } else { host };
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let text = |v: &HeaderValue| v.to_str().unwrap_or_default().to_owned();
    let mut out: Vec<(String, String)> = [
        ("GATEWAY_INTERFACE", "CGI/1.1".to_owned()),
        ("SERVER_PROTOCOL", "HTTP/1.1".into()),
        ("SERVER_NAME", bare.into()),
        ("SERVER_PORT", host.rsplit_once(':').map_or("2096", |(_, p)| p).into()),
        ("HTTPS", "on".into()),
        ("REQUEST_METHOD", parts.method.to_string()),
        ("REQUEST_URI", path.into()),
        ("QUERY_STRING", parts.uri.query().unwrap_or_default().into()),
        ("DOCUMENT_ROOT", program.root.clone()),
        ("SCRIPT_NAME", format!("/{token}{name}")),
        ("SCRIPT_FILENAME", format!("{}{name}", program.root)),
        ("REMOTE_ADDR", ip.to_canonical().to_string()),
        ("HTTP_HOST", host.into()),
        ("HTTP_COOKIE", cookies(&parts.headers)),
        ("PANELKEEL_PATH", format!("/{token}/")),
        ("PANELKEEL_LOGIN", mailbox.login.clone()),
        ("PANELKEEL_ADDRESS", mailbox.address.clone()),
        ("PANELKEEL_STORE", mailbox.store.clone()),
        ("PANELKEEL_SECRET", mailbox.secret.0.clone()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into();
    if !file.is_empty() {
        out.push(("PATH_INFO".into(), file.into()));
    }
    if let Some(length) = length {
        out.push(("CONTENT_LENGTH".into(), length.to_string()));
        out.extend(parts.headers.get(header::CONTENT_TYPE).map(|v| ("CONTENT_TYPE".into(), text(v))));
    }
    for name in PASSED_ON {
        if let Some(value) = parts.headers.get(&name) {
            out.push((format!("HTTP_{}", name.as_str().replace('-', "_").to_uppercase()), text(value)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_public_files_are_reached() {
        assert_eq!(is_for_program("/cpsess0123456789/"), Some(("cpsess0123456789", "")));
        for own in [
            "/cpsess0123456789/login/",
            "/cpsess0123456789/home",
            "/cpsess0123456789/execute/Email/list_pops",
            "/cpsess0123456789/static.php/../x.js",
            "/cpsess0123456789",
            "/login/",
            "/",
            "/x/y",
        ] {
            assert_eq!(is_for_program(own), None, "{own}");
        }
        assert_eq!(script(""), Some(("/index.php", "")));
        assert_eq!(script("static.php/skins/elastic/a.min.js"), Some(("/static.php", "/skins/elastic/a.min.js")));
        for bad in
            ["installer.php", "static.php", "static.php/../config/x.js", "static.php/%2e%2e/x.js", "index.php/x", "x"]
        {
            assert_eq!(script(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_program_does_not_see_the_panels_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_str(&format!("a=1; {COOKIE}=secret")).unwrap());
        headers.append(header::COOKIE, HeaderValue::from_static("b=2"));
        assert_eq!(cookies(&headers), "a=1; b=2");
    }

    #[tokio::test]
    async fn an_account_has_a_limited_number_of_turns() {
        let (turns, soon) = (Turns::default(), Duration::from_millis(10));
        let mut mine = vec![];
        for _ in 0..REQUESTS_PER_ACCOUNT {
            mine.push(turns.take("alice", soon).await.unwrap());
        }
        assert!(turns.take("alice", soon).await.is_none());
        assert!(turns.take("bob", soon).await.is_some());
        mine.pop();
        assert!(turns.take("alice", soon).await.is_some());
        mine.clear();
        assert!(turns.take("carol", soon).await.is_some());
        assert_eq!(turns.0.lock().unwrap().len(), 1, "nobody is remembered for long");
    }
}
