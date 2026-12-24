//! The pages of plugins: which file an address means, who may open it, as
//! whom it runs, and what of its answer reaches the browser.

use super::{apps, has_any, has_feature, may_open};
use crate::{Caller, Failure, Panel, internal, reject, system::System};
use nix::unistd::User as SystemUser;
use panelkeel_proto::plugins::{Answer, Application, Blob, Page, service_name};
use panelkeel_proto::session::Service;
use panelkeel_runner::{Job, User, trusted, trusted_program};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const CUSTOMER_FOLDER: &str = "/usr/local/cpanel/base";
const SERVER_FOLDER: &str = "/usr/local/cpanel/whostmgr/docroot";
/// Documented as a second place for the files of server plugins, and the first for a `php.ini`.
const OTHER_FOLDER: &str = "/usr/local/cpanel/3rdparty";
const PHP: &str = "/usr/bin/php-cgi";
const TIME_LIMIT: Duration = Duration::from_secs(120);
const LONGEST: u64 = 16 << 20;
/// Pages at the same time. Together they must leave the broker and the runner room for everything else.
const PER_USER: usize = 4;
const TOGETHER: usize = 24;

static OPEN: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

struct Turn(String);

impl Turn {
    fn take(user: &str) -> Result<Self, Failure> {
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        if open.values().sum::<usize>() >= TOGETHER || open.get(user).is_some_and(|n| *n >= PER_USER) {
            return reject("Too many pages are open. Try again in a moment.");
        }
        *open.entry(user.into()).or_default() += 1;
        Ok(Self(user.into()))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.0) {
            *n -= 1;
        }
        open.retain(|_, n| *n > 0);
    }
}

/// Who opens a page, and where.
pub(super) struct Visit<'a> {
    pub caller: &'a Caller,
    pub service: Service,
    pub security_token: &'a str,
    pub ip: IpAddr,
}

enum Kind {
    Php,
    Program,
    /// With its content type.
    Static(&'static str),
}

fn kind(file: &Path) -> Option<Kind> {
    let name = file.file_name()?.to_str()?.to_ascii_lowercase();
    Some(match name.rsplit_once('.')?.1 {
        "php" | "livephp" => Kind::Php,
        "cgi" | "pl" | "py" | "rb" | "livecgi" | "livepl" | "livepy" | "liverb" => Kind::Program,
        "html" | "htm" => Kind::Static("text/html; charset=utf-8"),
        "css" => Kind::Static("text/css; charset=utf-8"),
        "js" | "mjs" => Kind::Static("text/javascript; charset=utf-8"),
        "json" | "map" => Kind::Static("application/json"),
        "txt" => Kind::Static("text/plain; charset=utf-8"),
        "svg" => Kind::Static("image/svg+xml"),
        "png" => Kind::Static("image/png"),
        "gif" => Kind::Static("image/gif"),
        "jpg" | "jpeg" => Kind::Static("image/jpeg"),
        "webp" => Kind::Static("image/webp"),
        "ico" => Kind::Static("image/x-icon"),
        "woff" => Kind::Static("font/woff"),
        "woff2" => Kind::Static("font/woff2"),
        "ttf" => Kind::Static("font/ttf"),
        "pdf" => Kind::Static("application/pdf"),
        _ => return None,
    })
}

/// The parts of an address as text. Nothing if one of them could mean another place.
fn parts(path: &str) -> Option<Vec<String>> {
    path.split('/').map(decode).collect()
}

fn decode(part: &str) -> Option<String> {
    let mut bytes = part.bytes();
    let mut out = vec![];
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let mut digit = || bytes.next().and_then(|b| (b as char).to_digit(16));
                (digit()? * 16 + digit()?) as u8
            }
            b => b,
        });
    }
    let text = String::from_utf8(out).ok()?;
    // A name with a dot in front is hidden on purpose, and `..` leads up.
    let good = !text.is_empty() && !text.starts_with('.') && !text.contains(|c: char| c == '/' || c.is_control());
    good.then_some(text)
}

#[derive(Debug, PartialEq)]
enum Found {
    File {
        /// The real one, after links.
        file: PathBuf,
        /// The parts of the address that name the file.
        used: usize,
        /// The page that a folder begins with, if the address names the folder.
        first: Option<&'static str>,
    },
    /// A folder whose address needs a slash at its end, so that links in its page work.
    Folder,
    Nothing,
}

const FIRST_PAGES: [&str; 6] =
    ["index.live.php", "index.php", "index.live.cgi", "index.cgi", "index.live.pl", "index.html"];

/// Follows the address through folders that only root can change.
fn find(folder: &Path, parts: &[String], slash: bool) -> io::Result<Found> {
    let mut at = folder.to_owned();
    for (n, part) in parts.iter().enumerate() {
        at.push(part);
        match trusted(&at) {
            Ok(real) if real.is_file() => return Ok(Found::File { file: real, used: n + 1, first: None }),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Nothing),
            Err(e) => return Err(e),
        }
    }
    for name in FIRST_PAGES {
        match trusted(&at.join(name)) {
            Ok(_) if !slash => return Ok(Found::Folder),
            Ok(file) if file.is_file() => return Ok(Found::File { file, used: parts.len(), first: Some(name) }),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(Found::Nothing)
}

/// The application that this address belongs to. The most exact address counts.
fn application<'a>(apps: &'a [Application], service: Service, address: &str) -> Option<&'a Application> {
    let own = apps.iter().filter(|a| a.services.iter().any(|s| s == service_name(service)));
    let all = own.flat_map(|a| a.urls.iter().map(move |u| (u.trim_end_matches('/'), a)));
    // Documented with and without a slash at the end for a folder.
    let fits = |url: &str| address.strip_prefix(url).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    all.filter(|(url, _)| fits(url)).max_by_key(|(url, _)| url.len()).map(|(_, a)| a)
}

fn problem(status: u16, text: &str) -> Answer {
    Answer {
        status,
        headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
        body: Blob(format!("{text}\n").into_bytes()),
    }
}

impl<S: System> Panel<S> {
    pub(super) fn plugin_page(&self, visit: &Visit, page: Page) -> Result<Answer, Failure> {
        let missing = || Ok(problem(404, "There is nothing at this address."));
        let (path, slash) = match page.path.strip_suffix('/') {
            Some(p) => (p, true),
            None => (page.path.as_str(), false),
        };
        let Some(parts) = parts(path) else { return missing() };
        let customers = visit.service == Service::Customer;
        let folders: &[&str] = match (customers, parts[0].as_str()) {
            (true, "frontend") if parts.len() > 2 => &[CUSTOMER_FOLDER],
            (true, "3rdparty") => &[CUSTOMER_FOLDER],
            (true, _) => return missing(),
            (false, _) => &[SERVER_FOLDER, OTHER_FOLDER],
        };
        let mut found = Found::Nothing;
        for folder in folders {
            found = find(Path::new(folder), &parts, slash).or_else(|e| {
                panelkeel_log::warn!("the page {:?} is closed: {e}", page.path);
                Ok(Found::Nothing)
            })?;
            if found != Found::Nothing {
                break;
            }
        }
        let (file, used, first) = match found {
            Found::File { file, used, first } => (file, used, first),
            Found::Folder => {
                let location = format!("/{}/{}/", visit.security_token, page.path);
                return Ok(Answer { headers: vec![("location".into(), location)], ..problem(303, "") });
            }
            Found::Nothing => return missing(),
        };
        let Some(kind) = kind(&file) else {
            panelkeel_log::warn!("the panel does not know how to show {}", file.display());
            return missing();
        };
        let address = format!("/{}", parts[..used].join("/"));
        let apps = if customers && parts[0] == "frontend" { vec![] } else { apps::all(&self.lock().system) };
        let app = application(&apps, visit.service, &address);
        let allowed = match app {
            Some(a) if customers => has_feature(&self.lock().store.state, visit.caller, &a.features),
            Some(a) => has_any(visit.caller, &a.acls),
            // Documented: a page in the theme's folder needs no registration.
            None if customers && parts[0] == "frontend" => {
                let names = parts[2..used].iter().map(String::as_str).chain(first);
                let file = names.collect::<Vec<_>>().join("/");
                may_open(&self.lock().store.state, visit.caller, &file)
            }
            None if customers => false,
            // Pictures and scripts of a page. The page itself must be registered.
            None => matches!(kind, Kind::Static(_)),
        };
        if !allowed {
            return Ok(match app {
                None if parts[0] == "frontend" => problem(403, "The account does not have the feature of this page."),
                Some(_) => problem(403, "You may not open this page."),
                None => {
                    problem(403, "This page is not registered. The administrator can do that with register_appconfig.")
                }
            });
        }
        if let Kind::Static(kind) = kind {
            return Ok(if page.post || used < parts.len() { missing()? } else { still(&file, kind)? });
        }
        let _turn = Turn::take(&visit.caller.user)?;
        let user = self.runs_as(visit, app)?;
        self.run_page(visit, page, app, user, &file, &parts, used)
    }

    /// Nothing for root, and otherwise the user with its name.
    fn runs_as(&self, visit: &Visit, app: Option<&Application>) -> Result<Option<(User, String)>, Failure> {
        let customers = visit.service == Service::Customer;
        // Documented for the server's plugins: root. Undocumented for customers' plugins: the customer.
        let default = if customers { "$authuser" } else { "root" };
        let name = match app.and_then(|a| a.user.as_deref()).unwrap_or(default) {
            "$authuser" => visit.caller.user.as_str(),
            other => other,
        };
        if name == "root" {
            if customers {
                return reject("A page for customers cannot run as root.");
            }
            return Ok(None);
        }
        let inner = self.lock();
        let user = match inner.account(name) {
            Ok(a) => User { uid: a.uid, gid: inner.system.group_id(name).map_err(internal("look up the user"))? },
            Err(_) => {
                drop(inner);
                match SystemUser::from_name(name) {
                    Ok(Some(u)) => User { uid: u.uid.as_raw(), gid: u.gid.as_raw() },
                    _ => return reject("The user that this page should run as does not exist."),
                }
            }
        };
        Ok(Some((user, name.into())))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_page(
        &self,
        visit: &Visit,
        page: Page,
        app: Option<&Application>,
        user: Option<(User, String)>,
        file: &Path,
        parts: &[String],
        used: usize,
    ) -> Result<Answer, Failure> {
        let (program, args) = if matches!(kind(file), Some(Kind::Php)) {
            // Documented examples read the visitor's name from $_ENV, which needs the E.
            let mut args = vec!["-d".into(), "variables_order=EGPCS".into(), "-d".into(), "display_errors=0".into()];
            if let Some(folder) = app.and_then(|a| a.php_config.as_ref()) {
                let own = trusted(&Path::new(OTHER_FOLDER).join(folder)).map_err(internal("read the php.ini"))?;
                args.extend(["-c".into(), own.display().to_string()]);
            }
            (PathBuf::from(PHP), args)
        } else {
            match trusted_program(file) {
                Ok(program) => (program, vec![]),
                Err(e) => {
                    panelkeel_log::error!("a page cannot run: {e}");
                    return Ok(problem(500, "This page cannot run. The panel's log has the reason."));
                }
            }
        };
        let (user, name) = user.map_or((None, "root".to_owned()), |(u, n)| (Some(u), n));
        let job = Job {
            program,
            args,
            env: environment(visit, &page, &name, file, parts, used),
            folder: file.parent().unwrap_or(Path::new("/")).into(),
            user,
            time_limit: TIME_LIMIT,
            most_output: LONGEST,
        };
        let done = match self.runner.run(&job, &page.body.0) {
            Ok(done) => done,
            Err(e) => {
                panelkeel_log::error!("a page could not be started: {e}");
                return Ok(problem(500, "This page could not be started. The panel's log has the reason."));
            }
        };
        let errors = String::from_utf8_lossy(&done.errors);
        if !errors.trim().is_empty() || done.stopped.is_some() || done.code != Some(0) {
            let errors: String = errors.chars().take(2000).collect();
            let how = format!("code {:?}, stopped {:?}", done.code, done.stopped);
            panelkeel_log::warn!("the page {} ended with {how}: {}", file.display(), errors.escape_debug());
        }
        if done.stopped.is_some() {
            return Ok(problem(504, "This page took too long or was too large."));
        }
        Ok(answer(&done.output).unwrap_or_else(|| {
            panelkeel_log::error!("the page {} gave no valid answer", file.display());
            problem(502, "This page gave no valid answer. The panel's log has the details.")
        }))
    }
}

/// A file that everybody on the server may read. Root would also open others.
fn still(file: &Path, kind: &str) -> Result<Answer, Failure> {
    let read = || {
        let from = fs::File::open(file)?;
        let about = from.metadata()?;
        if about.permissions().mode() & 0o004 == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if about.len() > LONGEST {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let mut all = vec![];
        from.take(LONGEST).read_to_end(&mut all)?;
        Ok(all)
    };
    let body = read().map_err(internal("read the file"))?;
    let headers = [("content-type", kind), ("cache-control", "private, max-age=300")];
    Ok(Answer { status: 200, headers: headers.map(|(k, v)| (k.into(), v.into())).into(), body: Blob(body) })
}

/// What a browser sends that a page may need. Never `Authorization`, and never `Proxy`,
/// which some libraries would take for a setting.
const PASSED: [&str; 14] = [
    "accept",
    "accept-language",
    "content-type",
    "cookie",
    "host",
    "if-modified-since",
    "if-none-match",
    "origin",
    "referer",
    "user-agent",
    "x-csrf-token",
    "x-requested-with",
    "sec-fetch-site",
    "sec-fetch-mode",
];

fn environment(
    visit: &Visit,
    page: &Page,
    name: &str,
    file: &Path,
    parts: &[String],
    used: usize,
) -> BTreeMap<String, String> {
    let token = format!("/{}", visit.security_token);
    let script = format!("{token}/{}", parts[..used].join("/"));
    let rest = &parts[used..];
    let query = if page.query.is_empty() { String::new() } else { format!("?{}", page.query) };
    let host = page.headers.get("host").map(String::as_str).unwrap_or_default();
    let (server, _) =
        host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).unwrap_or((host, ""));
    let port = if visit.service == Service::Customer { "2083" } else { "2087" };
    let folder = if visit.service == Service::Customer { CUSTOMER_FOLDER } else { SERVER_FOLDER };
    let mut env: BTreeMap<String, String> = [
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LANG", "C.UTF-8"),
        ("HOME", &if name == "root" { "/root".into() } else { format!("/home/{name}") }),
        ("USER", name),
        ("LOGNAME", name),
        ("GATEWAY_INTERFACE", "CGI/1.1"),
        ("SERVER_SOFTWARE", "PanelKeel"),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("SERVER_NAME", server),
        ("SERVER_PORT", port),
        ("HTTPS", "on"),
        ("REQUEST_METHOD", if page.post { "POST" } else { "GET" }),
        ("QUERY_STRING", &page.query),
        ("REQUEST_URI", &format!("{token}/{}{query}", page.path)),
        ("SCRIPT_NAME", &script),
        ("SCRIPT_FILENAME", &file.display().to_string()),
        ("DOCUMENT_ROOT", folder),
        ("CONTENT_LENGTH", &page.body.0.len().to_string()),
        ("REMOTE_ADDR", &visit.ip.to_string()),
        // Documented: who is signed in, also where the page runs as somebody else.
        ("REMOTE_USER", &visit.caller.user),
        ("cp_security_token", &token),
        // php-cgi asks for this as a sign that a web server started it.
        ("REDIRECT_STATUS", "200"),
        ("PANELKEEL_HEADER", &page.header),
        ("PANELKEEL_FOOTER", &page.footer),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into();
    if !rest.is_empty() {
        env.insert("PATH_INFO".into(), format!("/{}", rest.join("/")));
    }
    for (name, value) in page.headers.iter().filter(|(n, _)| PASSED.contains(&n.as_str())) {
        let name = name.to_ascii_uppercase().replace('-', "_");
        let name = if name == "CONTENT_TYPE" { name } else { format!("HTTP_{name}") };
        env.insert(name, value.clone());
    }
    // For the panel's commands, where the sockets are not in their usual places.
    for name in ["PANELKEEL_SOCKET", "PANELKEEL_USER_SOCKET"] {
        env.extend(std::env::var(name).ok().map(|v| (name.to_owned(), v)));
    }
    // A text with this byte cannot be in an environment.
    env.retain(|_, v| !v.contains('\0'));
    env
}

/// What a page may set. Others could open the panel to other sites, or change pages that are not its own.
const ALLOWED: [&str; 14] = [
    "cache-control",
    "content-disposition",
    "content-language",
    "content-security-policy",
    "content-type",
    "etag",
    "expires",
    "last-modified",
    "location",
    "pragma",
    "refresh",
    "set-cookie",
    "vary",
    "x-robots-tag",
];

/// The headers and the body, as CGI describes them.
fn answer(output: &[u8]) -> Option<Answer> {
    let mut left = output;
    let (mut status, mut headers) = (None, vec![]);
    loop {
        let end = left.iter().position(|b| *b == b'\n')?;
        let line = std::str::from_utf8(&left[..end]).ok()?.trim_end_matches('\r');
        left = &left[end + 1..];
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim().to_owned());
        if value.contains(char::is_control) {
            return None;
        }
        match name.as_str() {
            "status" => status = Some(value.get(..3)?.parse().ok().filter(|s| (200..600).contains(s))?),
            "set-cookie" if !own_cookie(&value) => {}
            n if ALLOWED.contains(&n) => headers.push((name, value)),
            _ => {}
        }
    }
    let moved = headers.iter().any(|(n, _)| n == "location");
    if headers.is_empty() && status.is_none() {
        return None;
    }
    Some(Answer { status: status.unwrap_or(if moved { 302 } else { 200 }), headers, body: Blob(left.into()) })
}

/// A page may keep cookies, but not in the panel's name, and not for other hosts.
fn own_cookie(value: &str) -> bool {
    let name = value.split(['=', ';']).next().unwrap_or_default().trim().to_ascii_lowercase();
    let wider = value.split(';').skip(1).any(|p| p.trim().to_ascii_lowercase().starts_with("domain"));
    let good = !name.is_empty() && !name.contains("panelkeel") && !name.starts_with("__") && !wider;
    if !good {
        panelkeel_log::warn!("a page tried to set the cookie {name:?}, which is not its own");
    }
    good
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_name_one_place() {
        assert_eq!(parts("cgi/a%20b.cgi").unwrap(), ["cgi", "a b.cgi"]);
        for bad in ["", "a//b", "../a", "a/%2e%2e/b", "a%2fb", "a%00", "a/.htaccess", "a%", "a%zz", "a/%ff", "a/."] {
            assert!(parts(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_most_exact_address_counts() {
        let app = |name: &str, url: &str, service: &str| Application {
            name: name.into(),
            urls: vec![url.into()],
            services: vec![service.into()],
            ..Default::default()
        };
        let apps = [
            app("folder", "/cgi/shop/", "whostmgr"),
            app("page", "/cgi/shop/admin.cgi", "whostmgr"),
            app("customers", "/cgi/shop/admin.cgi", "cpanel"),
        ];
        let name = |address: &str| application(&apps, Service::Admin, address).map(|a| a.name.as_str());
        assert_eq!(name("/cgi/shop/index.cgi"), Some("folder"));
        assert_eq!(name("/cgi/shop"), Some("folder"));
        assert_eq!(name("/cgi/shop/admin.cgi"), Some("page"));
        assert_eq!(name("/cgi/shop/admin.cgi2"), Some("folder"));
        assert_eq!(name("/cgi/shopping/index.cgi"), None);
    }

    #[test]
    fn answers_are_filtered() {
        let text = b"Status: 201 Created\r\nContent-Type: text/html\r\nX-Frame-Options: ALLOWALL\r\nSet-Cookie: own=1; Path=/\r\n\
            Set-Cookie: __Secure-panelkeel_session=x\r\nSet-Cookie: a=b; Domain=example.com\r\nAccess-Control-Allow-Origin: *\r\n\
            Service-Worker-Allowed: /\r\n\r\nbody\n\xff";
        let a = answer(text).unwrap();
        assert_eq!((a.status, a.body.0.as_slice()), (201, &b"body\n\xff"[..]));
        let names: Vec<_> = a.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(names, [("content-type", "text/html"), ("set-cookie", "own=1; Path=/")]);
        assert_eq!(answer(b"Location: /x\n\n").unwrap().status, 302);
        for bad in [&b""[..], b"no headers", b"<html>\n</html>\n\n", b"\n\nbody", b"Status: 99\n\n", b"a: b\n"] {
            assert!(answer(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn places_are_limited() {
        let some: Vec<_> = (0..PER_USER).map(|_| Turn::take("places").unwrap()).collect();
        assert!(Turn::take("places").is_err());
        assert!(Turn::take("another").is_ok());
        drop(some);
        assert!(Turn::take("places").is_ok());
    }
}
