//! Requests on the encrypted ports: 2083 for accounts, 2087 for the server, and
//! the sign-in of 2096 for webmail.

use crate::assets::text;
use crate::record::{Answer, Record};
use crate::screens::{self, Screen};
use crate::tools::Tools;
use crate::{assets, brand, download, pages, terminal, transfer, webmail};
use axum::{
    Json,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Response},
};
use base64::Engine;
use panelkeel_api::Params;
use panelkeel_proto::{
    Auth, Broker, Failure, Op, Reply, Secret, SocketBroker,
    accounts::{self, Shown},
    backup, db, dns, dynamic,
    external::{RETURN, START},
    features, mailbox,
    nodes::Direction,
    people,
    plugins::{self, Entry},
    session::{self, Service, is_security_token, user_of},
    settings::{self, ForWeb},
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const MAX_BODY: usize = 512 * 1024;
/// The prefix makes browsers accept the cookie only over HTTPS.
pub const COOKIE: &str = "__Secure-panelkeel_session";

/// Without `Strict-Transport-Security`: it would also cover the customers' own
/// sites on this host name, which may not have HTTPS.
const HEADERS: &[(HeaderName, &str)] = &[
    (header::CACHE_CONTROL, "no-store"),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::X_FRAME_OPTIONS, "DENY"),
    (
        header::CONTENT_SECURITY_POLICY,
        // Trusted Types: a browser that knows them refuses to turn any text into markup or script.
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; \
         trusted-types 'none'",
    ),
];

/// For pages of plugins, whose code is not ours: anything from here and from
/// encrypted sites, but no frame on another site.
const PLUGIN_POLICY: &str = "default-src 'self' https: data: blob: 'unsafe-inline' 'unsafe-eval'; object-src 'none'; \
     base-uri 'self'; form-action 'self' https:; frame-ancestors 'self'";
/// A picture from a plugin that somebody opens as a page must not run a script.
pub const PICTURE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox";

/// For a look at a page that visitors of a website see: its style and pictures, but no script and no session.
const NOTICE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline' https:; img-src https: data:; font-src https: data:; frame-ancestors 'none'; sandbox";

pub struct Site {
    pub service: Service,
    pub socket: String,
    /// The web tools for databases, and their port.
    pub tools: Arc<Tools>,
    pub tools_port: u16,
    /// On the port for webmail.
    pub webmail: Option<webmail::Program>,
}

pub async fn serve(
    State(site): State<Arc<Site>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let record = Record::begin(&format!("{:?}", site.service), &parts, peer.ip());
    let name = record.name.clone();
    let (parts, body) = match transfer::is_saved_configuration(&site, &parts) {
        true => match transfer::as_plain_form(parts, body).await {
            Ok(plain) => plain,
            Err(status) => {
                let mut response = status.into_response();
                finish(&mut response, record);
                return response;
            }
        },
        false => (parts, body),
    };
    let mut response = if transfer::is_one(&site, &parts) {
        transfer::serve(site, parts, body, peer.ip(), name).await
    } else if terminal::is_one(&site, &parts) {
        terminal::serve(site, parts, peer.ip()).await
    } else if site.service == Service::Admin && parts.method == Method::PUT && place(&parts).1 == ["nodes", "mail"] {
        take_mail_folder(site, parts, body, peer.ip(), name).await
    } else if let (Some(program), Some(_)) = (&site.webmail, webmail::is_for_program(parts.uri.path())) {
        webmail::serve(site.clone(), program, parts, body, peer.ip()).await
    } else {
        page(site, parts, body, peer.ip(), name).await
    };
    finish(&mut response, record);
    response
}

pub fn finish(response: &mut Response, record: Record) {
    for (name, value) in HEADERS {
        // The screens' files hold no data, and say themselves that they may be kept.
        response.headers_mut().entry(name).or_insert(HeaderValue::from_static(value));
    }
    record.end(response);
}

/// The mail folder of an account, from the server that has the account. It can be of any size.
async fn take_mail_folder(
    site: Arc<Site>,
    parts: Parts,
    body: Body,
    ip: IpAddr,
    name: panelkeel_log::Context,
) -> Response {
    let open = tokio::task::spawn_blocking(move || {
        let _request = panelkeel_log::enter(name);
        site.mail_folder(&parts, ip, Direction::There)
    });
    match open.await {
        Ok(Ok(file)) => match download::receive(body, file).await {
            true => "OK\n".into_response(),
            false => (StatusCode::BAD_REQUEST, "The transfer broke off.").into_response(),
        },
        Ok(Err(refused)) => refused,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn page(site: Arc<Site>, parts: Parts, body: Body, ip: IpAddr, name: panelkeel_log::Context) -> Response {
    match to_bytes(body, MAX_BODY).await {
        Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        // The broker's answers are awaited on a thread that may block.
        Ok(body) => tokio::task::spawn_blocking(move || {
            let _request = panelkeel_log::enter(name);
            site.answer(&parts, &body, ip)
        })
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

/// The members of a JSON object, as a form would send them. Lists and objects stay JSON.
fn members(text: &[u8]) -> Option<Vec<(String, String)>> {
    let serde_json::Value::Object(all) = serde_json::from_slice(text).ok()? else { return None };
    let plain = |v: serde_json::Value| match v {
        serde_json::Value::String(s) => s,
        serde_json::Value::Bool(b) => u8::from(b).to_string(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    };
    Some(all.into_iter().map(|(k, v)| (k, plain(v))).collect())
}

pub fn pairs(text: &[u8]) -> impl Iterator<Item = (String, String)> {
    form_urlencoded::parse(text).into_owned()
}

/// Whether a browser says that another site caused the request.
pub fn from_elsewhere(headers: &HeaderMap) -> bool {
    headers.get("sec-fetch-site").is_some_and(|v| v != "same-origin" && v != "none")
}

pub fn cookie(headers: &HeaderMap, wanted: &str) -> Option<String> {
    let all = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok());
    let mut all = all.flat_map(|v| v.split(';')).filter_map(|c| c.trim().split_once('='));
    all.find(|(name, _)| *name == wanted).map(|(_, value)| value.to_owned())
}

/// The cookies of plugins. The panel's own would let a page of a plugin act as the visitor later.
fn other_cookies(headers: &HeaderMap) -> String {
    let all = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'));
    let others = all.map(str::trim).filter(|c| !c.is_empty() && !c.to_ascii_lowercase().contains("panelkeel"));
    others.collect::<Vec<_>>().join("; ")
}

/// The cookie belongs to one address, so that it never reaches a customer's
/// site on the same host name, and several sessions fit in one browser. `Lax`,
/// because `Strict` would drop the cookie when a billing system sends the
/// customer here. The security token protects against requests from other sites.
pub fn set_cookie(security_token: &str, value: &str, more: &str) -> String {
    format!("{COOKIE}={value}; Path=/{security_token}; Secure; HttpOnly; SameSite=Lax{more}")
}

pub fn see(location: String, cookie: Option<String>) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    if let Some(value) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

/// The secret in the address of a dynamic name.
pub fn web_call(path: &str) -> Option<&str> {
    path.strip_prefix('/')?.strip_prefix(dynamic::PATH)?.strip_prefix('/').filter(|id| !id.contains('/'))
}

/// Who asked Apache on this server, which adds that address at the end. Other
/// programs here can claim to be anybody, so this is only for `web_call`,
/// where the secret counts and not the address.
pub fn visitor(headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    let last = headers.get_all("x-forwarded-for").iter().next_back();
    let last = last.and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
    last.filter(|_| peer.to_canonical().is_loopback()).unwrap_or(peer)
}

pub fn sign_in_page() -> Response {
    see("/login/".into(), None)
}

/// Who is signed in, where, what they may use, and the plugins they can open.
struct Visitor {
    user: String,
    place: String,
    may: BTreeSet<String>,
    plugins: Vec<Entry>,
    shown: Shown,
}

impl Visitor {
    fn who<'a>(&'a self, service: Service, security_token: &'a str) -> pages::Who<'a> {
        let Self { user, place, may, plugins, shown } = self;
        pages::Who { service, security_token, user, place, may, plugins, shown }
    }
}

/// The security token at the start of an address, and the parts after it.
pub fn place(parts: &Parts) -> (Option<&str>, Vec<&str>) {
    let path = parts.uri.path();
    let mut place: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    if place.last() == Some(&"") {
        place.pop();
    }
    let token = place.first().copied().filter(|p| is_security_token(p));
    if token.is_some() {
        place.remove(0);
    }
    (token, place)
}

impl Site {
    /// A page with one of the catalogue's texts.
    pub fn error(&self, status: StatusCode, message: &str) -> Response {
        (status, Html(pages::message(self.service, message))).into_response()
    }

    fn answer(&self, parts: &Parts, body: &Bytes, ip: IpAddr) -> Response {
        if parts.method != Method::GET && parts.method != Method::POST {
            return self.error(StatusCode::METHOD_NOT_ALLOWED, "message.method");
        }
        if let (Service::Customer, Some(id)) = (self.service, web_call(parts.uri.path())) {
            return self.dynamic_name(id, visitor(&parts.headers, ip));
        }
        // Compared exactly as sent: nothing is decoded, joined or shortened,
        // so there is only one way to write each address.
        let (token, place) = place(parts);
        let post = parts.method == Method::POST;
        match (self.service, token, place.as_slice()) {
            (Service::Customer, _, ["execute", module, function]) => {
                self.api(parts, body, token, ip, Call::Uapi(module, function))
            }
            // Only for the screens: neither a password nor a token of the account opens functions here.
            (Service::Mail, Some(_), ["execute", module, function]) => {
                self.api(parts, body, token, ip, Call::Uapi(module, function))
            }
            (Service::Customer, _, ["json-api", "cpanel"]) => self.api(parts, body, token, ip, Call::Older),
            (Service::Admin, _, ["json-api", function]) => self.api(parts, body, token, ip, Call::Admin(function)),
            // A few functions have a namespace.
            (Service::Admin, _, ["json-api", namespace, function]) => {
                self.api(parts, body, token, ip, Call::Admin(&format!("{namespace}/{function}")))
            }
            (_, None, ["assets", version, name @ ..]) if !post => assets::serve(version, &name.join("/")),
            (_, None, ["login"]) if post => self.sign_in(parts, body, ip),
            (_, None, ["login"]) => self.sign_in_form(StatusCode::OK, None, ip),
            (_, None, ["sign-in-buttons.css"]) if !post => self.button_style(ip),
            (_, None, ["sign-in-icon", id]) if !post => self.button_icon(id, ip),
            (_, None, [START, id]) if !post => self.to_provider(parts, id, ip),
            (_, None, [RETURN, id]) => self.back_from_provider(parts, body, id, ip),
            // As a form too, as the documented scripts for webmail do it.
            (Service::Customer, None, ["setpassword"]) => self.set_password(parts, body, ip),
            (_, Some(token), ["login"]) => self.sign_in_by_address(parts, body, token, ip),
            (_, Some(token), ["logout"]) => self.sign_out(parts, token, ip),
            // The program's addresses build on the slash at the end.
            (Service::Mail, Some(token), []) => see(format!("/{token}/"), None),
            // The place without a name is the program's, so the overview has one.
            (Service::Mail, Some(token), ["home"]) if !post => self.screen(parts, token, ip, None),
            (_, Some(token), []) => self.screen(parts, token, ip, None),
            (_, Some(token), [path]) if !post && screens::all(self.service).iter().any(|s| s.path == *path) => {
                let screen = screens::all(self.service).iter().find(|s| s.path == *path);
                self.screen(parts, token, ip, screen)
            }
            (_, None, ["transfer", "archive"]) => self.archive(parts, ip),
            (Service::Admin, None, ["nodes", "mail"]) if !post => match self.mail_folder(parts, ip, Direction::Back) {
                Ok(file) => download::send("mail.tar.gz", file),
                Err(refused) => refused,
            },
            (Service::Customer, Some(token), ["download"]) if !post => self.download(parts, token, ip),
            (_, Some(token), ["3rdparty", tool, "index.php"]) if !post => self.database_tool(parts, token, ip, tool),
            (Service::Customer | Service::Admin, Some(token), ["brand", name]) if !post => {
                self.brand(parts, token, ip, name)
            }
            (Service::Admin, Some(token), ["log-file"]) if !post => self.log_file(parts, token, ip),
            (Service::Admin, Some(token), ["closed-page"]) if !post => self.closed_page(parts, token, ip),
            (_, Some(token), ["plugin-icon", id]) if !post => self.plugin_icon(parts, token, ip, id),
            (Service::Customer, Some(token), ["integration-icon", app]) if !post => {
                self.integration_icon(parts, token, ip, app)
            }
            (Service::Customer, Some(token), ["frontend", _, "integration", "index.html"]) if !post => {
                self.integration(parts, token, ip)
            }
            (Service::Customer, Some(token), ["frontend" | "3rdparty", _, ..])
            | (Service::Admin, Some(token), [_, _, ..]) => self.plugin_page(parts, body, token, ip),
            (_, None, [] | ["logout"]) => sign_in_page(),
            _ => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    /// Undocumented: the answer. A device needs the status, a person the sentence.
    fn dynamic_name(&self, id: &str, ip: IpAddr) -> Response {
        let auth = Auth::WebCall { id: Secret(id.into()), ip };
        let (status, text) = match self.call(auth, Op::Dns(dns::Op::Dynamic(dynamic::Op::Call))) {
            Ok(Reply::Dns(dns::Reply::Dynamic(dynamic::Reply::Called { domain, address, changed, served }))) => {
                let now = if changed { "now has" } else { "still has" };
                let note = if served { "" } else { " This server does not answer DNS questions at the moment." };
                (StatusCode::OK, format!("{domain} {now} the address {address}.{note}"))
            }
            Err(Failure::AccessDenied) => (StatusCode::NOT_FOUND, "There is nothing at this address.".into()),
            // Too soon after the last change, or a fault that can pass.
            Err(Failure::Rejected(why)) => (StatusCode::SERVICE_UNAVAILABLE, why),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "This did not work.".into()),
        };
        (status, text + "\n").into_response()
    }

    pub fn call(&self, auth: Auth, op: Op) -> Result<Reply, Failure> {
        let outcome = SocketBroker(&self.socket).call(panelkeel_proto::Request { auth, op });
        outcome.unwrap_or_else(|e| {
            panelkeel_log::error!("broker unavailable: {e}");
            Err(Failure::Rejected("The server's account service is not available.".into()))
        })
    }

    /// The administrator's settings for this program. The usual ones if the broker does not answer.
    pub fn follows(&self, ip: IpAddr) -> ForWeb {
        match self.call(Auth::Nobody { ip }, Op::Settings(settings::Op::ForWeb)) {
            Ok(Reply::Settings(settings::Reply::ForWeb(all))) => all,
            _ => ForWeb { autocomplete: true, after_sign_out: String::new(), upload_mb: None },
        }
    }

    pub fn session(&self, headers: &HeaderMap, token: &str, ip: IpAddr) -> Option<Auth> {
        let id = cookie(headers, COOKIE)?;
        Some(Auth::Session { id, security_token: token.into(), service: self.service, ip })
    }

    /// The address of the first tool is documented. The second one, and the names
    /// `page` and `account`, are ours.
    fn database_tool(&self, parts: &Parts, token: &str, ip: IpAddr, tool: &str) -> Response {
        let tool = match tool {
            "phpMyAdmin" => db::Tool::PhpMyAdmin,
            "adminer" => db::Tool::Adminer,
            _ => return self.error(StatusCode::NOT_FOUND, "message.missing"),
        };
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let Auth::Session { id, .. } = &auth else { return sign_in_page() };
        let account = match self.service {
            Service::Customer => user_of(id).to_owned(),
            // An administrator opens one account's databases, never the whole server's.
            Service::Admin => {
                let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
                let Some(account) = query.text("account") else {
                    return self.error(StatusCode::BAD_REQUEST, "message.missing");
                };
                account.to_owned()
            }
            Service::Mail => return self.error(StatusCode::NOT_FOUND, "message.missing"),
        };
        self.tools.open(self, parts, auth, account, tool, self.tools_port)
    }

    fn sign_in(&self, parts: &Parts, body: &Bytes, ip: IpAddr) -> Response {
        if from_elsewhere(&parts.headers) {
            return self.error(StatusCode::FORBIDDEN, "message.elsewhere");
        }
        let form = Params::new(pairs(body));
        if let Some(ticket) = form.text("ticket") {
            return self.sign_in_with_code(ticket, form.get("code").unwrap_or_default(), ip);
        }
        match self.open(self.password(&form, ip), "") {
            Opened::Done(response) => response,
            Opened::NeedsCode(ticket) => Html(pages::code(self.service, &ticket, None, "/login/")).into_response(),
            // One text for every reason, so that it does not tell which names exist.
            Opened::Refused | Opened::Again => self.sign_in_form(StatusCode::FORBIDDEN, Some("signin.problem"), ip),
        }
    }

    /// The second step, for users who have two-factor sign-in.
    fn sign_in_with_code(&self, ticket: &str, code: &str, ip: IpAddr) -> Response {
        let code = code.chars().filter(|c| !c.is_whitespace()).collect();
        match self.open(Auth::Code { ticket: ticket.into(), code, service: self.service, ip }, "") {
            Opened::Done(response) => response,
            Opened::Again => {
                let page = pages::code(self.service, ticket, Some("signin.wrongcode"), "/login/");
                (StatusCode::FORBIDDEN, Html(page)).into_response()
            }
            // Too late, or too many wrong codes.
            Opened::NeedsCode(_) | Opened::Refused => {
                self.sign_in_form(StatusCode::FORBIDDEN, Some("signin.expired"), ip)
            }
        }
    }

    /// The name and the password of a form.
    pub fn password(&self, form: &Params, ip: IpAddr) -> Auth {
        let user = form.get("user").unwrap_or_default();
        Auth::Password {
            // Addresses are stored in small letters.
            user: if self.service == Service::Mail { user.trim().to_ascii_lowercase() } else { user.into() },
            password: form.get("pass").unwrap_or_default().into(),
            service: self.service,
            ip,
        }
    }

    /// The page behind the link in a message, for users that the owner of an account made.
    fn set_password(&self, parts: &Parts, body: &Bytes, ip: IpAddr) -> Response {
        let post = parts.method == Method::POST;
        if post && from_elsewhere(&parts.headers) {
            return self.error(StatusCode::FORBIDDEN, "message.elsewhere");
        }
        let sent = if post { &body[..] } else { parts.uri.query().unwrap_or_default().as_bytes() };
        let sent = Params::new(pairs(sent));
        let (login, code) = (sent.get("user").unwrap_or_default(), sent.get("code").unwrap_or_default());
        let ask = |op| self.call(Auth::Nobody { ip }, Op::People(op));
        let whose = ask(people::Op::WhoseLink { login: login.into(), code: Secret(code.into()) });
        let Ok(Reply::People(people::Reply::Link { team })) = whose else {
            return self.error(StatusCode::FORBIDDEN, "setpassword.used");
        };
        let form = |problem: Option<&str>| pages::set_password(login, code, problem);
        if !post {
            return Html(form(None)).into_response();
        }
        let password = sent.get("pass").unwrap_or_default();
        if password != sent.get("again").unwrap_or_default() {
            return (StatusCode::BAD_REQUEST, Html(form(Some(text("setpassword.different"))))).into_response();
        }
        match ask(people::Op::UseLink {
            login: login.into(),
            code: Secret(code.into()),
            password: Secret(password.into()),
        }) {
            Ok(_) => Html(pages::password_set(login, team)).into_response(),
            Err(Failure::Rejected(why)) => (StatusCode::BAD_REQUEST, Html(form(Some(&why)))).into_response(),
            Err(_) => self.error(StatusCode::FORBIDDEN, "setpassword.used"),
        }
    }

    fn sign_in_by_address(&self, parts: &Parts, body: &Bytes, token: &str, ip: IpAddr) -> Response {
        let query = pairs(parts.uri.query().unwrap_or_default().as_bytes());
        let query = Params::new(query.chain(pairs(body)));
        let Some(id) = query.text("session") else { return sign_in_page() };
        let auth = Auth::SignInAddress { id: id.into(), security_token: token.into(), service: self.service, ip };
        // Only a screen of this list, so that a link cannot send anyone elsewhere.
        let wanted = query.text("goto_uri").map(|g| g.strip_prefix('/').unwrap_or(g));
        let screen = screens::all(self.service).iter().find(|s| Some(s.path) == wanted);
        match self.open(auth, screen.map_or("", |s| s.path)) {
            Opened::Done(response) => response,
            _ => self.error(StatusCode::FORBIDDEN, "message.used"),
        }
    }

    pub fn open(&self, auth: Auth, screen: &str) -> Opened {
        let ip = match &auth {
            Auth::Password { ip, .. } | Auth::Code { ip, .. } | Auth::SignInAddress { ip, .. } => *ip,
            Auth::External(proven) => proven.ip,
            _ => return Opened::Refused,
        };
        match self.call(auth, Op::Session(session::Op::SignIn)) {
            Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) => {
                let token = security_token.0;
                let screen = if self.service == Service::Mail && screen.is_empty() {
                    self.first_page(&id.0, &token, ip)
                } else {
                    screen
                };
                Opened::Done(see(format!("/{token}/{screen}"), Some(set_cookie(&token, &id.0, ""))))
            }
            Ok(Reply::Session(session::Reply::NeedsCode { ticket })) => Opened::NeedsCode(ticket.0),
            Err(Failure::Rejected(_)) => Opened::Again,
            _ => Opened::Refused,
        }
    }

    /// Where a mailbox's owner wants to be after signing in: with the messages, or at the overview.
    fn first_page(&self, id: &str, token: &str, ip: IpAddr) -> &'static str {
        let auth = Auth::Session { id: id.into(), security_token: token.into(), service: self.service, ip };
        match self.call(auth, Op::Mailbox(mailbox::Op::Me)) {
            Ok(Reply::Mailbox(mailbox::Reply::Me(me))) if me.open_inbox => "",
            _ => "home",
        }
    }

    fn sign_out(&self, parts: &Parts, token: &str, ip: IpAddr) -> Response {
        if let Some(auth) = self.session(&parts.headers, token, ip) {
            // Nothing to end if the session is already gone.
            let _ = self.call(auth, Op::Session(session::Op::SignOut));
        }
        let place = self.follows(ip).after_sign_out;
        see(if place.is_empty() { "/login/".into() } else { place }, Some(set_cookie(token, "", "; Max-Age=0")))
    }

    /// The owner of a mailbox sees that, and of the account only which features it has.
    fn mailbox_visitor(&self, auth: &Auth) -> Result<Visitor, Response> {
        let ask = |op| self.call(auth.clone(), op);
        let failed = |failure| match failure {
            Err(Failure::AccessDenied) => sign_in_page(),
            _ => self.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy"),
        };
        let me = match ask(Op::Mailbox(mailbox::Op::Me)) {
            Ok(Reply::Mailbox(mailbox::Reply::Me(me))) => *me,
            other => return Err(failed(other)),
        };
        let account = match ask(Op::Session(session::Op::WhoAmI)) {
            Ok(Reply::Session(session::Reply::User(account))) => account,
            other => return Err(failed(other)),
        };
        let features = match ask(Op::Features(features::Op::OfAccount { account })) {
            Ok(Reply::Features(features::Reply::Settings(all))) => all,
            other => return Err(failed(other)),
        };
        let features = features.into_iter().filter(|(_, on)| *on).map(|(name, _)| name).collect();
        let may = screens::in_webmail(features, &me.login, !me.lists.is_empty());
        Ok(Visitor { user: me.login, place: me.address, may, plugins: vec![], shown: Shown::default() })
    }

    fn visitor(&self, auth: &Auth) -> Result<Visitor, Response> {
        if self.service == Service::Mail {
            return self.mailbox_visitor(auth);
        }
        let Auth::Session { id, .. } = auth else { return Err(sign_in_page()) };
        let user = user_of(id).to_owned();
        let ask = |op| self.call(auth.clone(), op);
        let failed = |failure| match failure {
            Err(Failure::AccessDenied) => sign_in_page(),
            _ => self.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy"),
        };
        let (place, may) = match self.service {
            Service::Admin => (ask(Op::ServerInfo), ask(Op::Privileges)),
            Service::Customer => (
                ask(Op::Session(session::Op::Account { user: user.clone() })),
                ask(Op::Features(features::Op::OfAccount { account: user.clone() })),
            ),
            Service::Mail => return Err(self.error(StatusCode::NOT_FOUND, "message.missing")),
        };
        let place = match place {
            Ok(Reply::ServerInfo { hostname, .. }) => hostname,
            Ok(Reply::Session(session::Reply::Account { info, .. })) => info.domain,
            other => return Err(failed(other)),
        };
        let mut may: BTreeSet<String> = match may {
            Ok(Reply::Privileges(all) | Reply::Features(features::Reply::Settings(all))) => {
                all.into_iter().filter(|(_, on)| *on).map(|(name, _)| name).collect()
            }
            other => return Err(failed(other)),
        };
        // Whoever restores a website can run programs, so of a team only some have the tool. Their "backup" is for databases.
        if self.service == Service::Customer && may.contains("backup") {
            match ask(Op::People(people::Op::Me)) {
                Ok(Reply::People(people::Reply::Me(member))) => {
                    if member
                        .is_none_or(|m| m.roles.iter().any(|r| matches!(r, people::Role::Admin | people::Role::Web)))
                    {
                        may.insert(screens::WHOLE_WEBSITES.into());
                    }
                }
                other => return Err(failed(other)),
            }
        }
        let plugins = match ask(Op::Plugins(plugins::Op::Menu)) {
            Ok(Reply::Plugins(plugins::Reply::Menu(entries))) => entries,
            // The panel's own screens work without them.
            other => {
                panelkeel_log::warn!("the menu is without plugins: {:?}", other.err());
                vec![]
            }
        };
        let mut shown = match self.service {
            Service::Customer => match ask(Op::Accounts(accounts::Op::BrandFor { account: user.clone() })) {
                Ok(Reply::AccountPart(accounts::Reply::Shown(shown))) => *shown,
                other => return Err(failed(other)),
            },
            _ => Shown::default(),
        };
        // What the provider links to is checked when it is saved. This makes sure of it.
        for url in [&mut shown.brand.help.url, &mut shown.brand.documentation.url, &mut shown.contact.url] {
            if !["https://", "http://"].iter().any(|s| url.starts_with(s)) {
                url.clear();
            }
        }
        if shown.must_change {
            // The only thing that works, even if the customer cannot do it otherwise.
            may.insert("password".into());
        }
        // A team user sees their own name, and works in the account.
        let user = match ask(Op::People(people::Op::Me)) {
            Ok(Reply::People(people::Reply::Me(Some(me)))) if self.service == Service::Customer => me.login,
            _ => user,
        };
        Ok(Visitor { user, place, may, plugins, shown })
    }

    fn screen(&self, parts: &Parts, token: &str, ip: IpAddr, screen: Option<&Screen>) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        match self.visitor(&auth) {
            Ok(v) if v.shown.must_change && screen.is_none_or(|s| s.path != "password") => {
                see(format!("/{token}/password"), None)
            }
            Ok(visitor) => Html(pages::screen(&visitor.who(self.service, token), screen)).into_response(),
            Err(response) => response,
        }
    }

    /// Colours and pictures: for customers those that they see, for whoever sets them their own.
    fn brand(&self, parts: &Parts, token: &str, ip: IpAddr, name: &str) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let Auth::Session { id, .. } = &auth else { return sign_in_page() };
        let op = match self.service {
            Service::Admin => {
                accounts::Op::Brand { application: accounts::Application::Cpanel, theme: "jupiter".into() }
            }
            _ => accounts::Op::BrandFor { account: user_of(id).into() },
        };
        let look = match self.call(auth, Op::Accounts(op)) {
            Ok(Reply::AccountPart(accounts::Reply::Brand(b))) => *b,
            Ok(Reply::AccountPart(accounts::Reply::Shown(s))) => s.brand,
            Err(Failure::AccessDenied) => return sign_in_page(),
            _ => return self.error(StatusCode::NOT_FOUND, "message.missing"),
        };
        let (kind, content) = if name == "style.css" {
            ("text/css; charset=utf-8", brand::style(&look).into_bytes())
        } else {
            match brand::picture(&look, name) {
                Some(found) => found,
                None => return self.error(StatusCode::NOT_FOUND, "message.missing"),
            }
        };
        // Its address changes with the look.
        let headers = [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "private, max-age=86400"),
            (header::CONTENT_SECURITY_POLICY, PICTURE_POLICY),
        ];
        (headers, content).into_response()
    }

    /// The log of a website's visitors, or without a domain that of the account's FTP logins.
    fn log_file(&self, parts: &Parts, token: &str, ip: IpAddr) -> Response {
        if from_elsewhere(&parts.headers) {
            return self.error(StatusCode::FORBIDDEN, "message.elsewhere");
        }
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
        let Some(account) = query.text("account").map(str::to_owned) else {
            return self.error(StatusCode::NOT_FOUND, "message.missing");
        };
        let (name, what) = match query.text("domain") {
            Some(domain) => (format!("{domain}.log.gz"), accounts::Log::Visits { domain: domain.into() }),
            None => (format!("ftp-{account}.log.gz"), accounts::Log::Ftp),
        };
        let op = Op::Accounts(accounts::Op::Log { account, what });
        match SocketBroker(&self.socket).call_with_file(panelkeel_proto::Request { auth, op }) {
            Ok((Ok(Reply::AccountPart(accounts::Reply::Log)), Some(file))) => download::send(&name, file),
            Ok((Err(Failure::AccessDenied), _)) => sign_in_page(),
            Ok((Err(Failure::Rejected(_) | Failure::MissingPrivilege(_)), _)) => {
                self.error(StatusCode::NOT_FOUND, "message.nodownload")
            }
            other => {
                panelkeel_log::error!("no log: {:?}", other.map(|(outcome, _)| outcome.map(|_| ())));
                self.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy")
            }
        }
    }

    /// How a page for closed websites looks. It is somebody's own HTML, so it gets no rights at all here.
    fn closed_page(&self, parts: &Parts, token: &str, ip: IpAddr) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
        let wanted = query.text("page").unwrap_or_default();
        match self.call(auth, Op::Accounts(accounts::Op::Notices)) {
            Ok(Reply::AccountPart(accounts::Reply::Notices(all))) => {
                match all.into_iter().find(|n| n.notice.name() == wanted) {
                    Some(n) => ([(header::CONTENT_SECURITY_POLICY, NOTICE_POLICY)], Html(n.page)).into_response(),
                    None => self.error(StatusCode::NOT_FOUND, "message.missing"),
                }
            }
            Err(Failure::AccessDenied) => sign_in_page(),
            _ => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    fn plugin_icon(&self, parts: &Parts, token: &str, ip: IpAddr, id: &str) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        match self.call(auth, Op::Plugins(plugins::Op::Icon { id: id.into() })) {
            Ok(Reply::Plugins(plugins::Reply::Icon(icon))) => {
                let kind = if icon.kind == "image/png" { "image/png" } else { "image/svg+xml" };
                let headers = [
                    (header::CONTENT_TYPE, kind),
                    (header::CACHE_CONTROL, "private, max-age=300"),
                    (header::CONTENT_SECURITY_POLICY, PICTURE_POLICY),
                ];
                (headers, icon.content.0).into_response()
            }
            Err(Failure::AccessDenied) => sign_in_page(),
            _ => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    fn plugin_page(&self, parts: &Parts, body: &Bytes, token: &str, ip: IpAddr) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let path = parts.uri.path().strip_prefix(&format!("/{token}/")).unwrap_or_default();
        let file = path.rsplit('/').next().unwrap_or_default();
        // The panel's frame is for PHP, and costs two more questions to the broker.
        let framed = !file.contains('.') || file.ends_with("php");
        let (header, footer) = if framed {
            match self.visitor(&auth) {
                Ok(visitor) => pages::frame_for_plugin(&visitor.who(self.service, token), path),
                Err(response) => return response,
            }
        } else {
            Default::default()
        };
        let mut headers: std::collections::BTreeMap<String, String> = parts
            .headers
            .iter()
            .filter(|(n, _)| **n != header::COOKIE && **n != header::AUTHORIZATION)
            .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let cookies = other_cookies(&parts.headers);
        if !cookies.is_empty() {
            headers.insert("cookie".into(), cookies);
        }
        let page = plugins::Page {
            path: path.into(),
            query: parts.uri.query().unwrap_or_default().into(),
            post: parts.method == Method::POST,
            headers,
            body: plugins::Blob(body.to_vec()),
            header,
            footer,
        };
        match self.call(auth, Op::Plugins(plugins::Op::Page(Box::new(page)))) {
            Ok(Reply::Plugins(plugins::Reply::Page(answer))) => plugin_answer(answer),
            Err(Failure::AccessDenied) => sign_in_page(),
            Err(Failure::Rejected(why)) => (StatusCode::SERVICE_UNAVAILABLE, why).into_response(),
            _ => self.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy"),
        }
    }

    /// A backup, or a part of the account, for the browser to save.
    fn download(&self, parts: &Parts, token: &str, ip: IpAddr) -> Response {
        // A link on another site must not start work here.
        if from_elsewhere(&parts.headers) {
            return self.error(StatusCode::FORBIDDEN, "message.elsewhere");
        }
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let Auth::Session { id, .. } = &auth else { return sign_in_page() };
        let account = user_of(id).into();
        let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
        let Some(what) = download::wanted(&query) else {
            return self.error(StatusCode::NOT_FOUND, "message.missing");
        };
        let op = Op::Backup(backup::Op::Download { account, what });
        let answer = SocketBroker(&self.socket).call_with_file(panelkeel_proto::Request { auth, op });
        match answer {
            Ok((Ok(Reply::Backup(backup::Reply::Download { name })), Some(file))) => download::send(&name, file),
            Ok((Err(Failure::AccessDenied), _)) => sign_in_page(),
            Ok((Err(Failure::Rejected(_)), _)) => self.error(StatusCode::NOT_FOUND, "message.nodownload"),
            other => {
                panelkeel_log::error!("no download: {:?}", other.map(|(outcome, _)| outcome.map(|_| ())));
                self.error(StatusCode::SERVICE_UNAVAILABLE, "message.busy")
            }
        }
    }

    /// Who calls a function, before anything is checked.
    pub fn caller(&self, headers: &HeaderMap, token: Option<&str>, ip: IpAddr) -> Option<Caller> {
        // A cookie counts only together with the security token in the address.
        let (user, credentials) = match token {
            Some(t) => {
                let id = cookie(headers, COOKIE)?;
                (user_of(&id).to_owned(), Credentials::Session(id, t.to_owned()))
            }
            None => self.credentials(headers)?,
        };
        let mut caller = Caller { login: user.clone(), user, credentials, service: self.service, ip };
        // A team user signs in as `name@domain`, and the functions are the account's. So does a mailbox, whose
        // name can also be that of an account.
        if self.service == Service::Mail || self.service == Service::Customer && caller.user.contains('@') {
            let who = self.call(caller.auth(), Op::Session(session::Op::WhoAmI));
            let Ok(Reply::Session(session::Reply::User(account))) = who else { return None };
            caller.user = account;
        }
        Some(caller)
    }

    /// A whole account, for the server that it moves to. Only with a password or token: no
    /// browser needs this, and what it would save holds every secret of the account.
    fn archive(&self, parts: &Parts, ip: IpAddr) -> Response {
        let refused = |status: StatusCode, text: &str| (status, text.to_owned()).into_response();
        let Some(caller) = self.caller(&parts.headers, None, ip) else {
            return refused(StatusCode::FORBIDDEN, "Access denied");
        };
        let (user, auth) = (&caller.user, caller.auth());
        let query = parts.uri.query().unwrap_or_default();
        let Some(op) = download::archive(pairs(query.as_bytes()), user) else {
            return refused(StatusCode::BAD_REQUEST, "The address is not complete, or has something unknown.");
        };
        let answer = SocketBroker(&self.socket).call_with_file(panelkeel_proto::Request { auth, op: Op::Transfer(op) });
        match answer {
            Ok((Ok(Reply::Transfer(panelkeel_proto::transfer::Reply::Sending)), Some(file))) => {
                download::send(&format!("cpmove-{user}.tar.gz"), file)
            }
            Ok((Err(Failure::AccessDenied | Failure::MissingPrivilege(_)), _)) => {
                refused(StatusCode::FORBIDDEN, "Access denied")
            }
            Ok((Err(Failure::Rejected(why)), _)) => refused(StatusCode::CONFLICT, &why),
            other => {
                panelkeel_log::error!("no archive: {:?}", other.map(|(outcome, _)| outcome.map(|_| ())));
                refused(StatusCode::SERVICE_UNAVAILABLE, "The server's account service is not available.")
            }
        }
    }

    /// One end of a pipe for the mail folder of an account that another server has here.
    /// Only with a password or token, like a whole account.
    fn mail_folder(&self, parts: &Parts, ip: IpAddr, direction: Direction) -> Result<File, Response> {
        let refused = |status: StatusCode, text: &str| Err((status, text.to_owned()).into_response());
        let caller = match place(parts) {
            (None, _) => self.caller(&parts.headers, None, ip),
            _ => None,
        };
        let Some(caller) = caller else { return refused(StatusCode::FORBIDDEN, "Access denied") };
        let query = parts.uri.query().unwrap_or_default();
        let Some(op) = download::mail_folder(pairs(query.as_bytes()), direction) else {
            return refused(StatusCode::BAD_REQUEST, "The address is not complete, or has something unknown.");
        };
        let request = panelkeel_proto::Request { auth: caller.auth(), op: Op::Nodes(op) };
        match SocketBroker(&self.socket).call_with_file(request) {
            Ok((Ok(Reply::Nodes(panelkeel_proto::nodes::Reply::Stream)), Some(file))) => Ok(file),
            Ok((Err(Failure::AccessDenied | Failure::MissingPrivilege(_)), _)) => {
                refused(StatusCode::FORBIDDEN, "Access denied")
            }
            Ok((Err(Failure::Rejected(why)), _)) => refused(StatusCode::CONFLICT, &why),
            other => {
                panelkeel_log::error!("no mail folder: {:?}", other.map(|(outcome, _)| outcome.map(|_| ())));
                refused(StatusCode::SERVICE_UNAVAILABLE, "The server's account service is not available.")
            }
        }
    }

    fn api(&self, parts: &Parts, body: &Bytes, token: Option<&str>, ip: IpAddr, call: Call) -> Response {
        let headers = &parts.headers;
        let Some(caller) = self.caller(headers, token, ip) else { return call.denied() };
        let mut params: Vec<_> = pairs(parts.uri.query().unwrap_or_default().as_bytes()).collect();
        // Documented: addresses end up in logs and in the history of browsers.
        let secret = |name: &str| name == "sshkeypass";
        if matches!(call, Call::Uapi("WebApp", _)) && params.iter().any(|(name, _)| secret(name)) {
            return call
                .failure("Send “sshkeypass” in the body of a POST request, never in the address.")
                .into_response();
        }
        if !body.is_empty() {
            let kind = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let form = kind.starts_with("application/x-www-form-urlencoded").then(|| pairs(body).collect());
            // Some functions are documented with a JSON body.
            let sent: Option<Vec<_>> = form.or_else(|| members(body).filter(|_| kind.starts_with("application/json")));
            let Some(sent) = sent else {
                // Never drop parameters silently.
                return (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    call.failure("Send parameters as a form or as a JSON object."),
                )
                    .into_response();
            };
            let wrong = parts.method != Method::POST && sent.iter().any(|(name, _)| secret(name));
            if matches!(call, Call::Uapi("WebApp", _)) && wrong {
                return call.failure("Send “sshkeypass” only with a POST request.").into_response();
            }
            params.extend(sent);
        }
        if let Call::Uapi("Fileman", "upload_files") = call {
            // As documented. Files come through `transfer`, which sets these itself.
            params.retain(|(name, _)| !name.starts_with("file-"));
        }
        self.run(&caller, &Params::new(params), call)
    }

    pub fn run(&self, caller: &Caller, params: &Params, call: Call) -> Response {
        let (user, auth) = (&caller.user, || caller.auth());
        let broker = SocketBroker(&self.socket);
        let answer = match call {
            Call::Uapi(module, function) => {
                match panelkeel_uapi::dispatch(module, function, user, params, &auth, &broker) {
                    panelkeel_uapi::Response::Answer(a) => Some(a),
                    panelkeel_uapi::Response::AccessDenied => None,
                }
            }
            Call::Older => panelkeel_uapi::api2::from_address(user, params, &auth, &broker),
            Call::Admin(function) => {
                let supported = params.get("api.version") == Some("1");
                // Checks the credentials before saying anything about the request.
                let run = if supported { function } else { "version" };
                match panelkeel_admin::dispatch(run, params, &auth, &broker) {
                    panelkeel_admin::Response::Answer(a) if supported => Some(a),
                    panelkeel_admin::Response::Answer(_) => {
                        Some(panelkeel_api::fail(function, "Only api.version=1 is supported."))
                    }
                    panelkeel_admin::Response::AccessDenied => None,
                }
            }
        };
        let note = Answer::new(&call.name(), params, answer.as_ref());
        let mut response = answer.map_or_else(|| call.denied(), |a| Json(a).into_response());
        response.extensions_mut().insert(note);
        response
    }

    /// `Authorization: whm user:token`, `cpanel user:token` or HTTP Basic.
    fn credentials(&self, headers: &HeaderMap) -> Option<(String, Credentials)> {
        let (scheme, rest) = headers.get(header::AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
        let own = match self.service {
            Service::Customer | Service::Mail => "cpanel",
            Service::Admin => "whm",
        };
        let basic = scheme.eq_ignore_ascii_case("basic");
        let pair = if basic {
            // Browsers add a remembered password to requests that other sites cause.
            if from_elsewhere(headers) {
                return None;
            }
            String::from_utf8(base64::engine::general_purpose::STANDARD.decode(rest.trim()).ok()?).ok()?
        } else if scheme.eq_ignore_ascii_case(own) {
            rest.trim().to_owned()
        } else {
            return None;
        };
        let (user, secret) = pair.split_once(':').filter(|(u, s)| !u.is_empty() && !s.is_empty())?;
        let secret = secret.to_owned();
        Some((user.into(), if basic { Credentials::Password(secret) } else { Credentials::Token(secret) }))
    }
}

/// The broker let through only headers that a plugin may set. The policy is added, never replaced.
fn plugin_answer(answer: plugins::Answer) -> Response {
    let mut response = answer.body.0.into_response();
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = response.headers_mut();
    headers.clear();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, PLUGIN_POLICY),
        (header::X_FRAME_OPTIONS, "SAMEORIGIN"),
        // Some plugins check where a form comes from. Other sites still learn nothing.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    for (name, value) in answer.headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            headers.append(name, value);
        }
    }
    response
}

/// How a sign-in went.
pub enum Opened {
    Done(Response),
    /// The password was right, and a code is needed as well.
    NeedsCode(String),
    /// The same step can be tried again.
    Again,
    Refused,
}

#[derive(Clone)]
enum Credentials {
    /// The session's name and the security token.
    Session(String, String),
    Password(String),
    Token(String),
}

pub struct Caller {
    /// The account.
    pub user: String,
    /// The account's name, or a team user's.
    login: String,
    credentials: Credentials,
    service: Service,
    pub ip: IpAddr,
}

impl Caller {
    pub fn auth(&self) -> Auth {
        let (user, service, ip) = (self.login.clone(), self.service, self.ip);
        match self.credentials.clone() {
            Credentials::Session(id, security_token) => Auth::Session { id, security_token, service, ip },
            Credentials::Password(password) => Auth::Password { user, password, service, ip },
            Credentials::Token(token) => match service {
                Service::Customer | Service::Mail => Auth::AccountToken { user, token, ip },
                Service::Admin => Auth::Token { user, token, ip },
            },
        }
    }
}

/// An API function, and how that API reports failures.
#[derive(Clone, Copy)]
pub enum Call<'a> {
    Uapi(&'a str, &'a str),
    /// API 2, or UAPI at the address of API 2. The parameters name the function.
    Older,
    Admin(&'a str),
}

impl Call<'_> {
    fn name(self) -> String {
        match self {
            Self::Uapi(module, function) => format!("{module}::{function}"),
            Self::Older => "json-api/cpanel".into(),
            Self::Admin(function) => function.into(),
        }
    }

    pub fn failure(self, message: &str) -> Json<Value> {
        Json(match self {
            Self::Uapi(..) | Self::Older => panelkeel_uapi::fail(message),
            Self::Admin(function) => panelkeel_api::fail(function, message),
        })
    }

    /// The status code is undocumented; 403 is our choice. There is no
    /// `WWW-Authenticate`, so browsers neither ask for a password nor keep one.
    pub fn denied(self) -> Response {
        (StatusCode::FORBIDDEN, self.failure("Access denied")).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_can_be_a_json_object() {
        let body = br#"{"domain":"a.example","validate_only":false,"config":[{"value":5}],"n":3,"none":null}"#;
        let found = Params::new(members(body).unwrap());
        assert_eq!(found.get("domain"), Some("a.example"));
        assert_eq!(found.get("validate_only"), Some("0"));
        assert_eq!(found.get("config"), Some(r#"[{"value":5}]"#));
        assert_eq!((found.get("n"), found.get("none")), (Some("3"), Some("")));
        assert!(members(b"[1]").is_none() && members(b"a=b").is_none());
    }
}
