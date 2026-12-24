//! The unprivileged network front end. It holds no accounts, passwords, token
//! hashes or sessions: the broker checks every credential. Only an open web tool
//! for databases keeps the panel's session with it, in memory.

mod assets;
mod brand;
mod dav;
mod download;
mod external;
mod fastcgi;
mod functions;
mod pages;
mod record;
mod screens;
mod site;
mod terminal;
mod tls;
mod tools;
mod transfer;
mod webmail;

use anyhow::Context;
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use axum_server::tls_rustls::RustlsConfig;
use futures_util::future::try_join_all;
use panelkeel_proto::DavService;
use panelkeel_proto::session::Service;
use site::Site;
use socket2::{Domain, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// The working title. The only place that names the product on screens.
pub const PRODUCT_NAME: &str = "PanelKeel";

/// Where the broker puts answers for certificate authorities.
const CHALLENGES: &str = "/var/lib/panelkeel-challenges";
const PANEL_FILE: &str = "/etc/panelkeel/tls/panel.pem";

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

fn address(name: &str, default: &str) -> anyhow::Result<SocketAddr> {
    env(name, default).parse().with_context(|| name.to_owned())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    panelkeel_log::init("web");
    run().await.inspect_err(|e| panelkeel_log::error!("stopped: {e:#}"))
}

async fn run() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--without-web-server") {
        return without_web_server().await;
    }
    // One file for both, so that the broker always replaces them together.
    let files = [env("PANELKEEL_TLS_CERT", PANEL_FILE), env("PANELKEEL_TLS_KEY", PANEL_FILE)];
    let used = stamp(&files);
    let tls = RustlsConfig::from_pem_file(&files[0], &files[1]).await.context("loading the TLS certificate and key")?;
    let socket = env("PANELKEEL_SOCKET", panelkeel_proto::DEFAULT_SOCKET);
    let disk_tls = tls::for_web_disks(socket, files.clone(), used).await?;
    tokio::spawn(follow(files, used, tls.clone()));
    let customers = address("PANELKEEL_CUSTOMER_ADDRESS", "0.0.0.0:2083")?;
    let administrators = address("PANELKEEL_ADMIN_ADDRESS", "0.0.0.0:2087")?;
    let databases = address("PANELKEEL_DATABASE_ADDRESS", "0.0.0.0:2085")?;
    let mailboxes = address("PANELKEEL_WEBMAIL_ADDRESS", "0.0.0.0:2096")?;
    let disks = address("PANELKEEL_WEBDISK_ADDRESS", "0.0.0.0:2078")?;
    let calendars = address("PANELKEEL_CALENDARS_ADDRESS", "0.0.0.0:2080")?;
    let locks = dav::locks();
    let dav = |service, encrypted| {
        let socket = env("PANELKEEL_SOCKET", panelkeel_proto::DEFAULT_SOCKET);
        dav::Server::new(socket, service, encrypted, locks.clone()).map(Arc::new)
    };
    let tools = Arc::new(tools::Tools::default());
    let plain_address = address("PANELKEEL_CUSTOMER_PLAIN_ADDRESS", "0.0.0.0:2082")?;
    let site = |service| Site {
        service,
        socket: env("PANELKEEL_SOCKET", panelkeel_proto::DEFAULT_SOCKET),
        tools: tools.clone(),
        tools_port: databases.port(),
        webmail: (service == Service::Mail).then(|| webmail::Program {
            socket: env("PANELKEEL_WEBMAIL_SOCKET", panelkeel_proto::session::WEBMAIL_SOCKET),
            root: env("PANELKEEL_WEBMAIL_ROOT", "/usr/share/panelkeel/webmail/public_html"),
            turns: webmail::Turns::default(),
        }),
    };
    tokio::try_join!(
        secure(site(Service::Customer), customers, tls.clone()),
        secure(site(Service::Admin), administrators, tls.clone()),
        secure(site(Service::Mail), mailboxes, tls.clone()),
        database_tools(site(Service::Customer), databases, tls.clone()),
        web_disks(dav(DavService::Disk, true)?, disks, Some(disk_tls)),
        // For clients that sign in without sending the password. The others are refused here.
        web_disks(dav(DavService::Disk, false)?, address("PANELKEEL_WEBDISK_PLAIN_ADDRESS", "0.0.0.0:2077")?, None),
        web_disks(dav(DavService::Calendars, true)?, calendars, Some(tls)),
        plain(address("PANELKEEL_CALENDARS_PLAIN_ADDRESS", "0.0.0.0:2079")?, calendars.port()),
        plain_customers(site(Service::Customer), plain_address, customers.port()),
        plain(address("PANELKEEL_ADMIN_PLAIN_ADDRESS", "0.0.0.0:2086")?, administrators.port()),
        plain(address("PANELKEEL_WEBMAIL_PLAIN_ADDRESS", "0.0.0.0:2095")?, mailboxes.port()),
    )?;
    Ok(())
}

type Stamp = [Option<(u64, SystemTime)>; 2];

/// What changes when somebody replaces the files.
fn stamp(files: &[String; 2]) -> Stamp {
    files.each_ref().map(|f| std::fs::metadata(f).ok().and_then(|m| Some((m.ino(), m.modified().ok()?))))
}

/// Takes a new certificate into use without a restart. A damaged one is
/// reported and the old one stays.
async fn follow(files: [String; 2], mut used: Stamp, tls: RustlsConfig) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = stamp(&files);
        if now == used {
            continue;
        }
        used = now;
        match tls.reload_from_pem_file(&files[0], &files[1]).await {
            Ok(()) => panelkeel_log::info!("the new TLS certificate is in use"),
            Err(e) => panelkeel_log::error!("the new TLS certificate cannot be used, so the old one stays: {e}"),
        }
    }
}

/// The place itself, and the same port over IPv6 if the administrator wants that.
/// With sockets of their own: IPv4 visitors would otherwise come with IPv6
/// addresses, which rules about addresses do not expect.
fn listen(address: SocketAddr) -> anyhow::Result<Vec<TcpListener>> {
    let open = |address: SocketAddr| -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        Ok(socket.into())
    };
    let mut all = vec![open(address).with_context(|| format!("listening on {address}"))?];
    if address.ip() == Ipv4Addr::UNSPECIFIED && env("PANELKEEL_IPV6", "0") == "1" {
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, address.port()));
        match open(v6) {
            Ok(l) => all.push(l),
            // Not a reason to leave everyone without the panel.
            Err(e) => panelkeel_log::error!("the panel does not answer on {v6}: {e}"),
        }
    }
    Ok(all)
}

async fn serve_tls(address: SocketAddr, tls: RustlsConfig, app: Router) -> anyhow::Result<()> {
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut servers = vec![];
    for listener in listen(address)? {
        servers.push(axum_server::from_tcp_rustls(listener, tls.clone())?.serve(app.clone()));
    }
    try_join_all(servers).await.with_context(|| format!("serving {address}")).map(drop)
}

async fn database_tools(site: Site, address: SocketAddr, tls: RustlsConfig) -> anyhow::Result<()> {
    let server = tools::Server { tools: site.tools.clone(), port: address.port(), site };
    let app = Router::new().fallback(tools::serve).with_state(Arc::new(server));
    panelkeel_log::info!("web tools for databases on https://{address}");
    serve_tls(address, tls, app).await
}

async fn web_disks(server: Arc<dav::Server>, address: SocketAddr, tls: Option<RustlsConfig>) -> anyhow::Result<()> {
    panelkeel_log::info!("{:?} on {address}", server.service);
    let app = Router::new().fallback(dav::serve).with_state(server);
    match tls {
        Some(tls) => serve_tls(address, tls, app).await,
        None => serve_plain(address, app).await,
    }
}

async fn secure(site: Site, address: SocketAddr, tls: RustlsConfig) -> anyhow::Result<()> {
    panelkeel_log::info!("{:?} on https://{address}", site.service);
    let app = Router::new().fallback(site::serve).with_state(Arc::new(site));
    serve_tls(address, tls, app).await
}

async fn serve_plain(address: SocketAddr, app: Router) -> anyhow::Result<()> {
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut servers = vec![];
    for listener in listen(address)? {
        servers.push(axum_server::from_tcp(listener)?.serve(app.clone()));
    }
    try_join_all(servers).await.with_context(|| format!("serving {address}")).map(drop)
}

/// The unencrypted ports only send the visitor to the encrypted one.
async fn plain(address: SocketAddr, secure_port: u16) -> anyhow::Result<()> {
    serve_plain(address, Router::new().fallback(redirect).with_state(secure_port)).await
}

/// Like `plain`, but Apache on this server also brings the calls of secret
/// addresses here, which customers' devices make to a website.
async fn plain_customers(site: Site, address: SocketAddr, secure_port: u16) -> anyhow::Result<()> {
    let app = Router::new().fallback(from_apache_or_redirect).with_state((Arc::new(site), secure_port));
    serve_plain(address, app).await
}

async fn from_apache_or_redirect(
    State((site, port)): State<(Arc<Site>, u16)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    if site::web_call(request.uri().path()).is_some() && site::visitor(request.headers(), peer.ip()) != peer.ip() {
        return site::serve(State(site), ConnectInfo(peer), request).await;
    }
    redirect(State(port), request.headers().clone(), request.uri().clone()).await
}

async fn redirect(State(port): State<u16>, headers: HeaderMap, uri: Uri) -> Response {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).and_then(host_name);
    let Some(host) = host else { return StatusCode::BAD_REQUEST.into_response() };
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let to = format!("https://{host}:{port}{path}");
    // 307 keeps the method and the body.
    (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to), (header::CACHE_CONTROL, "no-store".into())])
        .into_response()
}

/// Port 80 of a server whose profile has no web server: certificate authorities
/// ask here, and visitors find the panel or webmail.
async fn without_web_server() -> anyhow::Result<()> {
    let address = address("PANELKEEL_WITHOUT_WEB_SERVER_ADDRESS", "0.0.0.0:80")?;
    serve_plain(address, Router::new().fallback(challenge_or_redirect)).await
}

async fn challenge_or_redirect(request: Request) -> Response {
    if let Some(token) = request.uri().path().strip_prefix("/.well-known/acme-challenge/") {
        let good = !token.is_empty() && token.len() <= 200;
        let good = good && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let text = if good { std::fs::read(format!("{CHALLENGES}/{token}")).ok() } else { None };
        return match text {
            Some(text) => ([(header::CONTENT_TYPE, "application/octet-stream")], text).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let (headers, uri) = (request.headers().clone(), request.uri().clone());
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let port = if host.to_ascii_lowercase().starts_with("webmail.") { 2096 } else { 2083 };
    redirect(State(port), headers, uri).await
}

/// The host name without the port, if it is one.
fn host_name(host: &str) -> Option<&str> {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let inner = name.strip_prefix('[').and_then(|n| n.strip_suffix(']'));
    let good = match inner {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
    };
    good.then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_go_only_to_a_host_name() {
        assert_eq!(host_name("server.example:2082"), Some("server.example"));
        assert_eq!(host_name("[::1]:2082"), Some("[::1]"));
        for bad in ["", ":2082", "a@b", "a/b", "a b", "[x]:1", "a:b"] {
            assert_eq!(host_name(bad), None, "{bad}");
        }
    }
}
