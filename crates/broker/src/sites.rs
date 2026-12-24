//! The Apache sites and the PHP-FPM pool of each account, on Debian and Ubuntu.
//!
//! Other layouts get their own [`Layout`]. Every value written here has passed
//! `validate`, so none can contain quotes, spaces or line breaks.

use crate::accounts::notices;
use crate::apps::{self, Route};
use crate::certificates;
use crate::system::{self, MIN_UID, run};
use crate::web;
use panelkeel_places::here;
use panelkeel_proto::accounts::Notice;
use panelkeel_proto::domains::{Redirect, Www};
use panelkeel_proto::ssl::{KeyKind, Subject};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

/// Keys and installed certificates. Only root can open this directory.
const PRIVATE: &str = "/var/lib/panelkeel/ssl";
/// The only way to PHP that Apache may open, see `crates/gate`.
const GATE: &str = "/run/panelkeel-gate.sock";
pub(crate) const GATE_USER: &str = "panelkeel-gate";
/// Answers for certificate authorities. The web server's user can read it.
pub const CHALLENGES: &str = "/var/lib/panelkeel-challenges";

/// What the web server shows for one account.
#[derive(Debug, Clone, PartialEq)]
pub struct Site {
    pub user: String,
    pub home: String,
    pub suspended: bool,
    /// The month's traffic is used up.
    pub over_limit: bool,
    /// Whose pages show while the website is closed.
    pub owner: String,
    pub php: web::Php,
    /// The one of the main domain comes first.
    pub websites: Vec<Website>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Website {
    /// `*.` at its beginning makes a wildcard.
    pub name: String,
    /// Other domains that show the same website.
    pub aliases: Vec<String>,
    pub docroot: String,
    /// Shown instead of it: the files of a web application.
    pub shows: Option<String>,
    /// Whether scripts see the website's name instead of the one that the visitor used.
    pub canonical: bool,
    pub redirects: Vec<Redirect>,
    pub web: web::Settings,
    /// Without it, the site answers only on port 80.
    pub tls: Option<Tls>,
    /// Blocked visitors and the web application firewall.
    pub security: crate::security::Site,
    pub apps: Vec<Route>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tls {
    pub key_id: String,
    /// The site's certificate, then its chain.
    pub certificates: String,
}

impl Tls {
    /// Files are named after their content, so a site always points to a key
    /// and a certificate that belong together, also after a crash.
    fn certificate_path(&self, user: &str) -> PathBuf {
        let hash = Sha256::digest(format!("{} {}", self.key_id, self.certificates));
        let name: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
        account_dir(user).join(name + ".crt")
    }
}

impl Website {
    fn is_wildcard(&self) -> bool {
        self.name.starts_with("*.")
    }

    /// Every name that the site answers to.
    pub fn names(&self) -> Vec<String> {
        let one = |n: &String| [Some(n.clone()), (!n.starts_with("*.")).then(|| format!("www.{n}"))];
        std::iter::once(&self.name).chain(&self.aliases).flat_map(one).flatten().collect()
    }
}

fn account_dir(user: &str) -> PathBuf {
    Path::new(PRIVATE).join("accounts").join(user)
}

pub fn key_path(user: &str, key_id: &str) -> PathBuf {
    account_dir(user).join(format!("{key_id}.key"))
}

static LOGS: LazyLock<String> = LazyLock::new(|| format!("{}/domlogs", here().apache_logs));

struct Layout {
    apache_test: (&'static str, &'static [&'static str]),
    apache_service: (&'static str, &'static str, rustix::process::Signal),
    apache_base: PathBuf,
    sites: PathBuf,
    logs: PathBuf,
    group: &'static str,
    /// Oldest first, and never empty.
    php: Vec<Php>,
}

/// One installed version of PHP-FPM.
struct Php {
    version: String,
    test: String,
    service: String,
    pid: String,
    pools: PathBuf,
    /// The distribution's file, which administrators change.
    settings: PathBuf,
    /// Ours, read after it.
    more: PathBuf,
}

/// Every version whose service is installed beside the others, as the packages
/// of Debian and Ubuntu and those of packages.sury.org do it. Oldest first.
fn php() -> Vec<Php> {
    if here().is_red_hat() {
        return php_of_red_hat().into_iter().collect();
    }
    let number = |v: &str| v.split_once('.').and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)));
    let mut found: Vec<_> = fs::read_dir("/etc/php")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|d| d.path().join("fpm/pool.d").is_dir())
        .filter_map(|d| d.file_name().into_string().ok())
        .filter(|v| Path::new(&format!("/usr/sbin/php-fpm{v}")).exists())
        .filter(|v| !panelkeel_software::holds::is_held(v))
        .filter_map(|v| Some((number(&v)?, v)))
        .collect();
    found.sort();
    let make = |version: String| {
        let folder = PathBuf::from(format!("/etc/php/{version}/fpm"));
        Php {
            test: format!("php-fpm{version}"),
            service: format!("php{version}-fpm"),
            pid: format!("/run/php/php{version}-fpm.pid"),
            pools: folder.join("pool.d"),
            settings: folder.join("php.ini"),
            more: folder.join("conf.d/99-panelkeel.ini"),
            version,
        }
    };
    found.into_iter().map(|(_, v)| make(v)).collect()
}

/// These systems have one version, in the usual places of PHP and without a number in its names.
fn php_of_red_hat() -> Option<Php> {
    const PROGRAM: &str = "/usr/sbin/php-fpm";
    // The version of a program that was replaced is asked for again.
    static KNOWN: Mutex<Option<(SystemTime, String)>> = Mutex::new(None);
    let changed = fs::metadata(PROGRAM).ok()?.modified().ok()?;
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if known.as_ref().is_none_or(|(time, _)| *time != changed) {
        let out = Command::new(PROGRAM).arg("-v").env_clear().stdin(Stdio::null()).output().ok()?;
        // “PHP 8.0.30 (fpm-fcgi) …”
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut numbers = text.strip_prefix("PHP ")?.split('.');
        *known = Some((changed, format!("{}.{}", numbers.next()?, numbers.next()?)));
    }
    Some(Php {
        version: known.as_ref()?.1.clone(),
        test: PROGRAM.into(),
        service: "php-fpm".into(),
        pid: "/run/php-fpm/php-fpm.pid".into(),
        pools: "/etc/php-fpm.d".into(),
        settings: "/etc/php.ini".into(),
        more: "/etc/php.d/99-panelkeel.ini".into(),
    })
}

/// The command of a version.
pub(crate) fn php_program(version: &str) -> String {
    if here().is_red_hat() { "/usr/bin/php".into() } else { format!("/usr/bin/php{version}") }
}

/// Whether an extension of PHP is installed. The names of files begin with a number on some systems.
fn has_extension(version: &str, name: &str) -> bool {
    if !here().is_red_hat() {
        return Path::new("/etc/php").join(version).join("mods-available").join(format!("{name}.ini")).exists();
    }
    let ending = format!("-{name}.ini");
    fs::read_dir("/etc/php.d")
        .into_iter()
        .flatten()
        .flatten()
        .any(|f| f.file_name().to_string_lossy().ends_with(&ending))
}

/// Oldest first.
pub fn php_versions() -> Vec<String> {
    php().into_iter().map(|p| p.version).collect()
}

/// Finds Apache and PHP-FPM, or nothing if either is missing.
fn layout() -> Option<Layout> {
    let h = here();
    if !Path::new(h.apache_conf).is_dir() || !Path::new("/usr/sbin").join(h.apache_control).exists() {
        return None;
    }
    let php = Some(php()).filter(|p| !p.is_empty())?;
    Some(Layout {
        apache_test: (h.apache_control, &["configtest"]),
        apache_service: (h.apache_service, h.apache_pid, rustix::process::Signal::USR1),
        apache_base: Path::new(h.apache_conf).join("panelkeel.conf"),
        sites: Path::new(h.apache_root).join("panelkeel-sites"),
        logs: (&*LOGS).into(),
        group: h.apache_user,
        php,
    })
}

/// Directives that customers may use in .htaccess. The FileInfo class as a
/// whole is not allowed: SetHandler and SetEnv could reach another account's
/// PHP or change PHP's own limits. Others are ignored, so that a site moved
/// from elsewhere still loads.
const HTACCESS: &str = "RewriteEngine RewriteBase RewriteCond RewriteRule RewriteOptions Redirect RedirectMatch \
ErrorDocument Header RequestHeader AddType AddCharset AddDefaultCharset AddEncoding AddLanguage DefaultType ForceType \
FileETag AcceptPathInfo AddOutputFilterByType SetEnvIf SetEnvIfNoCase BrowserMatch";

/// The first site of a port answers for unknown names. Without these two, that
/// would be a customer's site, with that customer's certificate.
const APACHE_BASE: &str = "# Written by the panel. Changes here are overwritten.
# PHP would accept these from a request's environment and override its limits.
ProxyFCGISetEnvIf \"true\" \"!PHP_ADMIN_VALUE\"
ProxyFCGISetEnvIf \"true\" \"!PHP_VALUE\"
# Like Apache's \"combined\", with the bytes that were really sent.
LogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" panelkeel
<Directory /var/lib/panelkeel-challenges>
    Options None
    AllowOverride None
    ForceType text/plain
    Require all granted
</Directory>
# The history of a website's code. Comes after the customer's own .htaccess.
<DirectoryMatch \"/\\.git(/|$)\">
    Require all denied
</DirectoryMatch>
<Directory /var/lib/panelkeel-pages>
    Options None
    AllowOverride None
    Require all granted
</Directory>
<Directory /usr/local/cpanel/img-sys>
    Options None
    AllowOverride None
    Require all granted
</Directory>
<VirtualHost *:80>
    ServerName panelkeel-default.invalid
    # For the certificate of the server's own name.
    RewriteEngine On
    RewriteCond /var/lib/panelkeel-challenges/$1 -f
    RewriteRule \"^/\\.well-known/acme-challenge/([A-Za-z0-9_-]+)$\" /var/lib/panelkeel-challenges/$1 [END]
    Alias /panelkeel-page/ /var/lib/panelkeel-pages/root/
    Alias /img-sys/ /usr/local/cpanel/img-sys/
    ErrorDocument 404 /panelkeel-page/default-http.html
    RedirectMatch 404 \"^(?!/panelkeel-page/|/img-sys/)\"
</VirtualHost>
<IfModule ssl_module>
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    SSLHonorCipherOrder off
    SSLSessionTickets off
    <VirtualHost *:443>
        ServerName panelkeel-default.invalid
        Alias /panelkeel-page/ /var/lib/panelkeel-pages/root/
        Alias /img-sys/ /usr/local/cpanel/img-sys/
        ErrorDocument 404 /panelkeel-page/default-https.html
        RedirectMatch 404 \"^(?!/panelkeel-page/|/img-sys/)\"
        SSLEngine on
        SSLCertificateFile /var/lib/panelkeel/ssl/default.crt
        SSLCertificateKeyFile /var/lib/panelkeel/ssl/default.key
    </VirtualHost>
</IfModule>
";

fn apache_base() -> String {
    format!("{APACHE_BASE}IncludeOptional {}/panelkeel-sites/*.conf\n", here().apache_root)
}

const PHP_SETTINGS: &str = "; Written by the panel. Changes here are overwritten.
; Accounts share one opcode cache, so check permissions on every use.
opcache.validate_permission=1
; A website's own .user.ini counts after seconds, not after five minutes.
user_ini.cache_ttl=10
";

const WRITTEN: &str = "# Written by the panel. Changes here are overwritten.\n";

/// Two files. Apache takes the first site that fits a name, so wildcards must
/// come after every other site, and the longest of them first.
fn vhosts(s: &Site, versions: &[String], logs: &Path) -> (String, Option<String>) {
    let write = |websites: &[&Website]| {
        let mut text = WRITTEN.to_owned();
        for w in websites {
            text += &block(s, w, versions, logs, false);
            if w.tls.is_some() {
                text += &format!("<IfModule ssl_module>\n{}</IfModule>\n", block(s, w, versions, logs, true));
            }
        }
        text
    };
    let (mut wild, plain): (Vec<&Website>, Vec<&Website>) = s.websites.iter().partition(|w| w.is_wildcard());
    wild.sort_by_key(|w| std::cmp::Reverse(w.name.len()));
    (write(&plain), (!wild.is_empty()).then(|| write(&wild)))
}

/// The site on port 443, as the API shows it.
pub fn secure_block(s: &Site, w: &Website) -> String {
    block(s, w, &php_versions(), Path::new(&*LOGS), true)
}

/// Where Apache logs the visits of a website.
pub fn log_path(name: &str) -> String {
    format!("{}/{}", *LOGS, name.replace('*', "_wildcard_"))
}

/// Every address answers with the same page.
fn closed(owner: &str, notice: Notice, secure: bool) -> String {
    let (address, folder) = (notices::ADDRESS, notices::FOLDER);
    let page = notices::file(notice, secure);
    format!(
        "    Alias {address} {folder}/{owner}/
    Alias /img-sys/ {}/
    ErrorDocument 503 {address}{page}
    RedirectMatch 503 \"^(?!{address}|/img-sys/)\"
",
        notices::PICTURES
    )
}

fn block(s: &Site, w: &Website, versions: &[String], logs: &Path, secure: bool) -> String {
    let Site { user, home, .. } = s;
    let docroot = w.shows.as_ref().unwrap_or(&w.docroot);
    let logs = logs.display();
    let (port, suffix) = if secure { (443, "-ssl_log") } else { (80, "") };
    // Apache allows wildcards only in aliases.
    let name = w.name.replace('*', "_wildcard_");
    let main = s.websites.first().map_or(&w.name, |m| &m.name);
    let mut text = format!("<VirtualHost *:{port}>\n    ServerName {name}\n");
    for alias in w.names().iter().filter(|n| **n != name) {
        text += &format!("    ServerAlias {alias}\n");
    }
    if w.canonical && !w.is_wildcard() {
        text += "    UseCanonicalName On\n";
    }
    // One error log per account, because Apache holds every log open.
    text += &format!(
        "    DocumentRoot \"{docroot}\"
    ErrorLog \"{logs}/{main}-error\"
    CustomLog \"{logs}/{name}{suffix}\" panelkeel
"
    );
    if let (true, Some(tls)) = (secure, &w.tls) {
        text += &format!(
            "    SSLEngine on
    SSLCertificateFile \"{}\"
    SSLCertificateKeyFile \"{}\"
",
            tls.certificate_path(user).display(),
            key_path(user, &tls.key_id).display()
        );
    }
    if s.suspended {
        text += &closed(&s.owner, Notice::Suspended, secure);
    } else if s.over_limit {
        text += &closed(&s.owner, Notice::Traffic, secure);
    } else {
        text += &w.security.directives();
        let redirects = redirects(w, secure) + &web::hotlinks(w);
        if !secure || !redirects.is_empty() {
            text += "    RewriteEngine On\n";
        }
        if !secure {
            // Runs before the customer's own rewrites. Files that the panel did
            // not publish still come from the site, for customers with their own client.
            text += &format!(
                "    RewriteCond {CHALLENGES}/$1 -f
    RewriteRule \"^/\\.well-known/acme-challenge/([A-Za-z0-9_-]+)$\" {CHALLENGES}/$1 [END]
"
            );
        }
        text += &redirects;
        // Devices call their secret address at any website of this server. Before the
        // apps, because the first one that fits counts.
        text += &format!(
            "    <IfModule proxy_http_module>
        ProxyPass \"/{0}/\" \"http://127.0.0.1:2082/{0}/\" retry=0
    </IfModule>
",
            panelkeel_proto::dynamic::PATH
        );
        text += &apps::configuration(&w.apps, secure);
        // The home directory's section also covers the folders on the way to the
        // document root, which the customer could replace by links.
        text += &format!(
            "    <Directory \"{home}\">
        Options SymLinksIfOwnerMatch
        AllowOverride None
    </Directory>
    <Directory \"{docroot}\">
        AllowOverride AuthConfig Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch Nonfatal=Override
        AllowOverrideList {HTACCESS}
        DirectoryIndex {}
        Require all granted
    </Directory>
",
            s.php.index.join(" ")
        );
        text += web::ERROR_PAGES;
        if let Some(pool) = web::pool_of(s, w, versions) {
            let endings = web::endings(s).collect::<Vec<_>>().join("|");
            text += &format!(
                "    # Evaluated after every .htaccess, which may not use this directive.
    ProxyFCGISetEnvIf \"true\" PANELKEEL_POOL \"{pool}\"
    <FilesMatch \"\\.({endings})$\">
        <If \"-f %{{REQUEST_FILENAME}}\">
            SetHandler \"proxy:unix:{GATE}|fcgi://localhost\"
        </If>
    </FilesMatch>
"
            );
        }
    }
    text + "</VirtualHost>\n"
}

/// The website's redirects, the longest path first. `domains` has checked
/// that no value can end a quoted text or begin a variable.
fn redirects(w: &Website, secure: bool) -> String {
    let mut all: Vec<&Redirect> = w.redirects.iter().collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.path.len()));
    let mut text = String::new();
    for r in all {
        let path = r.path.trim_end_matches('/');
        // From http to https on the same place: without this it would never end.
        let target = r.target.trim_end_matches('/').strip_prefix("https://");
        let same = |t: &str| t.strip_suffix(path).is_some_and(|host| w.names().iter().any(|n| n == host));
        if secure && target.is_some_and(same) {
            continue;
        }
        let www = match r.www {
            Www::Both => "(www\\.)?",
            Www::Without => "",
            Www::Only => "www\\.",
        };
        let from = regex::escape(path);
        let to = r.target.replace('%', "\\%");
        let (from, to, flags) = match (r.wildcard, path.is_empty()) {
            (true, _) => (format!("^{from}(/.*)?$"), to.trim_end_matches('/').to_owned() + "$1", ""),
            (false, true) => ("^/$".into(), to, ",NE"),
            (false, false) => (format!("^{from}/?$"), to, ",NE"),
        };
        text += &format!(
            "    RewriteCond %{{HTTP_HOST}} \"^{www}{}(:[0-9]+)?$\" [NC]
    RewriteRule \"{from}\" \"{to}\" [R={},L{flags}]
",
            regex::escape(&r.domain),
            if r.permanent { 301 } else { 302 },
        );
    }
    text
}

/// Files changed by one update, so that a refused configuration can be undone.
#[derive(Default)]
pub(crate) struct Changes(Vec<(PathBuf, Option<Vec<u8>>, u32)>);

impl Changes {
    /// `None` removes the file. Returns whether anything changed.
    pub(crate) fn set(&mut self, path: &Path, text: Option<&str>) -> io::Result<bool> {
        self.set_mode(path, text, 0o644)
    }

    /// For files with names that other accounts must not learn.
    fn set_private(&mut self, path: &Path, text: Option<&str>) -> io::Result<bool> {
        self.set_mode(path, text, 0o600)
    }

    fn set_mode(&mut self, path: &Path, text: Option<&str>, mode: u32) -> io::Result<bool> {
        let old = match fs::read(path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if old.as_deref() == text.map(str::as_bytes) {
            return Ok(false);
        }
        self.0.push((path.to_owned(), old, mode));
        put(path, text.map(str::as_bytes), mode)?;
        Ok(true)
    }

    pub(crate) fn undo(self) {
        for (path, old, mode) in self.0.into_iter().rev() {
            if let Err(e) = put(&path, old.as_deref(), mode) {
                panelkeel_log::error!("could not restore {}: {e}", path.display());
            }
        }
    }
}

fn put(path: &Path, content: Option<&[u8]>, mode: u32) -> io::Result<()> {
    let what = if content.is_some() { "write" } else { "delete" };
    panelkeel_log::debug!("{what} {}", path.display());
    let Some(content) = content else { return fs::remove_file(path) };
    let mut tmp = path.as_os_str().to_owned();
    // The web server reads only *.conf and *.ini, so it never sees this name.
    tmp.push(".new");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

/// Writes a file that only root can read, in a directory that only root can open.
pub fn put_private(path: &Path, text: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    put(path, Some(text.as_bytes()), 0o600)
}

/// A file in the server's own certificate storage.
pub fn system_path(name: &str) -> PathBuf {
    Path::new(PRIVATE).join("system").join(name)
}

/// Whether Apache is set up to answer over HTTPS.
pub fn https_ready() -> bool {
    has_module("ssl")
}

/// Whether a module of the web server is in use.
pub fn has_module(name: &str) -> bool {
    layout().is_some() && module_is_on(name)
}

/// The same without a look at PHP.
pub(crate) fn module_is_on(name: &str) -> bool {
    let h = here();
    if !h.is_red_hat() {
        return Path::new(h.apache_root).join(format!("mods-enabled/{name}.load")).exists();
    }
    // Several modules share a file here.
    let line = format!("LoadModule {name}_module ");
    let files = fs::read_dir(Path::new(h.apache_root).join("conf.modules.d")).into_iter().flatten().flatten();
    files
        .map(|f| f.path())
        .filter(|f| f.extension().is_some_and(|e| e == "conf"))
        .any(|f| fs::read_to_string(f).is_ok_and(|t| t.lines().any(|l| l.starts_with(&line))))
}

fn default_certificate() -> io::Result<()> {
    let (certificate, key_file) = (Path::new(PRIVATE).join("default.crt"), Path::new(PRIVATE).join("default.key"));
    if certificate.exists() && key_file.exists() {
        return Ok(());
    }
    let subject = Subject { domains: vec!["panelkeel-default.invalid".into()], ..Subject::default() };
    let key = certificates::generate_key(KeyKind::P256).map_err(io::Error::other)?;
    let made = certificates::self_signed(&subject, &key).map_err(io::Error::other)?;
    put_private(&key_file, &key.text)?;
    put_private(&certificate, &certificates::join(&[made]))
}

/// Loads a key and certificate into OpenSSL, the library that Apache uses.
/// Apache's own test does not read them, and Apache stops if they do not work.
fn try_certificate(certificate: &Path, key: &Path) -> io::Result<()> {
    let socket = Path::new(PRIVATE).join("trial.sock");
    let mut child = Command::new("timeout")
        .args(["10", "openssl", "s_server", "-unlink", "-unix"])
        .arg(&socket)
        .arg("-cert")
        .arg(certificate)
        .arg("-cert_chain")
        .arg(certificate)
        .arg("-key")
        .arg(key)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // It says this once the certificate is loaded, and ends if that fails.
    let ready = child
        .stdout
        .take()
        .is_some_and(|out| io::BufReader::new(out).lines().map_while(Result::ok).any(|l| l.starts_with("ACCEPT")));
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        // Not a forced end, so that timeout passes it on to openssl.
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    child.wait()?;
    let _ = fs::remove_file(&socket);
    if ready { Ok(()) } else { Err(io::Error::other("OpenSSL does not accept the certificate or its key")) }
}

/// The same for a certificate that is not in a file yet.
pub(crate) fn try_pair(certificates: &str, key: &str) -> io::Result<()> {
    let (certificate, key_file) = (Path::new(PRIVATE).join("trial.crt"), Path::new(PRIVATE).join("trial.key"));
    let result = put_private(&certificate, certificates)
        .and_then(|()| put_private(&key_file, key))
        .and_then(|()| try_certificate(&certificate, &key_file));
    let _ = fs::remove_file(&certificate);
    let _ = fs::remove_file(&key_file);
    result
}

/// Publishes the sites that answer for names without a website.
pub(crate) fn prepare() -> io::Result<()> {
    let Some(l) = layout() else { return Ok(()) };
    fs::create_dir_all(&l.sites)?;
    fs::create_dir_all(&l.logs)?;
    default_certificate()?;
    let mut changes = Changes::default();
    let mut change = || {
        if changes.set(&l.apache_base, Some(&apache_base()))? {
            run(l.apache_test.0, l.apache_test.1, None)?;
            let (name, pid, signal) = l.apache_service;
            reload(name, pid, signal)?;
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
    }
    result
}

/// Removes the account's certificates that no site uses. Keys stay: they belong to the account's storage.
fn sweep(user: &str, keep: &[PathBuf]) {
    for path in fs::read_dir(account_dir(user)).into_iter().flatten().flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "crt") && !keep.contains(&path) {
            let _ = fs::remove_file(path);
        }
    }
}

/// How many websites Apache can log. It ends if it cannot open every log.
pub fn website_room() -> usize {
    let limit = || {
        let pid = fs::read_to_string(layout()?.apache_service.1).ok()?;
        let limits = fs::read_to_string(format!("/proc/{}/limits", pid.trim())).ok()?;
        limits.lines().find_map(|l| l.strip_prefix("Max open files"))?.split_whitespace().next()?.parse::<usize>().ok()
    };
    // Two logs for each website, and a quarter for everything else.
    limit().map_or(usize::MAX, |files| files / 8 * 3)
}

pub(crate) fn reload(service: &str, pid_file: &str, signal: rustix::process::Signal) -> io::Result<()> {
    if Path::new("/run/systemd/system").exists() {
        // One that an administrator or the server's profile switched off stays off. A failed one starts again.
        let how = if system::is_switched_off(service) { "try-reload-or-restart" } else { "reload-or-restart" };
        return run("systemctl", [how, service], None);
    }
    // Without systemd: signal a running service, and leave a stopped one alone.
    let pid = fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse().ok());
    if let Some(pid) = pid.and_then(rustix::process::Pid::from_raw) {
        match rustix::process::kill_process(pid, signal) {
            // A file left behind by a service that is no longer running.
            Err(rustix::io::Errno::SRCH) => {}
            result => result?,
        }
    }
    Ok(())
}

/// Publishes the site, or updates it. `Ok(false)` means there is no web server.
pub fn publish(site: &Site) -> io::Result<bool> {
    publish_all(std::slice::from_ref(site))
}

/// Publishes many sites with one test and one reload.
pub fn publish_all(sites: &[Site]) -> io::Result<bool> {
    let Some(l) = layout() else { return Ok(false) };
    for site in sites.iter().filter(|s| !s.suspended) {
        open_to_web_server(site, l.group)?;
        web::make_log_folder(&site.user, &site.home)?;
    }
    fs::create_dir_all(&l.sites)?;
    fs::create_dir_all(&l.logs)?;
    default_certificate()?;
    let versions: Vec<String> = l.php.iter().map(|p| p.version.clone()).collect();
    let (mut used, mut new, mut plans) = (Vec::new(), Vec::new(), Vec::new());
    for site in sites {
        for tls in site.websites.iter().filter_map(|w| w.tls.as_ref()) {
            let path = tls.certificate_path(&site.user);
            if !path.exists() {
                new.push((path.clone(), site, tls));
            }
            used.push(path);
        }
        let (plain, wild) = vhosts(site, &versions, &l.logs);
        let pools = if site.suspended { BTreeMap::new() } else { web::pools(site, &versions) };
        plans.push(Plan { user: &site.user, plain: Some(plain), wild, pools });
    }
    let result = new
        .iter()
        .try_for_each(|(path, site, tls)| {
            put_private(path, &tls.certificates)?;
            try_certificate(path, &key_path(&site.user, &tls.key_id))
        })
        .and_then(|()| apply(&l, &plans));
    if result.is_err() {
        for (path, ..) in &new {
            let _ = fs::remove_file(path);
        }
    } else {
        sites.iter().for_each(|site| sweep(&site.user, &used));
    }
    result.map(|()| true)
}

/// The settings that an administrator can change for one version.
pub fn php_settings(version: &str) -> io::Result<String> {
    match php().into_iter().find(|p| p.version == version) {
        Some(p) => fs::read_to_string(p.settings),
        None => Err(io::ErrorKind::NotFound.into()),
    }
}

pub fn set_php_settings(version: &str, text: &str) -> io::Result<()> {
    let p = php().into_iter().find(|p| p.version == version).ok_or(io::ErrorKind::NotFound)?;
    let mut changes = Changes::default();
    let result = changes
        .set(&p.settings, Some(text))
        .and_then(|changed| if changed { p.check().and_then(|()| p.reload()) } else { Ok(()) });
    if result.is_err() {
        changes.undo();
        let _ = p.reload();
    }
    result
}

/// Takes the account's websites away and keeps its certificates and keys.
pub(crate) fn take_down(user: &str) -> io::Result<()> {
    match layout() {
        // The settings of all websites name it, also when the first account of a server fails.
        Some(l) => default_certificate()
            .and_then(|()| apply(&l, &[Plan { user, plain: None, wild: None, pools: BTreeMap::new() }])),
        None => Ok(()),
    }
}

/// The folder with the account's certificates and keys.
pub(crate) fn key_folder(user: &str) -> PathBuf {
    account_dir(user)
}

/// Also deletes the account's keys, once no site needs them.
pub fn withdraw(user: &str) -> io::Result<()> {
    take_down(user)?;
    match fs::remove_dir_all(account_dir(user)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Logs hold the addresses of visitors, so they go with the website.
pub fn remove_logs(websites: &[String]) -> io::Result<()> {
    // Logrotate moves older logs to the second folder.
    ["", "old"].iter().try_for_each(|folder| remove_logs_in(&Path::new(&*LOGS).join(folder), websites))
}

/// Gives the logs of websites their new names. Those that exist already stay as they are.
pub(crate) fn rename_logs<'a>(websites: impl Iterator<Item = (&'a String, &'a String)>) -> io::Result<()> {
    let file = |name: &str| name.replace('*', "_wildcard_");
    let websites: Vec<(String, String)> = websites.map(|(from, to)| (file(from), file(to))).collect();
    for folder in [Path::new(&*LOGS).to_path_buf(), Path::new(&*LOGS).join("old")] {
        let found = match fs::read_dir(&folder) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            files => files?,
        };
        for name in found.flatten().filter_map(|f| f.file_name().into_string().ok()) {
            let base = log_base(&name);
            let new = websites.iter().find_map(|(from, to)| {
                let end = base.strip_prefix(from)?;
                ["", "-error", "-ssl_log"].contains(&end).then(|| format!("{to}{}", &name[from.len()..]))
            });
            if let Some(new) = new.map(|n| folder.join(n)).filter(|n| !n.exists()) {
                fs::rename(folder.join(&name), new)?;
            }
        }
    }
    Ok(())
}

/// Older logs have a number at the end, and may be compressed.
fn log_base(name: &str) -> &str {
    let base = name.strip_suffix(".gz").unwrap_or(name);
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    base.rsplit_once('.').filter(|(_, n)| number(n)).map_or(base, |(b, _)| b)
}

fn remove_logs_in(folder: &Path, websites: &[String]) -> io::Result<()> {
    let mut logs = Vec::new();
    for name in websites {
        let name = name.replace('*', "_wildcard_");
        logs.extend([format!("{name}-error"), format!("{name}-ssl_log"), name]);
    }
    let files = match fs::read_dir(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        files => files?,
    };
    for file in files.flatten() {
        let name = file.file_name();
        let Some(name) = name.to_str() else { continue };
        let base = log_base(name);
        if logs.iter().any(|l| l == base) {
            fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

/// What the files of one account become. Nothing removes them.
struct Plan<'a> {
    user: &'a str,
    plain: Option<String>,
    wild: Option<String>,
    /// By version of PHP.
    pools: BTreeMap<String, String>,
}

impl Php {
    fn check(&self) -> io::Result<()> {
        run(&self.test, ["--test"], None)
    }

    fn reload(&self) -> io::Result<()> {
        reload(&self.service, &self.pid, rustix::process::Signal::USR2)
    }

    fn running(&self) -> bool {
        let pid = fs::read_to_string(&self.pid).ok().and_then(|t| t.trim().parse::<u32>().ok());
        pid.is_some_and(|p| Path::new(&format!("/proc/{p}")).exists())
    }

    /// Waits until the service has opened the sockets of its new pools, so that
    /// Apache never sends a visitor to one that does not exist yet.
    fn wait_for(&self, sockets: &[String]) -> io::Result<()> {
        for _ in 0..200 {
            if !self.running() || sockets.iter().all(|s| Path::new(s).exists()) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Err(io::Error::other(format!("{} did not open its sockets", self.service)))
    }

    fn wait_until_closed(&self, pool: &str) {
        let socket = format!("/run/php/{pool}.sock");
        for _ in 0..200 {
            if !self.running() || !Path::new(&socket).exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panelkeel_log::warn!("{} did not close {socket}", self.service);
    }
}

/// Sockets that a file of pools opens.
fn sockets(pools: &str) -> impl Iterator<Item = String> {
    pools.lines().filter_map(|l| l.strip_prefix("listen = ")).map(str::to_owned)
}

/// Adds, changes or removes files that only PHP reads, and the pool of one
/// purpose. It runs in the version that has most of these extensions, the
/// newest of several. `false` means that there is no PHP.
pub(crate) fn php_pool(
    name: &str,
    pool: Option<&str>,
    files: &[(&Path, &str)],
    extensions: &[&str],
) -> io::Result<bool> {
    let all = php();
    let has = |p: &&Php| extensions.iter().filter(|e| has_extension(&p.version, e)).count();
    let Some(best) = all.iter().max_by_key(has) else { return Ok(false) };
    let mut changes = Changes::default();
    let mut reloaded = Vec::new();
    let mut change = || -> io::Result<()> {
        for (path, text) in files {
            changes.set(path, Some(text))?;
        }
        let file = format!("{name}.conf");
        let others = all.iter().filter(|p| p.version != best.version).map(|p| (p, None));
        for (php, pool) in others.chain([(best, pool)]) {
            // It may hold a password.
            if changes.set_private(&php.pools.join(&file), pool)? {
                php.check()?;
                reloaded.push(php);
                php.reload()?;
                if pool.is_none() {
                    // Two versions cannot listen at the same place.
                    php.wait_until_closed(name);
                }
            }
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
        reload_again(&reloaded);
    }
    result.map(|()| true)
}

fn reload_again(services: &[&Php]) {
    for php in services {
        if let Err(e) = php.reload() {
            panelkeel_log::error!("{} could not be reloaded after an undone change: {e}", php.service);
        }
    }
}

/// Whether the services have read everything that is in their files. Not known at the start: the panel can have been
/// stopped after it wrote a file and before it told the service, and the file shows no change the next time.
static READ: AtomicBool = AtomicBool::new(false);

fn apply(l: &Layout, plans: &[Plan]) -> io::Result<()> {
    let unsure = !READ.load(Ordering::Relaxed);
    let mut changes = Changes::default();
    let mut reloaded = Vec::new();
    let mut change = || -> io::Result<()> {
        // Versions with new or changed pools, and those that only lose some.
        let (mut first, mut last) = (Vec::new(), Vec::new());
        for php in &l.php {
            let mut changed = changes.set(&php.more, Some(PHP_SETTINGS))? || unsure;
            let mut opened = Vec::new();
            for plan in plans {
                let pools = plan.pools.get(&php.version).map(String::as_str);
                if changes.set(&php.pools.join(format!("panelkeel-{}.conf", plan.user)), pools)? || unsure {
                    changed = true;
                    opened.extend(pools.into_iter().flat_map(sockets));
                }
            }
            match (changed, opened.is_empty()) {
                (false, _) => {}
                (true, false) => first.push((php, opened)),
                (true, true) => last.push(php),
            }
        }
        let mut apache = changes.set(&l.apache_base, Some(&apache_base()))? || unsure;
        for Plan { user, plain, wild, .. } in plans {
            apache |= changes.set_private(&l.sites.join(format!("{user}.conf")), plain.as_deref())?;
            // Apache reads the files in the order of their names, so this comes after every account.
            apache |= changes.set_private(&l.sites.join(format!("~{user}.conf")), wild.as_deref())?;
        }
        // Everything is checked before anything is reloaded.
        for php in first.iter().map(|(p, _)| p).chain(&last) {
            php.check()?;
        }
        if apache {
            run(l.apache_test.0, l.apache_test.1, None)?;
        }
        // New pools open before Apache uses them, and old ones close after it.
        for (php, opened) in &first {
            reloaded.push(*php);
            php.reload()?;
            php.wait_for(opened)?;
        }
        if apache {
            let (name, pid, signal) = l.apache_service;
            reload(name, pid, signal)?;
            if !last.is_empty() {
                // Apache takes visitors with its old settings until it has read the new ones.
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        for php in last {
            reloaded.push(php);
            php.reload()?;
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
        // Apache still has its old sites. PHP must get its old pools back.
        reload_again(&reloaded);
    } else {
        READ.store(true, Ordering::Relaxed);
    }
    result
}

/// Changes one of the panel's own files for Apache, or leaves the old one if
/// Apache does not accept it.
pub(crate) fn apply_file(path: &Path, text: &str) -> io::Result<()> {
    let Some(l) = layout() else { return Err(io::Error::other("there is no web server")) };
    let mut changes = Changes::default();
    let mut change = || -> io::Result<()> {
        if changes.set(path, Some(text))? {
            run(l.apache_test.0, l.apache_test.1, None)?;
            reload(l.apache_service.0, l.apache_service.1, l.apache_service.2)?;
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
    }
    result
}

/// Changes a file of settings that an administrator chose, or leaves the old one. Such settings can
/// pass the test and still end the web server, for example with a port that another program has. So
/// this looks for a moment whether it goes on.
pub(crate) fn apply_server_file(path: &Path, text: Option<&str>, anew: bool) -> io::Result<()> {
    let Some(l) = layout() else {
        return if text.is_none() { Ok(()) } else { Err(io::Error::other("there is no web server")) };
    };
    let (service, pid_file, signal) = l.apache_service;
    let runs = || {
        let pid = fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse::<u32>().ok());
        pid.is_some_and(|pid| Path::new(&format!("/proc/{pid}")).exists())
    };
    let systemd = Path::new("/run/systemd/system").exists();
    let ran = runs();
    let mut changes = Changes::default();
    let mut change = || -> io::Result<()> {
        if !changes.set_private(path, text)? {
            return Ok(());
        }
        run(l.apache_test.0, l.apache_test.1, None)?;
        if anew && ran && systemd {
            run("systemctl", ["restart", service], None)?;
        } else {
            reload(service, pid_file, signal)?;
        }
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if ran && !runs() {
                return Err(io::Error::other("the web server ended with these settings"));
            }
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        changes.undo();
        if ran && !runs() {
            let start = if systemd {
                run("systemctl", ["restart", service], None)
            } else {
                run("apache2ctl", ["-k", "start"], None)
            };
            if let Err(e) = start {
                panelkeel_log::error!("the web server does not start again: {e}");
            }
        }
    }
    result
}

/// Lets the web server's group into the home directory and public_html. The home
/// directory is closed to other accounts (0710, where 0711 is documented), so
/// they cannot open files even if they guess the names. Every step works on an
/// open directory and never follows a link that the customer could have placed.
fn open_to_web_server(site: &Site, group: &str) -> io::Result<()> {
    use rustix::fs::{CWD, Mode, OFlags, fchown, fstat, openat};
    let out = Command::new("getent").args(["group", group]).output()?;
    let gid: u32 = String::from_utf8_lossy(&out.stdout)
        .split(':')
        .nth(2)
        .and_then(|g| g.parse().ok())
        .ok_or_else(|| io::Error::other(format!("there is no group {group}")))?;
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let owner = fs::symlink_metadata(&site.home)?.uid();
    let home = openat(CWD, &site.home, flags, Mode::empty())?;
    let gid = rustix::process::Gid::from_raw(gid);
    fchown(&home, None, Some(gid))?;
    use rustix::io::Errno;
    let public = match openat(&home, "public_html", flags, Mode::empty()) {
        // The customer removed it or put something else there. That must not
        // stop changes to other websites, and Apache does not follow the link.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(()),
        opened => opened?,
    };
    let stat = fstat(&public)?;
    if owner < MIN_UID || stat.st_uid != owner {
        return Err(io::Error::other("public_html has an unexpected owner"));
    }
    fchown(&public, None, Some(gid))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_logs_of_the_named_websites_go() {
        let dir = tempfile::tempdir().unwrap();
        let gone = ["a.example", "a.example-error", "a.example-ssl_log", "a.example.1", "a.example-ssl_log.12.gz"];
        let kept = ["b.example", "a.example.org", "x.a.example", "a.example-other", "a.example.gz.txt"];
        for name in gone.iter().chain(&kept) {
            fs::write(dir.path().join(name), "").unwrap();
        }
        remove_logs_in(dir.path(), &["a.example".into()]).unwrap();
        assert!(gone.iter().all(|n| !dir.path().join(n).exists()));
        assert!(kept.iter().all(|n| dir.path().join(n).exists()));
    }

    #[test]
    fn undo_restores_files() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new, gone) = (dir.path().join("old"), dir.path().join("new"), dir.path().join("gone"));
        fs::write(&old, "before").unwrap();
        fs::write(&gone, "kept").unwrap();
        let mut c = Changes::default();
        assert!(c.set(&old, Some("after")).unwrap());
        assert!(c.set(&new, Some("x")).unwrap());
        assert!(c.set(&gone, None).unwrap());
        assert!(!c.set(&new, Some("x")).unwrap());
        c.undo();
        assert_eq!(fs::read_to_string(&old).unwrap(), "before");
        assert_eq!(fs::read_to_string(&gone).unwrap(), "kept");
        assert!(!new.exists());
    }

    fn website(name: &str) -> Website {
        let docroot = "/home/bob/public_html".into();
        Website {
            name: name.into(),
            aliases: vec![],
            docroot,
            canonical: false,
            redirects: vec![],
            web: Default::default(),
            tls: None,
            security: Default::default(),
            apps: vec![],
            shows: None,
        }
    }

    fn versions() -> Vec<String> {
        vec!["8.1".into(), "8.3".into()]
    }

    fn site(websites: Vec<Website>) -> Site {
        Site {
            user: "bob".into(),
            home: "/home/bob".into(),
            suspended: false,
            over_limit: false,
            owner: "root".into(),
            php: Default::default(),
            websites,
        }
    }

    #[test]
    fn a_suspended_site_serves_no_files() {
        let mut s = site(vec![website("bob.example"), website("shop.bob.example")]);
        s.suspended = true;
        let text = |s: &Site| vhosts(s, &versions(), Path::new("/l")).0;
        assert!(!text(&s).contains(":443"));
        let tls = |key: &str| Tls { key_id: key.into(), certificates: "c".into() };
        s.websites[0].tls = Some(tls("k1"));
        let shown = text(&s);
        assert_eq!((shown.matches("RedirectMatch 503").count(), shown.contains("Require all granted")), (3, false));
        s.suspended = false;
        let shown = text(&s);
        assert_eq!(shown.matches(&format!("proxy:unix:{GATE}|")).count(), 3);
        assert_eq!(shown.matches("PANELKEEL_POOL \"bob-8.3\"").count(), 3);
        assert!(!HTACCESS.contains("ProxyFCGISetEnvIf"), "a customer could name another account");
        assert!(shown.contains("accounts/bob/k1.key"));
        let path = |key| tls(key).certificate_path("bob");
        assert_ne!(path("k1"), path("k2"), "another key needs another file");
    }

    #[test]
    fn wildcards_come_last_and_the_longest_first() {
        let all = ["bob.example", "*.bob.example", "*.shop.bob.example"];
        let (plain, wild) = vhosts(&site(all.map(website).into()), &versions(), Path::new("/l"));
        assert!(plain.contains("ServerAlias www.bob.example") && !plain.contains("*."));
        let wild = wild.unwrap();
        assert!(wild.find("ServerAlias *.shop.bob.example") < wild.find("ServerAlias *.bob.example"));
        assert!(!wild.contains("www."));
        assert_eq!(vhosts(&site(vec![website("bob.example")]), &versions(), Path::new("/l")).1, None);
    }

    #[test]
    fn redirects_are_written_as_rewrites() {
        let mut w = website("bob.example");
        let redirect = |path: &str, target: &str, wildcard| Redirect {
            domain: "bob.example".into(),
            www: Www::Both,
            path: path.into(),
            target: target.into(),
            wildcard,
            permanent: true,
        };
        w.redirects = vec![
            redirect("/", "https://bob.example/", true),
            redirect("/a.b/", "http://x.example/%20?c=1#d", false),
            redirect("/old", "http://x.example/new/", true),
        ];
        let text = redirects(&w, false);
        let rules: Vec<&str> = text.lines().filter(|l| l.contains("RewriteRule")).map(str::trim).collect();
        assert_eq!(
            rules,
            [
                r#"RewriteRule "^/a\.b/?$" "http://x.example/\%20?c=1#d" [R=301,L,NE]"#,
                r#"RewriteRule "^/old(/.*)?$" "http://x.example/new$1" [R=301,L]"#,
                r#"RewriteRule "^(/.*)?$" "https://bob.example$1" [R=301,L]"#,
            ]
        );
        assert!(text.contains(r#"RewriteCond %{HTTP_HOST} "^(www\.)?bob\.example(:[0-9]+)?$" [NC]"#));
        assert_eq!(redirects(&w, true).matches("RewriteRule").count(), 2, "no loop from https to itself");
    }
}
