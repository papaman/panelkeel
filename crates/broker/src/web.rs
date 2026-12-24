//! How websites behave: the version and the settings of PHP, lists of files,
//! hotlinks and error pages. What Apache and PHP-FPM read is made here and
//! written by `sites`.

pub(crate) mod copy;

use crate::domains::{as_user, as_user_with, web_address};
use crate::sites::{self, GATE_USER, Site, Website};
use crate::{Caller, FakeSystem, Inner, domains, internal, reject, system};
use panelkeel_proto::{Failure, web::*, webserver};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Limits of a pool that has none of its own.
const CHILDREN: u32 = 5;
const REQUESTS: u32 = 500;
const IDLE: u32 = 30;

/// The settings of a website, in its document root. PHP reads this file by itself.
const OWN_SETTINGS: &str = ".user.ini";
const MOST_TEXT: usize = 64 << 10;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// For websites without a choice.
    default: Option<String>,
    /// The names of index pages. Empty means the panel's own list.
    index: Vec<String>,
    /// For every pool.
    pool: Pool,
    accounts: BTreeMap<String, Choices>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Choices {
    /// PHP settings for all websites of the account.
    settings: BTreeMap<String, String>,
    websites: BTreeMap<String, OwnChoice>,
    hotlinks: Option<Hotlinks>,
    php_endings: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct OwnChoice {
    version: Option<String>,
    pool: Pool,
}

/// What all websites of an account share.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Php {
    pub default: Option<String>,
    /// The names of index pages, best first.
    pub index: Vec<String>,
    pub pool: Pool,
    pub settings: BTreeMap<String, String>,
    /// Of files that PHP runs besides its own.
    pub endings: BTreeSet<String>,
}

/// What one website has of its own.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub version: Option<String>,
    pub pool: Pool,
    pub hotlinks: Option<Hotlinks>,
}

/// What this part does to the operating system.
pub trait System {
    /// Oldest first.
    fn php_versions(&self) -> Vec<String>;
    fn php_settings(&self, version: &str) -> io::Result<String>;
    fn set_php_settings(&mut self, version: &str, text: &str) -> io::Result<()>;
    /// Publishes many accounts at once.
    fn publish_sites(&mut self, sites: &[Site]) -> io::Result<bool>;
    /// A file in a home directory, or nothing if it is missing. `path` is relative.
    fn read_own(&self, home: &str, uid: u32, path: &str) -> io::Result<Option<String>>;
    /// Writes it as the account's user.
    fn write_own(&mut self, home: &str, uid: u32, gid: u32, path: &str, text: &str) -> io::Result<()>;
    fn free_memory_mb(&self) -> u64;
}

/// Opens something in a home directory for reading, without following any link
/// and without waiting for a pipe. It must belong to the account.
pub(crate) fn open_own(home: &str, uid: u32, path: &str) -> io::Result<File> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat, openat2};
    let folder =
        openat(CWD, home, OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::PATH, Mode::empty())?;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let path = if path.is_empty() { "." } else { path };
    let file = File::from(openat2(&folder, path, flags, Mode::empty(), resolve)?);
    let found = file.metadata()?;
    if found.uid() != uid || uid < system::MIN_UID || !(found.is_file() || found.is_dir()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "it does not belong to the account"));
    }
    Ok(file)
}

/// PHP does not make the folder of its error log. The account's own user does.
pub(crate) fn make_log_folder(user: &str, home: &str) -> io::Result<()> {
    use crate::session::System as _;
    make_log_folder_for(home, std::fs::symlink_metadata(home)?.uid(), system::Linux.group_id(user)?)
}

pub(crate) fn make_log_folder_for(home: &str, uid: u32, gid: u32) -> io::Result<()> {
    let missing = std::fs::symlink_metadata(Path::new(home).join("logs")).is_err();
    if missing && !as_user(home, uid, gid, "mkdir", &["-m", "0750", "--", "logs"])? {
        // Not a reason to keep the website away. PHP then writes to its service's log.
        panelkeel_log::warn!("the folder {home}/logs could not be made");
    }
    Ok(())
}

impl System for system::Linux {
    fn php_versions(&self) -> Vec<String> {
        sites::php_versions()
    }
    fn php_settings(&self, version: &str) -> io::Result<String> {
        sites::php_settings(version)
    }
    fn set_php_settings(&mut self, version: &str, text: &str) -> io::Result<()> {
        sites::set_php_settings(version, text)
    }
    fn publish_sites(&mut self, sites: &[Site]) -> io::Result<bool> {
        sites::publish_all(sites)
    }
    fn read_own(&self, home: &str, uid: u32, path: &str) -> io::Result<Option<String>> {
        let file = match open_own(home, uid, path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?,
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("it is not a file"));
        }
        let mut bytes = Vec::new();
        file.take(MOST_TEXT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MOST_TEXT {
            return Err(io::Error::other("it is too long"));
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }
    fn write_own(&mut self, home: &str, uid: u32, gid: u32, path: &str, text: &str) -> io::Result<()> {
        // First beside it, so that a full disk does not cost the old file.
        let new = format!("{path}.new");
        let written = as_user(home, uid, gid, "rm", &["-f", "--", &new])?
            // Only a new file, so that a pipe that the customer puts there cannot keep the panel waiting.
            && as_user_with(home, uid, gid, "dd", &[&format!("of={new}"), "conv=excl", "status=none"], Some(text.as_bytes()))?
            && as_user(home, uid, gid, "mv", &["-f", "-T", "--", &new, path])?;
        if written { Ok(()) } else { Err(io::Error::other(format!("the account's user could not write {path}"))) }
    }
    fn free_memory_mb(&self) -> u64 {
        let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"));
        line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) / 1024
    }
}

/// What the tests' system remembers for this part.
pub struct Fake {
    pub versions: Vec<String>,
    pub settings: BTreeMap<String, String>,
    /// Complete paths.
    pub files: BTreeMap<String, String>,
    pub fail_files: bool,
}

impl Default for Fake {
    fn default() -> Self {
        let versions = ["8.1", "8.3"].map(str::to_owned).to_vec();
        let settings = versions.iter().map(|v| (v.clone(), "[PHP]\nmemory_limit = 256M ; more\n".into())).collect();
        Self { versions, settings, files: BTreeMap::new(), fail_files: false }
    }
}

impl System for FakeSystem {
    fn php_versions(&self) -> Vec<String> {
        self.web.versions.clone()
    }
    fn php_settings(&self, version: &str) -> io::Result<String> {
        self.web.settings.get(version).cloned().ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn set_php_settings(&mut self, version: &str, text: &str) -> io::Result<()> {
        self.web.settings.insert(version.into(), text.into());
        Ok(())
    }
    fn publish_sites(&mut self, sites: &[Site]) -> io::Result<bool> {
        sites.iter().try_fold(true, |_, s| system::System::publish_site(self, s))
    }
    fn read_own(&self, home: &str, _: u32, path: &str) -> io::Result<Option<String>> {
        Ok(self.web.files.get(&format!("{home}/{path}")).cloned())
    }
    fn write_own(&mut self, home: &str, _: u32, _: u32, path: &str, text: &str) -> io::Result<()> {
        if self.web.fail_files {
            return Err(io::Error::other("told to fail"));
        }
        self.web.files.insert(format!("{home}/{path}"), text.into());
        Ok(())
    }
    fn free_memory_mb(&self) -> u64 {
        3000
    }
}

// ---- what the services read ----

/// The version that a choice leads to. One that was removed from the server counts as no choice.
fn resolve<'a>(versions: &'a [String], choice: Option<&str>, default: Option<&str>) -> Option<&'a str> {
    let installed = |v: Option<&str>| versions.iter().find(|i| Some(i.as_str()) == v);
    installed(choice).or_else(|| installed(default)).or(versions.last()).map(String::as_str)
}

pub(crate) fn version_of<S: system::System>(p: &Inner<S>, choice: Option<&str>) -> Option<String> {
    resolve(&p.system.php_versions(), choice, p.store.state.web.default.as_deref()).map(str::to_owned)
}

/// How many websites run in each version.
pub(crate) fn versions_in_use<S: system::System>(p: &Inner<S>) -> BTreeMap<String, usize> {
    let mut all = BTreeMap::new();
    for user in p.store.state.accounts.keys() {
        for w in domains::websites(p, user) {
            if let Some(version) = version_of(p, w.web.version.as_deref()) {
                *all.entry(version).or_default() += 1;
            }
        }
    }
    all
}

pub(crate) fn php<S: system::System>(p: &Inner<S>, user: &str) -> Php {
    let s = &p.store.state.web;
    let own = s.accounts.get(user).cloned().unwrap_or_default();
    Php {
        default: s.default.clone(),
        index: index(s),
        pool: s.pool.clone(),
        settings: own.settings,
        endings: own.php_endings,
    }
}

pub(crate) fn settings<S: system::System>(p: &Inner<S>, user: &str, website: &str) -> Settings {
    let s = &p.store.state;
    let Some(c) = s.web.accounts.get(user) else { return Settings::default() };
    let own = c.websites.get(website).cloned().unwrap_or_default();
    Settings { version: own.version, pool: own.pool, hotlinks: c.hotlinks.clone() }
}

/// Websites with limits of their own get their own pool, and all others of a
/// version share one. So the number of processes does not grow with the
/// number of websites, which customers choose.
fn pool_name(s: &Site, w: &Website, version: &str) -> String {
    let own = if w.web.pool.is_empty() {
        String::new()
    } else {
        // The gate takes 64 characters at most, and a domain can have more.
        Sha256::digest(&w.name)[..6].iter().fold("-".to_owned(), |t, b| t + &format!("{b:02x}"))
    };
    format!("{}-{version}{own}", s.user)
}

/// The name by which `panelkeel-gate` finds the website's PHP.
pub(crate) fn pool_of(s: &Site, w: &Website, versions: &[String]) -> Option<String> {
    let version = resolve(versions, w.web.version.as_deref(), s.php.default.as_deref())?;
    Some(pool_name(s, w, version))
}

/// The error log of the account's PHP, relative to its home directory, with the documented name.
pub(crate) fn error_log(main: &str) -> String {
    format!("logs/{}.php.error.log", main.replace('.', "_"))
}

/// The account's pools, by version.
pub(crate) fn pools(s: &Site, versions: &[String]) -> BTreeMap<String, String> {
    let mut pools: BTreeMap<(&str, String), &Website> = BTreeMap::new();
    for w in &s.websites {
        if let Some(version) = resolve(versions, w.web.version.as_deref(), s.php.default.as_deref()) {
            pools.entry((version, pool_name(s, w, version))).or_insert(w);
        }
    }
    let mut files = BTreeMap::new();
    for ((version, name), w) in pools {
        let file: &mut String = files.entry(version.to_owned()).or_default();
        if file.is_empty() {
            *file += "; Written by the panel. Changes here are overwritten.\n";
        }
        *file += &pool(s, &name, &w.web.pool.over(&s.php.pool));
    }
    files
}

/// The endings of all files that PHP runs. The web server and PHP-FPM must agree on them.
pub(crate) fn endings(s: &Site) -> impl Iterator<Item = &str> {
    PHP_ENDINGS.iter().copied().chain(s.php.endings.iter().map(String::as_str))
}

/// Later lines count more, and `php_admin_value` more than any other.
fn pool(s: &Site, name: &str, pool: &Pool) -> String {
    let Site { user, home, .. } = s;
    let endings: String = endings(s).map(|e| format!(" .{e}")).collect();
    let log = error_log(s.websites.first().map_or(user, |w| &w.name));
    let mut text = format!(
        "[panelkeel-{name}]
user = {user}
group = {user}
listen = /run/php/panelkeel-{name}.sock
listen.owner = {GATE_USER}
listen.group = {GATE_USER}
listen.mode = 0600
pm = ondemand
pm.max_children = {}
pm.process_idle_timeout = {}s
pm.max_requests = {}
security.limit_extensions ={endings}
php_value[log_errors] = On
php_value[error_log] = {home}/{log}
php_value[session.gc_probability] = 1
php_value[session.gc_divisor] = 1000
",
        pool.max_children.unwrap_or(CHILDREN),
        pool.idle_timeout.unwrap_or(IDLE),
        pool.max_requests.unwrap_or(REQUESTS),
    );
    for (name, s) in pool.settings.iter().filter(|(_, s)| !s.fixed) {
        text += &format!("php_value[{name}] = {}\n", s.value);
    }
    for (name, value) in &s.php.settings {
        text += &format!("php_value[{name}] = {value}\n");
    }
    for (name, s) in pool.settings.iter().filter(|(_, s)| s.fixed) {
        text += &format!("php_admin_value[{name}] = {}\n", s.value);
    }
    // Last, so that nothing above can come after them.
    text += &format!(
        "php_admin_value[open_basedir] = {home}/:/usr/share/php/
php_admin_value[sys_temp_dir] = {home}/tmp
php_admin_value[upload_tmp_dir] = {home}/tmp
php_admin_value[session.save_path] = {home}/tmp
php_admin_value[opcache.restrict_api] = {home}/
"
    );
    text
}

/// Rewrites that keep other websites from showing this one's files.
pub(crate) fn hotlinks(w: &Website) -> String {
    let Some(h) = &w.web.hotlinks else { return String::new() };
    let mut text = String::new();
    if h.allow_direct {
        text += "    RewriteCond %{HTTP_REFERER} \"!^$\"\n";
    }
    for allowed in &h.allowed {
        let place = regex::escape(without_scheme(allowed).trim_end_matches('/'));
        text += &format!("    RewriteCond %{{HTTP_REFERER}} \"!^https?://{place}(:[0-9]+)?([/?#]|$)\" [NC]\n");
    }
    // Otherwise a picture that explains the protection would lead to itself for ever.
    let target = without_scheme(&h.target);
    if let Some((_, path)) = target.split_once('/') {
        let path = path.split(['?', '#']).next().unwrap_or_default();
        text += &format!("    RewriteCond %{{REQUEST_URI}} \"!^/{}$\"\n", regex::escape(path));
    }
    text + &format!(
        "    RewriteRule \"\\.({})$\" \"{}\" [NC,R=302,L,NE]\n",
        h.endings.join("|"),
        h.target.replace('%', "\\%")
    )
}

fn without_scheme(address: &str) -> &str {
    address.split_once("://").map_or(address, |(_, rest)| rest)
}

/// A page such as 404.shtml in the document root replaces Apache's own text.
/// Its tags may show values and include files of the website, but run nothing.
/// The last part keeps settings and error messages from visitors.
pub(crate) const ERROR_PAGES: &str = "    <If \"-f '%{DOCUMENT_ROOT}/400.shtml'\">
        ErrorDocument 400 /400.shtml
    </If>
    <If \"-f '%{DOCUMENT_ROOT}/401.shtml'\">
        ErrorDocument 401 /401.shtml
    </If>
    <If \"-f '%{DOCUMENT_ROOT}/403.shtml'\">
        ErrorDocument 403 /403.shtml
    </If>
    <If \"-f '%{DOCUMENT_ROOT}/404.shtml'\">
        ErrorDocument 404 /404.shtml
    </If>
    <If \"-f '%{DOCUMENT_ROOT}/500.shtml'\">
        ErrorDocument 500 /500.shtml
    </If>
    <IfModule include_module>
        <FilesMatch \"^(400|401|403|404|500)\\.shtml$\">
            Options +IncludesNOEXEC
            ForceType text/html
            SetOutputFilter INCLUDES
            Require all granted
        </FilesMatch>
    </IfModule>
    <FilesMatch \"^(\\.user\\.ini|php\\.ini|error_log)$\">
        Require all denied
    </FilesMatch>
";

// ---- PHP settings ----

/// Checks a value and brings it into the form that PHP's files need.
fn checked(s: &Setting, value: &str) -> Result<String, Failure> {
    let value = value.trim();
    let digits = |v: &str| !v.is_empty() && v.len() <= 12 && v.bytes().all(|b| b.is_ascii_digit());
    let only =
        |more: &[u8]| value.len() <= 1000 && value.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b));
    let good = match s.kind {
        Kind::Switch => match value.to_ascii_lowercase().as_str() {
            "1" | "on" | "yes" | "true" => return Ok("On".into()),
            "0" | "off" | "no" | "false" | "" => return Ok("Off".into()),
            _ => false,
        },
        Kind::Number => value == "-1" || digits(value),
        Kind::Size => {
            value == "-1" || digits(value) || {
                let (number, unit) = value.split_at(value.len().saturating_sub(1).min(value.len()));
                value.is_ascii() && digits(number) && matches!(unit, "K" | "M" | "G" | "k" | "m" | "g")
            }
        }
        Kind::TimeZone => !value.is_empty() && only(b"/_+-"),
        Kind::Path => !value.is_empty() && only(b"/_.:-"),
        Kind::Levels => !value.is_empty() && only(b"_&|~^ ()"),
        Kind::Functions => only(b"_, "),
    };
    if good {
        // Only these two can have characters with a meaning of their own.
        let quoted = matches!(s.kind, Kind::TimeZone | Kind::Path | Kind::Functions);
        return Ok(if quoted { format!("\"{value}\"") } else { value.to_owned() });
    }
    let form = match s.kind {
        Kind::Switch => "On or Off",
        Kind::Number => "a whole number",
        Kind::Size => "a number, which can end in K, M or G",
        Kind::TimeZone => "a time zone such as Europe/London",
        Kind::Path => "folders of letters, digits, “-”, “_” and “.”, with “:” between them",
        Kind::Levels => "error levels such as E_ALL & ~E_NOTICE",
        Kind::Functions => "names of functions with commas between them",
    };
    reject(format!("“{}” must be {form}.", s.name))
}

fn known(name: &str) -> Result<&'static Setting, Failure> {
    match find(name) {
        Some(s) => Ok(s),
        None => reject(format!("The panel does not change “{}”, so nothing was changed.", name.escape_debug())),
    }
}

/// The name and the value of a line like `name = value ; comment`.
fn line(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    if name.is_empty() || name.starts_with([';', '#', '[']) {
        return None;
    }
    let value = match value.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => value.split(';').next().unwrap_or(value).trim(),
    };
    Some((name, value))
}

/// Changes one setting in a text and leaves everything else as it is.
fn put(text: &str, name: &str, value: &str) -> String {
    let new = format!("{name} = {value}");
    let is_it = |l: &str| line(l).is_some_and(|(n, _)| n == name);
    let last = text.lines().filter(|l| is_it(l)).count();
    let (mut out, mut seen) = (String::new(), 0);
    // Below such a line, settings are only for one folder or host.
    let part = |l: &str| ["[HOST=", "[PATH="].iter().any(|p| l.trim().to_ascii_uppercase().starts_with(p));
    let mut open = last == 0;
    for l in text.lines() {
        if open && part(l) {
            out += &format!("{new}\n");
            open = false;
        }
        seen += is_it(l) as usize;
        // The last one is the one that counts.
        out += if is_it(l) && seen == last { &new } else { l };
        out.push('\n');
    }
    if open {
        out += &format!("{new}\n");
    }
    out
}

fn installed<S: system::System>(p: &Inner<S>, version: &str) -> Result<(), Failure> {
    if p.system.php_versions().iter().any(|v| v == version) {
        return Ok(());
    }
    reject(format!("PHP {} is not installed on this server.", version.escape_debug()))
}

/// The folder of a website, relative to the home directory, and the website.
fn place<S: system::System>(p: &Inner<S>, account: &str, site: &str) -> Result<(String, Website), Failure> {
    let home = p.account(account)?.home.clone();
    let w = website(p, account, site)?;
    let folder = w.docroot.strip_prefix(&home).unwrap_or_default().trim_start_matches('/').to_owned();
    Ok((folder, w))
}

/// By its own name. Aliases and addon domains show a website, and are none.
fn website<S: system::System>(p: &Inner<S>, account: &str, name: &str) -> Result<Website, Failure> {
    let wanted = domains::name(name)?;
    let all = domains::websites(p, account);
    if let Some(w) = all.iter().find(|w| w.name == wanted) {
        return Ok(w.clone());
    }
    match all.iter().find(|w| w.aliases.contains(&wanted)) {
        Some(w) => reject(format!("“{wanted}” shows the website “{}”. Name that one.", w.name)),
        None => reject(format!("The account has no website “{wanted}”.")),
    }
}

fn text_of<S: system::System>(p: &Inner<S>, scope: &Scope) -> Result<String, Failure> {
    let read = internal("read the PHP settings");
    match scope {
        Scope::Version(v) => {
            installed(p, v)?;
            p.system.php_settings(v).map_err(read)
        }
        Scope::Account(user) => {
            let settings = php(p, user).settings;
            Ok(settings.iter().map(|(n, v)| format!("{n} = {v}\n")).collect())
        }
        Scope::Website { account, site } => {
            let (folder, _) = place(p, account, site)?;
            let a = p.account(account)?;
            let text = p.system.read_own(&a.home, a.uid, &format!("{folder}/{OWN_SETTINGS}"));
            match text {
                Ok(text) => Ok(text.unwrap_or_default()),
                Err(e) => reject(format!("The file {OWN_SETTINGS} of this website could not be read: {e}.")),
            }
        }
    }
}

/// The settings that the pool of a website, or of an account's main website, forces or suggests.
fn pool_settings<S: system::System>(p: &Inner<S>, w: Option<&Website>) -> BTreeMap<String, PoolSetting> {
    w.map(|w| w.web.pool.clone()).unwrap_or_default().over(&p.store.state.web.pool).settings
}

/// What scripts really get at this place.
fn in_effect<S: system::System>(p: &Inner<S>, scope: &Scope, text: &str) -> Result<BTreeMap<String, String>, Failure> {
    let mut values: BTreeMap<String, String> =
        SETTINGS.iter().map(|s| (s.name.to_owned(), s.default.to_owned())).collect();
    let mut add = |text: &str, all: bool| {
        for (name, value) in text.lines().filter_map(line) {
            // PHP leaves out what a website may not set.
            if find(name).is_some_and(|s| all || s.mode != Mode::System) {
                values.insert(name.to_owned(), value.to_owned());
            }
        }
    };
    let (account, w) = match scope {
        Scope::Version(_) => {
            add(text, true);
            return Ok(values);
        }
        Scope::Account(user) => (user, domains::websites(p, user).into_iter().next()),
        Scope::Website { account, site } => (account, Some(website(p, account, site)?)),
    };
    if let Some(version) = version_of(p, w.as_ref().and_then(|w| w.web.version.as_deref())) {
        add(&p.system.php_settings(&version).map_err(internal("read the PHP settings"))?, true);
    }
    let pool = pool_settings(p, w.as_ref());
    let lines = |fixed| -> String {
        pool.iter().filter(|(_, s)| s.fixed == fixed).map(|(n, s)| format!("{n} = {}\n", s.value)).collect()
    };
    add(&lines(false), true);
    add(&text_of(p, &Scope::Account(account.clone()))?, false);
    if matches!(scope, Scope::Website { .. }) {
        add(text, false);
    }
    add(&lines(true), true);
    Ok(values)
}

fn may_change<S: system::System>(p: &Inner<S>, caller: &Caller, scope: &Scope) -> Result<(), Failure> {
    match scope {
        Scope::Version(v) => {
            caller.need("all")?;
            installed(p, v)
        }
        Scope::Account(user) | Scope::Website { account: user, .. } => {
            caller.may_use(user)?;
            p.account(user).map(|_| ())
        }
    }
}

fn write_text<S: system::System>(p: &mut Inner<S>, scope: Scope, text: String) -> Result<(), Failure> {
    if text.len() > MOST_TEXT * 4 || text.contains('\0') {
        return reject("The text of the settings is too long or has characters that cannot be in it.");
    }
    match scope {
        Scope::Version(v) => p.system.set_php_settings(&v, &text).map_err(internal("change the PHP settings")),
        Scope::Account(user) => {
            // This text becomes a part of a file that root's service reads, so only known lines are taken.
            let mut settings = BTreeMap::new();
            for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with([';', '['])) {
                let Some((name, value)) = line(l) else {
                    return reject(format!("This line is not a setting: “{}”.", l.escape_debug()));
                };
                let s = known(name)?;
                for_customers(s)?;
                settings.insert(name.to_owned(), checked(s, value)?);
            }
            change(p, &user, |c| c.settings = settings)
        }
        Scope::Website { account, site } => {
            if text.len() > MOST_TEXT {
                return reject("The text of the settings is too long.");
            }
            let (folder, _) = place(p, &account, &site)?;
            let (home, uid) = (p.account(&account)?.home.clone(), p.account(&account)?.uid);
            let gid = p.system.group_id(&account).map_err(internal("look up the group"))?;
            // The customer can write this file anyway, and PHP takes nothing from
            // it that the administrator or the pool decides.
            let path = format!("{folder}/{OWN_SETTINGS}");
            p.system.write_own(&home, uid, gid, &path, &text).map_err(|e| {
                panelkeel_log::warn!("{account}: {e}");
                Failure::Rejected(format!(
                    "The file {OWN_SETTINGS} could not be written. Is the document root there, and is there space left?"
                ))
            })
        }
    }
}

fn for_customers(s: &Setting) -> Result<(), Failure> {
    if s.mode != Mode::System {
        return Ok(());
    }
    reject(format!("Only the server's administrator can change “{}”, so nothing was changed.", s.name))
}

// ---- changes ----

/// What the web server looks for in a folder, best first.
pub(crate) fn index(s: &State) -> Vec<String> {
    if s.index.is_empty() { webserver::INDEX.map(str::to_owned).into() } else { s.index.clone() }
}

pub(crate) fn set_index<S: system::System>(p: &mut Inner<S>, names: Vec<String>) -> Result<(), Failure> {
    let users: Vec<String> = p.store.state.accounts.keys().cloned().collect();
    all_or_nothing(p, &users, |s| s.index = if names == webserver::INDEX { vec![] } else { names })
}

/// Records a change and publishes the account's websites, or takes it back.
fn change<S: system::System>(p: &mut Inner<S>, user: &str, edit: impl FnOnce(&mut Choices)) -> Result<(), Failure> {
    p.account(user)?;
    all_or_nothing(p, &[user.to_owned()], |s| edit(s.accounts.entry(user.into()).or_default()))
}

fn all_or_nothing<S: system::System>(
    p: &mut Inner<S>,
    users: &[String],
    edit: impl FnOnce(&mut State),
) -> Result<(), Failure> {
    let before = p.store.state.web.clone();
    p.store.update(|s| edit(&mut s.web)).map_err(internal("save the change"))?;
    let sites: Result<Vec<Site>, Failure> =
        users.iter().map(|u| p.site(u, p.account(u)?.suspension.is_some())).collect();
    let done = sites.and_then(|s| p.system.publish_sites(&s).map_err(internal("update the websites")));
    if let Err(e) = done {
        // The services' files have been taken back already.
        if p.store.update(|s| s.web = before).is_err() {
            panelkeel_log::error!("a refused change of PHP or website settings stays in the state file");
        }
        return Err(e);
    }
    Ok(())
}

/// Forgets what belonged to websites that are gone, so that new ones with the same name do not get it.
pub(crate) fn websites_gone<S: system::System>(p: &mut Inner<S>, user: &str, gone: &[String]) {
    let has = |s: &State| s.accounts.get(user).is_some_and(|c| gone.iter().any(|g| c.websites.contains_key(g)));
    if has(&p.store.state.web) {
        let done = p.store.update(|s| {
            if let Some(c) = s.web.accounts.get_mut(user) {
                c.websites.retain(|name, _| !gone.contains(name));
            }
        });
        if let Err(e) = done {
            panelkeel_log::error!("settings of removed websites of {user} are left over: {e}");
        }
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| {
        s.web.accounts.remove(user);
    })
}

impl<S: system::System> crate::Panel<S> {
    /// Keeps the version of websites without a choice when someone installs a newer one.
    pub fn keep_php_default(&self) {
        let mut p = self.lock();
        if p.store.state.web.default.is_none()
            && let Some(newest) = p.system.php_versions().pop()
            && let Err(e) = p.store.update(|s| s.web.default = Some(newest))
        {
            panelkeel_log::error!("the default version of PHP could not be saved: {e}");
        }
    }
}

fn pool_checked(mut pool: Pool) -> Result<Pool, Failure> {
    for (name, value, most) in [
        ("pm_max_children", pool.max_children, 1000),
        ("pm_max_requests", pool.max_requests, 1_000_000),
        ("pm_process_idle_timeout", pool.idle_timeout, 86_400),
    ] {
        let least = (name != "pm_max_requests") as u32;
        if value.is_some_and(|v| v < least || v > most) {
            return reject(format!("“{name}” must be from {least} to {most}."));
        }
    }
    for (name, s) in &mut pool.settings {
        s.value = checked(known(name)?, &s.value)?;
    }
    Ok(pool)
}

/// With what the server uses where nothing was chosen.
fn complete(pool: &Pool) -> Pool {
    let built_in = Pool {
        max_children: Some(CHILDREN),
        max_requests: Some(REQUESTS),
        idle_timeout: Some(IDLE),
        ..Pool::default()
    };
    pool.over(&built_in)
}

/// The account of a website, by any administrator who may see it.
fn owner_of<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    account: &Option<String>,
    site: &str,
) -> Result<(String, Website), Failure> {
    let wanted = domains::name(site)?;
    let accounts = p.scope(caller, account, "all")?;
    let named = |w: &Website| w.name == wanted || w.aliases.contains(&wanted);
    let found = accounts.into_iter().find(|(u, _)| domains::websites(p, u).iter().any(named));
    match found {
        Some((user, _)) => website(p, &user, &wanted).map(|w| (user, w)),
        None => reject(format!("There is no website “{wanted}”.")),
    }
}

/// The version that a website has chosen, if it does not follow the server.
pub(crate) fn chosen<S: system::System>(p: &Inner<S>, account: &str, site: &str) -> Option<String> {
    p.store.state.web.accounts.get(account)?.websites.get(site)?.version.clone()
}

fn choose<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    account: Option<String>,
    sites: Vec<String>,
    version: Option<Choice<String>>,
    pool: Option<Pool>,
) -> Result<(), Failure> {
    if let Some(Choice::Own(v)) = &version {
        installed(p, v)?;
    }
    if pool.is_some() {
        // More processes for one website are fewer for everyone else.
        caller.need("all")?;
    }
    let pool = pool.map(pool_checked).transpose()?;
    if sites.is_empty() {
        return reject("Name at least one website.");
    }
    let chosen = sites.iter().map(|s| owner_of(p, caller, &account, s)).collect::<Result<Vec<_>, _>>()?;
    let mut users: Vec<String> = chosen.iter().map(|(u, _)| u.clone()).collect();
    users.sort();
    users.dedup();
    all_or_nothing(p, &users, |s| {
        for (user, w) in chosen {
            let c = s.accounts.entry(user).or_default().websites.entry(w.name).or_default();
            if let Some(v) = &version {
                c.version = v.clone().own();
            }
            if let Some(new) = &pool {
                c.pool = new.over(&c.pool);
            }
        }
    })
}

fn check_hotlinks(h: &mut Hotlinks) -> Result<(), Failure> {
    if h.allowed.len() > 100 || h.endings.is_empty() || h.endings.len() > 50 {
        return reject("Name 1 to 50 file types, and up to 100 websites that may show the files.");
    }
    for address in &h.allowed {
        if web_address(address)?.contains(['%', '?', '#']) {
            return reject("The address of a website that may show the files cannot contain “%”, “?” or “#”.");
        }
    }
    for ending in &mut h.endings {
        *ending = ending.trim().trim_start_matches('.').to_ascii_lowercase();
        if !(1..=10).contains(&ending.len()) || !ending.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return reject("A file type has 1 to 10 letters and digits, such as jpg.");
        }
    }
    web_address(&h.target).map(|_| ())
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let own = |p: &Inner<S>, user: &str| {
        caller.may_use(user)?;
        p.account(user).cloned()
    };
    match op {
        Op::Versions => Ok(Reply::Versions { installed: p.system.php_versions(), default: version_of(p, None) }),
        Op::SetDefault { version } => {
            caller.need("all")?;
            let version = match version {
                Some(v) => installed(p, &v).map(|()| v)?,
                None => p.system.php_versions().pop().ok_or(Failure::Rejected("PHP is not installed.".into()))?,
            };
            let users = p.store.state.whole_accounts();
            all_or_nothing(p, &users, |s| s.default = Some(version))?;
            Ok(Reply::Done)
        }
        Op::Websites { account } => {
            // Undocumented privilege for the list of all.
            let accounts = p.scope(caller, &account, "all")?;
            let mut all = Vec::new();
            for (user, a) in accounts {
                for (n, w) in domains::websites(p, &user).into_iter().enumerate() {
                    let Some(version) = version_of(p, w.web.version.as_deref()) else { continue };
                    all.push(panelkeel_proto::web::Website {
                        account: user.clone(),
                        owner: a.owner.clone(),
                        home: a.home.clone(),
                        main: n == 0,
                        suspended: a.suspension.is_some(),
                        follows_default: w.web.version.as_ref() != Some(&version),
                        version,
                        pool: complete(&w.web.pool.over(&p.store.state.web.pool)),
                        domain: w.name,
                        docroot: w.docroot,
                    });
                }
            }
            Ok(Reply::Websites(all))
        }
        Op::Choose { account, sites, version, pool } => {
            choose(p, caller, account, sites, version, pool)?;
            Ok(Reply::Done)
        }
        Op::ReadSettings { scope } => {
            may_change(p, caller, &scope)?;
            let text = text_of(p, &scope)?;
            let values = in_effect(p, &scope, &text)?;
            Ok(Reply::Settings { text, values })
        }
        Op::WriteSettings { scope, text } => {
            may_change(p, caller, &scope)?;
            write_text(p, scope, text.0)?;
            Ok(Reply::Done)
        }
        Op::ChangeSettings { scope, values } => {
            may_change(p, caller, &scope)?;
            let fixed = match &scope {
                Scope::Version(_) => BTreeMap::new(),
                Scope::Account(_) => pool_settings(p, None),
                Scope::Website { account, site } => pool_settings(p, Some(&website(p, account, site)?)),
            };
            let mut text = text_of(p, &scope)?;
            for (name, value) in values {
                let s = known(&name)?;
                if !matches!(scope, Scope::Version(_)) {
                    for_customers(s)?;
                    if fixed.get(&name).is_some_and(|f| f.fixed) {
                        return reject(format!("The administrator has fixed “{name}”, so nothing was changed."));
                    }
                }
                text = put(&text, &name, &checked(s, &value)?);
            }
            write_text(p, scope, text)?;
            Ok(Reply::Done)
        }
        Op::ReadPool { site } => {
            caller.need("all")?;
            let own = match site {
                Some(site) => owner_of(p, caller, &None, &site)?.1.web.pool,
                None => Pool::default(),
            };
            Ok(Reply::Pool(complete(&own.over(&p.store.state.web.pool))))
        }
        Op::WritePool { site, changes, only_check } => {
            caller.need("all")?;
            let changes = pool_checked(changes)?;
            let site = site.map(|s| owner_of(p, caller, &None, &s)).transpose()?;
            if only_check {
                return Ok(Reply::Done);
            }
            match site {
                Some((user, w)) => change(p, &user, |c| {
                    let c = c.websites.entry(w.name).or_default();
                    c.pool = changes.over(&c.pool);
                })?,
                None => {
                    let users = p.store.state.whole_accounts();
                    all_or_nothing(p, &users, |s| s.pool = changes.over(&s.pool))?;
                }
            }
            Ok(Reply::Done)
        }
        Op::Hotlinks { account } => {
            own(p, &account)?;
            Ok(Reply::Hotlinks(p.store.state.web.accounts.get(&account).and_then(|c| c.hotlinks.clone())))
        }
        Op::SetHotlinks { account, mut hotlinks } => {
            own(p, &account)?;
            hotlinks.as_mut().map(check_hotlinks).transpose()?;
            change(p, &account, |c| c.hotlinks = hotlinks)?;
            Ok(Reply::Done)
        }
        Op::PhpEndings { account } => {
            own(p, &account)?;
            Ok(Reply::PhpEndings(php(p, &account).endings.into_iter().collect()))
        }
        Op::SetPhpEnding { account, ending, on } => {
            own(p, &account)?;
            let ending = ending.trim().trim_start_matches('.').to_ascii_lowercase();
            // Without dots, because the end decides.
            if !(1..=20).contains(&ending.len())
                || !ending.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return reject("The ending has 1 to 20 letters, digits, “_” and “-”, such as html.");
            }
            if PHP_ENDINGS.contains(&ending.as_str()) {
                return reject(format!("PHP always runs files that end in .{ending}."));
            }
            let mine = php(p, &account).endings;
            if on && mine.len() >= 20 && !mine.contains(&ending) {
                return reject("At most 20 endings can be added.");
            }
            if on != mine.contains(&ending) {
                change(p, &account, |c| {
                    if on {
                        c.php_endings.insert(ending)
                    } else {
                        c.php_endings.remove(&ending)
                    };
                })?;
            }
            Ok(Reply::Done)
        }
        Op::Memory => {
            caller.need("all")?;
            Ok(Reply::Memory(p.system.free_memory_mb()))
        }
    }
}
