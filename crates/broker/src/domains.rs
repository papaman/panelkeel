//! Rules for the domains of accounts: subdomains, addon domains, aliases and redirects.
//!
//! A website is the main domain or a subdomain. An alias is another name for
//! the main website, and an addon domain is another name for a subdomain's.

pub(crate) mod copy;

use crate::server::machine::Machine;
use crate::settings::{Key, KeyKind};
use crate::sites::{self, Website};
use crate::{
    Caller, FakeSystem, Inner, apps, dns, internal, mail, record, reject, resellers, ssl, stats, store, system,
    validate, web,
};
use panelkeel_proto::watch::{Answer, Question};
use panelkeel_proto::{Failure, Limit, domains::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Per account, whatever its package says. Every change writes the whole state file.
const MAX_DOMAINS: usize = 500;
const MAX_REDIRECTS: usize = 200;
/// Leaves room for what file names and `www.` add, up to the 255 that a file name may have.
const LONGEST_NAME: usize = 230;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, Domains>,
}

impl State {
    /// Whether an account has this domain besides its main one.
    pub(crate) fn has(&self, domain: &str) -> bool {
        self.accounts.values().any(|d| d.aliases.contains_key(domain) || d.subdomains.contains_key(domain))
    }
}

/// What an account has besides its main domain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Domains {
    /// Of the main website, relative to the home directory. Empty for public_html.
    main_docroot: String,
    subdomains: BTreeMap<String, Subdomain>,
    /// Aliases and addon domains.
    aliases: BTreeMap<String, Alias>,
    redirects: Vec<Redirect>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Subdomain {
    parent: String,
    /// Relative to the home directory.
    docroot: String,
    canonical: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Alias {
    /// The subdomain that an addon domain belongs to. Nothing for the main domain.
    on: Option<String>,
    /// Its DNS zone was made with it, and goes with it.
    own_zone: bool,
}

/// What this part does to the operating system.
pub trait System {
    /// Makes a folder in a home directory, as the account's user. `path` is relative.
    fn make_folder(&mut self, home: &str, uid: u32, gid: u32, path: &str) -> io::Result<()>;
    fn has_folder(&self, home: &str, uid: u32, gid: u32, path: &str) -> io::Result<bool>;
    /// How many websites the web server can serve.
    fn website_room(&self) -> usize;
}

/// Runs a program in the home directory as the account's user. Links that the
/// customer placed there lead only where the customer may go anyway.
pub(crate) fn as_user(home: &str, uid: u32, gid: u32, program: &str, args: &[&str]) -> io::Result<bool> {
    as_user_with(home, uid, gid, program, args, None)
}

/// The same, with something to read for the program.
pub(crate) fn as_user_with(
    home: &str,
    uid: u32,
    gid: u32,
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> io::Result<bool> {
    if uid < system::MIN_UID || gid < system::MIN_UID {
        return Err(io::Error::other("not an account's user"));
    }
    let note = record::Command::new(program, args);
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home)
        .uid(uid)
        .gid(gid)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let (Some(bytes), Some(mut pipe)) = (input, child.stdin.take()) {
        // A program that ends early, for example because the disk is full, says so with its status.
        let _ = pipe.write_all(bytes);
    }
    let status = child.wait()?;
    note.tool(status.success(), "");
    Ok(status.success())
}

impl System for system::Linux {
    fn make_folder(&mut self, home: &str, uid: u32, gid: u32, path: &str) -> io::Result<()> {
        let made = as_user(home, uid, gid, "mkdir", &["-p", "-m", "0755", "--", path])?;
        if made { Ok(()) } else { Err(io::Error::other("mkdir failed")) }
    }
    fn has_folder(&self, home: &str, uid: u32, gid: u32, path: &str) -> io::Result<bool> {
        as_user(home, uid, gid, "test", &["-d", path])
    }
    fn website_room(&self) -> usize {
        sites::website_room()
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    /// Complete paths.
    pub folders: BTreeSet<String>,
    pub fail_folders: bool,
    pub room: Option<usize>,
}

impl System for FakeSystem {
    fn make_folder(&mut self, home: &str, _: u32, _: u32, path: &str) -> io::Result<()> {
        if self.domains.fail_folders {
            return Err(io::Error::other("told to fail"));
        }
        self.domains.folders.insert(format!("{home}/{path}"));
        Ok(())
    }
    fn has_folder(&self, home: &str, _: u32, _: u32, path: &str) -> io::Result<bool> {
        Ok(path == "public_html" || self.domains.folders.contains(&format!("{home}/{path}")))
    }
    fn website_room(&self) -> usize {
        self.domains.room.unwrap_or(usize::MAX)
    }
}

// ---- names ----

/// Checks a host name that may be a wildcard, and returns its usual form.
pub(crate) fn name(text: &str) -> Result<String, Failure> {
    let (star, rest) = text.strip_prefix("*.").map_or(("", text), |r| ("*.", r));
    Ok(format!("{star}{}", validate::domain(rest).map_err(Failure::Rejected)?))
}

fn without_star(name: &str) -> &str {
    name.strip_prefix("*.").unwrap_or(name)
}

/// Every website also answers to its www. name, so both names count as one.
fn bare(name: &str) -> &str {
    name.strip_prefix("www.").filter(|b| b.contains('.')).unwrap_or(name)
}

pub(crate) fn below(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent).is_some_and(|p| p.ends_with('.'))
}

/// Every domain on the server, with its account.
fn all<S: system::System>(p: &Inner<S>) -> impl Iterator<Item = (&String, &String)> {
    let s = &p.store.state;
    let more =
        s.domains.accounts.iter().flat_map(|(u, d)| d.subdomains.keys().chain(d.aliases.keys()).map(move |n| (u, n)));
    s.accounts.iter().map(|(u, a)| (u, &a.domain)).chain(more)
}

/// Who asks for a new name.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum By {
    Customer,
    /// Also a reseller.
    Administrator,
    /// The question was answered before, for one of these.
    Checked,
}

/// The rule for every new domain and DNS zone: nothing for or below a domain
/// or zone of another account. Below root's own zones accounts are welcome,
/// because providers hand out such names.
pub(crate) fn not_foreign<S: system::System>(p: &Inner<S>, owner: &str, domain: &str, by: By) -> Result<(), Failure> {
    let allows = |key: &Key| p.store.state.settings.flag(key);
    let across = match by {
        By::Customer => allows(&ACROSS_ACCOUNTS),
        By::Administrator => allows(&ACROSS_ACCOUNTS_ADMIN),
        By::Checked => allows(&ACROSS_ACCOUNTS) || allows(&ACROSS_ACCOUNTS_ADMIN),
    };
    let zones = p.store.state.dns.zones.iter().map(|(name, z)| (&z.owner, name)).filter(|(o, _)| *o != "root");
    let base = without_star(domain);
    for (user, taken) in all(p).chain(zones) {
        let taken = without_star(taken);
        let near = |t: &str| base == t || !across && below(base, t);
        if user != owner && (near(taken) || near(bare(taken))) {
            return reject("This domain belongs to another account, or is part of one that does.");
        }
    }
    crate::dns::partners::not_a_copy(p, base)
}

/// Every name that an account here uses as a domain.
pub(crate) fn all_names<S: system::System>(p: &Inner<S>) -> std::collections::HashSet<String> {
    all(p).flat_map(|(_, name)| [without_star(name), bare(without_star(name))]).map(str::to_owned).collect()
}

const HOST_NAME_SUBDOMAINS: Key = Key::main("allowparkhostnamedomainsubdomains", KeyKind::Flag, "0", "domains");
/// Off: a customer adding a domain that points to another server must prove it
/// owns the domain. On: such a domain is allowed without proof.
const ALLOW_REMOTE: Key = Key::main("allowremotedomains", KeyKind::Flag, "0", "domains");
/// Off: a customer adding a domain that is in no public DNS must prove it owns
/// the domain. On: such a domain is allowed without proof.
const ALLOW_UNREGISTERED: Key = Key::main("allowunregistereddomains", KeyKind::Flag, "0", "domains");

/// The same for resellers, who choose the main domain of an account or make a zone.
const HOST_NAME_ACCOUNTS: Key = Key::main("allowresellershostnamedomainsubdomains", KeyKind::Flag, "0", "domains");
/// Names below a domain of another account, for customers and for everybody else.
const ACROSS_ACCOUNTS: Key = Key::main("allowparkonothers", KeyKind::Flag, "0", "domains");
const ACROSS_ACCOUNTS_ADMIN: Key = Key::main("allowwhmparkonothers", KeyKind::Flag, "0", "domains");
const NOT_COMMON: Key = Key::main("blockcommondomains", KeyKind::Flag, "1", "domains");
pub(crate) const IN_PUBLIC_HTML: Key = Key::main("publichtmlsubsonly", KeyKind::Flag, "1", "domains");

pub const SETTINGS: &[Key] = &[
    HOST_NAME_SUBDOMAINS,
    ALLOW_REMOTE,
    ALLOW_UNREGISTERED,
    HOST_NAME_ACCOUNTS,
    ACROSS_ACCOUNTS,
    ACROSS_ACCOUNTS_ADMIN,
    NOT_COMMON,
    IN_PUBLIC_HTML,
];

/// Names that nearly every customer who adds them has no right to: mail for them would stay on this
/// server. More of them can be in the documented file, one in each line.
const COMMON: &[&str] = &[
    "amazon.com",
    "aol.com",
    "apple.com",
    "bing.com",
    "ebay.com",
    "facebook.com",
    "github.com",
    "gmail.com",
    "gmx.de",
    "gmx.net",
    "google.com",
    "googlemail.com",
    "hotmail.com",
    "icloud.com",
    "instagram.com",
    "linkedin.com",
    "live.com",
    "mail.ru",
    "me.com",
    "microsoft.com",
    "msn.com",
    "netflix.com",
    "outlook.com",
    "paypal.com",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "twitter.com",
    "whatsapp.com",
    "wikipedia.org",
    "x.com",
    "yahoo.com",
    "yandex.ru",
    "youtube.com",
    "ymail.com",
    "zoho.com",
];
/// Documented as the place for the administrator's own names.
const COMMON_FILE: &str = "/var/cpanel/commondomains";

pub trait CommonDomains {
    /// The administrator's list. Empty if there is none.
    fn common_domains(&self) -> std::io::Result<String>;
}

impl CommonDomains for system::Linux {
    fn common_domains(&self) -> std::io::Result<String> {
        match std::fs::read_to_string(COMMON_FILE) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        }
    }
}

impl CommonDomains for crate::FakeSystem {
    fn common_domains(&self) -> std::io::Result<String> {
        Ok(self.common_domains.clone())
    }
}

/// Undocumented: names below these are refused as well.
pub(crate) fn not_common<S: system::System>(p: &Inner<S>, domain: &str) -> Result<(), Failure> {
    if !p.store.state.settings.flag(&NOT_COMMON) {
        return Ok(());
    }
    let own = p.system.common_domains().map_err(internal("read the list of common domains"))?;
    let own = own.lines().map(|l| l.trim().to_ascii_lowercase());
    let mut all = COMMON.iter().map(|d| d.to_string()).chain(own.filter(|l| !l.is_empty() && !l.starts_with('#')));
    if all.any(|c| domain == c || below(domain, &c)) {
        return reject("This is a well-known domain. Ask the administrator of this server to add it.");
    }
    Ok(())
}

/// The name of the TXT record that proves ownership, below the domain.
pub(crate) const VERIFY_LABEL: &str = "_panelkeel-verify";

/// The value of that TXT record: a token only this server can make, tied to the
/// account and the domain, so nothing per-domain is stored and nothing expires.
pub(crate) fn verify_token(secret: &str, account: &str, domain: &str) -> String {
    let message = format!("{account}:{}", bare(domain));
    crate::hmac_sha256(secret.as_bytes(), message.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What public DNS says about a domain, as the helper (which has the network)
/// found it by asking from the parent down, never this server's own name server.
#[derive(Debug, Default, Clone)]
pub(crate) struct DnsFacts {
    /// The A and AAAA addresses of the domain itself.
    pub addresses: Vec<IpAddr>,
    /// The names of the domain's authoritative name servers.
    pub nameservers: Vec<String>,
    /// The values of the `_panelkeel-verify.<domain>` TXT record.
    pub verify: Vec<String>,
    /// Whether the helper could answer at all. No answer must not pass.
    pub answered: bool,
}

impl DnsFacts {
    /// Whether the domain already leads to this server, by address or by name server.
    fn points_here(&self, our_addresses: &[IpAddr], our_nameservers: &[String]) -> bool {
        let ns_here = self.nameservers.iter().any(|n| {
            let n = n.trim_end_matches('.').to_ascii_lowercase();
            our_nameservers.iter().any(|o| o.trim_end_matches('.').eq_ignore_ascii_case(&n))
        });
        let address_here = !self.addresses.is_empty() && self.addresses.iter().all(|a| our_addresses.contains(a));
        ns_here || address_here
    }

    /// Whether the domain exists in public DNS at all.
    fn registered(&self) -> bool {
        !self.nameservers.is_empty() || !self.addresses.is_empty()
    }
}

fn could_not_check() -> Result<(), Failure> {
    reject("The server could not check who owns this domain just now. Please try again in a moment.")
}

/// Whether a customer may add a domain that it has not shown it owns.
/// Administrators, WHMCS and resellers' own main domains never reach here.
///
/// Three questions, judged on three things:
/// - Does the name lead here? Judged on the exact name added, by address or name
///   server, so a subdomain that leads here is allowed though its registrable
///   domain points elsewhere.
/// - Does the account's `token` appear? Accepted at the exact name or at the
///   registrable domain, since whoever controls that controls the names below.
/// - Is it a name someone already holds? Judged on the registrable domain, so a
///   bare subdomain of a registered name is not mistaken for an unregistered one.
///
/// The registrable facts are fetched (a network call) only when the exact name
/// gives no proof, so the common "it points here" case needs one lookup.
fn owns(
    our_addresses: &[IpAddr],
    our_nameservers: &[String],
    exact: &DnsFacts,
    registrable: impl FnOnce() -> DnsFacts,
    settings: &crate::settings::Values,
    token: &str,
    domain: &str,
) -> Result<(), Failure> {
    if !exact.answered {
        return could_not_check();
    }
    if exact.points_here(our_addresses, our_nameservers) || exact.verify.iter().any(|v| v == token) {
        return Ok(());
    }
    let reg = registrable();
    if !reg.answered {
        return could_not_check();
    }
    if reg.verify.iter().any(|v| v == token) {
        return Ok(());
    }
    let allowed = if reg.registered() { settings.flag(&ALLOW_REMOTE) } else { settings.flag(&ALLOW_UNREGISTERED) };
    if allowed {
        return Ok(());
    }
    reject(format!(
        "To add “{domain}” you must show that you own it. Point it to this server, or add this DNS record and try \
         again:\n{VERIFY_LABEL}.{domain} TXT {token}"
    ))
}

/// The server's own public addresses. A domain that resolves to one of them
/// points here; the helper is also told them, so it never reads record data
/// from this server (which a name server made here could otherwise fake).
pub(crate) fn our_addresses(state: &store::State) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    let mut add = |text: &str| {
        if let Ok(ip) = text.parse::<IpAddr>()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    };
    add(&state.shared_ip);
    for a in state.accounts.values() {
        add(&a.ip);
    }
    for a in resellers::all_addresses(state) {
        add(&a);
    }
    let v6 = crate::ipv6::addresses(state).into_iter().map(IpAddr::V6);
    for ip in crate::server::added_addresses(state).into_iter().chain(v6) {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// The account and the exact name a customer's add would bring onto the server,
/// when it needs an ownership check. This is the name `new_domain` actually adds,
/// with any `www.` already stripped the same way, so the proof is made for the
/// name that is added and not for one a `www.` would hide behind. `prove` reduces
/// it to its registrable form for the token and the "is it registered?" question.
/// None for an administrator (and for WHMCS, which acts as root) and for every
/// operation that adds no new domain; a subdomain of the account's own domain is
/// added through a different operation and so never reaches here.
pub(crate) fn domain_to_prove(caller: &Caller, op: &Op) -> Option<(String, String)> {
    if caller.is_administrator() {
        return None;
    }
    let (account, domain) = match op {
        Op::AddAlias { account, domain, .. } | Op::AddAddon { account, domain, .. } => (account, domain),
        Op::Rename { account, new, .. } => (account, new),
        _ => return None,
    };
    let domain = validate::domain(domain).ok()?;
    Some((account.clone(), bare(&domain).to_owned()))
}

/// Asks the helper what public DNS says about the domain and its verify record.
/// Runs without the state lock, because it waits on the network.
pub(crate) fn look_up(m: &dyn Machine, domain: &str, server_addresses: &[IpAddr]) -> DnsFacts {
    let ask = |name: String| match m.ask(&Question::Records { name, server_addresses: server_addresses.to_vec() }) {
        Ok(Answer::Records(records)) => records,
        _ => None,
    };
    // No answer about the domain itself means the check could not be made; the
    // default's `answered: false` keeps such a domain from being added.
    let Some(about) = ask(domain.to_owned()) else {
        return DnsFacts::default();
    };
    let verify = ask(format!("{VERIFY_LABEL}.{domain}")).unwrap_or_default();
    DnsFacts { addresses: about.addresses, nameservers: about.nameservers, verify: verify.txt, answered: true }
}

/// Proves, off the lock, that a customer may add this domain. The caller gathers
/// what it needs from the state first, then asks the helper.
pub(crate) fn prove(
    m: &dyn Machine,
    our_addresses: &[IpAddr],
    our_nameservers: &[String],
    settings: &crate::settings::Values,
    account: &str,
    domain: &str,
    secret: &str,
) -> Result<(), Failure> {
    // The token and the "is it registered?" question are judged on the
    // registrable domain (the eTLD+1 a person can own), so that a bare subdomain
    // of a registered name is not mistaken for an unregistered one that
    // `allowunregistereddomains` would let in. If the public suffix list cannot
    // name the registrable domain, the add is refused.
    let Some(registrable) = psl::domain_str(domain) else {
        return reject(format!("“{domain}” is not a domain that someone can own."));
    };
    let token = verify_token(secret, account, registrable);
    // The exact name first; the registrable domain only if it gives no proof.
    let exact = look_up(m, domain, our_addresses);
    let registrable_facts =
        || if registrable == domain { exact.clone() } else { look_up(m, registrable, our_addresses) };
    owns(our_addresses, our_nameservers, &exact, registrable_facts, settings, &token, domain)
}

/// Whether an account may get this new domain. `by_customer` adds what only an
/// administrator can decide.
pub(crate) fn may_add<S: system::System>(
    p: &Inner<S>,
    owner: &str,
    domain: &str,
    by_customer: bool,
) -> Result<(), Failure> {
    if domain.len() > LONGEST_NAME {
        return reject(format!("A domain on this server can have up to {LONGEST_NAME} characters."));
    }
    if all(p).any(|(_, taken)| bare(taken) == bare(domain)) {
        return reject(format!("The domain “{domain}” exists already on this server."));
    }
    not_foreign(p, owner, domain, if by_customer { By::Customer } else { By::Administrator })?;
    let base = without_star(domain);
    let hostname = p.system.hostname().to_ascii_lowercase();
    if base == hostname {
        return reject("This is the server's own name.");
    }
    if by_customer { not_the_servers(p, owner, domain, &HOST_NAME_SUBDOMAINS) } else { Ok(()) }
}

/// What only an administrator can decide about a new domain or DNS zone.
fn not_the_servers<S: system::System>(p: &Inner<S>, owner: &str, domain: &str, allowed: &Key) -> Result<(), Failure> {
    let base = without_star(domain);
    let hostname = p.system.hostname().to_ascii_lowercase();
    let mut own = p.store.state.dns.nameservers.iter().filter(|n| !n.is_empty()).chain([&hostname]);
    let part_of_host_name = below(base, &hostname) && !p.store.state.settings.flag(allowed);
    if part_of_host_name || own.any(|n| base == n || below(n, base)) {
        return reject("This domain belongs to the server.");
    }
    let zones = p.store.state.dns.zones.iter().map(|(name, z)| (&z.owner, name));
    if all(p).chain(zones).any(|(user, taken)| *user != owner && below(without_star(taken), base)) {
        return reject("Another account has a domain that is part of this one.");
    }
    Ok(())
}

/// "co.uk" and the like: whoever had it would keep everyone else out of it.
fn not_a_public_suffix(domain: &str) -> Result<(), Failure> {
    if psl::domain_str(domain).is_none() {
        return reject(format!("“{domain}” is a public suffix, not a domain that someone can own."));
    }
    Ok(())
}

fn not_in_root_zones<S: system::System>(p: &Inner<S>, domain: &str, allowed: &Key) -> Result<(), Failure> {
    // The zone of the server's own name is root's too, and would undo the setting.
    let hostname = p.system.hostname().to_ascii_lowercase();
    if below(without_star(domain), &hostname) && p.store.state.settings.flag(allowed) {
        return Ok(());
    }
    if p.store.state.dns.zones.iter().any(|(n, z)| z.owner == "root" && below(domain, n)) {
        return reject("This domain is part of one of the server's own zones.");
    }
    Ok(())
}

/// For the main domain of an account and for a zone, if a reseller chooses it.
pub(crate) fn reseller_may_choose<S: system::System>(p: &Inner<S>, owner: &str, domain: &str) -> Result<(), Failure> {
    not_a_public_suffix(domain)?;
    not_in_root_zones(p, domain, &HOST_NAME_ACCOUNTS)?;
    not_the_servers(p, owner, domain, &HOST_NAME_ACCOUNTS)
}

/// The new name of every domain that ends with this one, when it changes. Domains with a name of their own stay.
pub(crate) fn names_after<S: system::System>(
    p: &Inner<S>,
    user: &str,
    old: &str,
    new: &str,
) -> Result<BTreeMap<String, String>, Failure> {
    let d = own(p, user);
    let below_old = d.subdomains.keys().chain(d.aliases.keys()).filter(|n| below(n, old));
    let names = below_old.map(|n| (n.clone(), format!("{}{new}", &n[..n.len() - old.len()])));
    let map: BTreeMap<String, String> = names.chain([(old.to_owned(), new.to_owned())]).collect();
    for to in map.values() {
        if to.len() > LONGEST_NAME {
            return reject(format!("The account has subdomains, and “{to}” would be too long."));
        }
        if all(p).any(|(_, taken)| bare(taken) == bare(to)) {
            return reject(format!("The domain “{to}” exists already on this server."));
        }
    }
    Ok(map)
}

/// The name of a new alias or addon domain.
fn new_domain<S: system::System>(p: &Inner<S>, caller: &Caller, user: &str, text: &str) -> Result<String, Failure> {
    let domain = new_name(p, caller, user, text)?;
    if below(&p.account(user)?.domain, &domain) {
        return reject("The account's main domain is part of this domain.");
    }
    Ok(domain)
}

/// A name for any domain that is not a subdomain.
fn new_name<S: system::System>(p: &Inner<S>, caller: &Caller, user: &str, text: &str) -> Result<String, Failure> {
    let domain = validate::domain(text).map_err(Failure::Rejected)?;
    // Documented for aliases. The website answers to it anyway.
    let domain = bare(&domain).to_owned();
    not_a_public_suffix(&domain)?;
    let by_customer = !caller.is_administrator();
    may_add(p, user, &domain, by_customer)?;
    if by_customer {
        not_in_root_zones(p, &domain, &HOST_NAME_SUBDOMAINS)?;
        not_common(p, &domain)?;
    }
    Ok(domain)
}

// ---- document roots ----

/// Folders of a home directory that hold something else than websites.
const NOT_FOR_WEBSITES: &[&str] = &["access-logs", "cgi-bin", "etc", "logs", "mail", "perl5", "ssl", "tmp", "var"];

/// A folder relative to the home directory. Only characters that mean nothing
/// in the web server's configuration.
fn folder(home: &str, text: &str) -> Result<String, Failure> {
    let text = text.strip_prefix(home).filter(|t| t.starts_with('/')).unwrap_or(text);
    let parts: Vec<&str> = text.split('/').filter(|p| !p.is_empty()).collect();
    let good =
        |p: &&str| p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && ![".", ".."].contains(p);
    let first = parts.first().copied().unwrap_or(".");
    if !parts.iter().all(good) || first.starts_with(['.', '-']) || NOT_FOR_WEBSITES.contains(&first) || text.len() > 500
    {
        return reject(
            "The document root must be a folder in the home directory, of letters, digits, “-”, “_” and “.”, and not \
             one that the server uses.",
        );
    }
    Ok(parts.join("/"))
}

/// The folder of a new or changed website. Documented: a place elsewhere becomes one in public_html.
fn chosen_folder<S: system::System>(p: &Inner<S>, home: &str, text: &str) -> Result<String, Failure> {
    let folder = folder(home, text)?;
    let inside = folder == "public_html" || folder.starts_with("public_html/");
    if inside || !p.store.state.settings.flag(&IN_PUBLIC_HTML) {
        return Ok(folder);
    }
    Ok(format!("public_html/{folder}"))
}

fn default_folder(name: &str, parent: &str, is_main: bool) -> String {
    let label = if is_main { name.strip_suffix(parent).unwrap_or(name).trim_end_matches('.') } else { name };
    format!("public_html/{}", label.replace('*', "_wildcard_"))
}

// ---- reading ----

fn own<'a, S: system::System>(p: &'a Inner<S>, user: &str) -> std::borrow::Cow<'a, Domains> {
    match p.store.state.domains.accounts.get(user) {
        Some(d) => std::borrow::Cow::Borrowed(d),
        None => std::borrow::Cow::Owned(Domains::default()),
    }
}

/// The account's websites, the main one first.
pub(crate) fn websites<S: system::System>(p: &Inner<S>, user: &str) -> Vec<Website> {
    let Some(a) = p.store.state.accounts.get(user) else { return Vec::new() };
    let d = own(p, user);
    let make = |name: &String, on: Option<&String>, docroot: &str, canonical| {
        let aliases: Vec<String> =
            d.aliases.iter().filter(|(_, a)| a.on.as_ref() == on).map(|(n, _)| n.clone()).collect();
        let here = |r: &&Redirect| r.domain == *name || aliases.contains(&r.domain);
        Website {
            name: name.clone(),
            docroot: format!("{}/{docroot}", a.home),
            canonical,
            redirects: d.redirects.iter().filter(here).cloned().collect(),
            web: web::settings(p, user, name),
            tls: ssl::tls(p, user, name),
            security: crate::security::Site::of(p, user, name),
            apps: Vec::new(),
            shows: None,
            aliases,
        }
    };
    let with_apps = |mut w: Website| {
        w.apps = apps::routes(&p.store.state, user, &w.names());
        w.shows = apps::web::shown(&p.store.state, user, &w.names());
        w
    };
    let main = if d.main_docroot.is_empty() { "public_html" } else { &d.main_docroot };
    let mut all = vec![make(&a.domain, None, main, false)];
    all.extend(d.subdomains.iter().map(|(n, s)| make(n, Some(n), &s.docroot, s.canonical)));
    all.into_iter().map(with_apps).collect()
}

/// Every domain of the account that is not a wildcard, the main one first.
pub(crate) fn names(state: &store::State, user: &str) -> Vec<String> {
    let Some(a) = state.accounts.get(user) else { return Vec::new() };
    let more = state.domains.accounts.get(user).into_iter().flat_map(|d| d.aliases.keys().chain(d.subdomains.keys()));
    std::iter::once(&a.domain).chain(more.filter(|n| !n.starts_with("*."))).cloned().collect()
}

/// For an account whose mail is here for another server: its domains beside the main one.
pub(crate) fn set_mail_domains(state: &mut store::State, user: &str, more: &BTreeSet<String>) {
    let aliases = more.iter().map(|d| (d.clone(), Alias { on: None, own_zone: false })).collect();
    state.domains.accounts.insert(user.into(), Domains { aliases, ..Domains::default() });
}

/// Names of subdomains that need an address in the account's DNS zones.
pub(crate) fn names_in_dns<S: system::System>(p: &Inner<S>, user: &str) -> Vec<String> {
    own(p, user).subdomains.keys().flat_map(|n| host_names(n)).collect()
}

fn host_names(name: &str) -> Vec<String> {
    let www = (!name.starts_with("*.")).then(|| format!("www.{name}"));
    [Some(name.to_owned()), www].into_iter().flatten().collect()
}

fn describe<S: system::System>(p: &Inner<S>, user: &str) -> Option<Account> {
    let a = p.store.state.accounts.get(user)?;
    let d = own(p, user);
    let websites = websites(p, user)
        .into_iter()
        .map(|w| panelkeel_proto::domains::Website {
            parent: d.subdomains.get(&w.name).map(|s| s.parent.clone()).unwrap_or_default(),
            https: w.tls.is_some(),
            trusted: ssl::trusted(p, user, &w),
            aliases: w.aliases,
            domain: w.name,
            docroot: w.docroot,
            canonical: w.canonical,
            php: web::version_of(p, w.web.version.as_deref()),
        })
        .collect();
    Some(Account {
        user: user.into(),
        owner: a.owner.clone(),
        home: a.home.clone(),
        ip: a.ip.clone(),
        ipv6: crate::ipv6::of(&p.store.state, user),
        contact_email: a.contact_email.clone(),
        websites,
        redirects: d.redirects.clone(),
    })
}

// ---- changing ----

/// How the account's DNS follows a change.
#[derive(Default)]
struct Dns {
    new_zone: Option<String>,
    old_zone: Option<String>,
    new_names: Vec<String>,
    old_names: Vec<String>,
}

/// Records a change and publishes it: certificates, websites, then DNS. An
/// error takes back everything. Returns what does not work on this server.
fn apply<S: system::System>(
    p: &mut Inner<S>,
    user: &str,
    dns: Dns,
    edit: impl FnOnce(&mut Domains),
) -> Result<Vec<String>, Failure> {
    let suspended = p.account(user)?.suspension.is_some();
    let (domains, storage) = (own(p, user).into_owned(), p.storage(user));
    let mut gone: Vec<String> = websites(p, user).into_iter().map(|w| w.name).collect();
    let names_before = names(&p.store.state, user);
    p.store
        .update(|s| edit(s.domains.accounts.entry(user.into()).or_default()))
        .map_err(internal("save the change"))?;

    let publish = |p: &mut Inner<S>| {
        let site = p.site(user, suspended)?;
        p.system.publish_site(&site).map_err(internal("update the website"))
    };
    let mut done = ssl::websites_changed(p, user).map_err(internal("make a certificate")).and_then(|()| publish(p));
    let mut notes = Vec::new();
    let live = done.is_ok();
    if let Ok(published) = done {
        if !published {
            notes.push("The website is not published, because this server has no supported web server.".to_owned());
        }
        let changed = dns::follow(p, user, dns.new_zone, dns.old_zone, &dns.new_names, &dns.old_names);
        done = changed.map(|more| {
            notes.extend(more);
            true
        });
    }
    if let Err(e) = done {
        let restored = p
            .store
            .update(|s| s.domains.accounts.insert(user.into(), domains))
            .and_then(|_| p.restore_storage(user, storage))
            .map_err(internal("undo the change"));
        // The new keys go last, because the web server may still use them. A
        // failed update of the website has taken itself back.
        match restored.and_then(|keys| if live { publish(p).map(|_| keys) } else { Ok(keys) }) {
            Ok(keys) => p.remove_keys(user, &keys),
            Err(_) => panelkeel_log::error!("a change of the domains of {user} was not undone completely"),
        }
        return Err(e);
    }
    gone.retain(|name| websites(p, user).iter().all(|w| w.name != *name));
    web::websites_gone(p, user, &gone);
    stats::websites_gone(p, user, &gone);
    if let Err(e) = p.system.remove_logs(&gone) {
        panelkeel_log::error!("logs of removed websites of {user} are left over: {e}");
    }
    notes.extend(mail::domains_changed(p, user, &names_before));
    notes.extend(crate::ftp::domains_changed(p, user));
    notes.extend(crate::webdisk::domains_changed(p, user));
    crate::calendars::domains_changed(p, user);
    // After the services, whose logins are gone by now.
    notes.extend(crate::people::domains_changed(p, user));
    apps::domains_changed(p, user);
    if let Err(e) = p.tidy_storage(user, &storage) {
        panelkeel_log::error!("unused certificates of {user} are left over: {e}");
    }
    Ok(notes)
}

fn full(count: usize, limit: Limit, what: &str) -> Result<(), Failure> {
    match limit {
        Some(most) if count as u64 >= most => reject(format!("The account may have {most} {what}, and has them all.")),
        _ => Ok(()),
    }
}

/// Whether the account and the server have room for one more domain.
fn room<S: system::System>(p: &Inner<S>, user: &str, kind: Kind) -> Result<(), Failure> {
    let (limits, d) = (&p.account(user)?.limits, own(p, user));
    let aliases = |addon: bool| d.aliases.values().filter(|a| a.on.is_some() == addon).count();
    match kind {
        // Undocumented: those below addon domains count too.
        Kind::Sub => full(d.subdomains.len(), limits.subdomains, "subdomains")?,
        Kind::Addon => full(aliases(true), limits.addon_domains, "addon domains")?,
        Kind::Alias => full(aliases(false), limits.parked_domains, "aliases")?,
        Kind::Main => {}
    }
    if d.subdomains.len() + d.aliases.len() >= MAX_DOMAINS {
        return reject(format!("An account can have up to {MAX_DOMAINS} domains on this server."));
    }
    let state = &p.store.state;
    let websites = state.accounts.len() + state.domains.accounts.values().map(|d| d.subdomains.len()).sum::<usize>();
    if kind == Kind::Sub && websites >= p.system.website_room() {
        return reject(
            "The web server has no room for more websites. The administrator must raise its limit of open files.",
        );
    }
    Ok(())
}

fn make_folder<S: system::System>(p: &mut Inner<S>, user: &str, path: &str) -> Result<(), Failure> {
    let (home, uid) = (p.account(user)?.home.clone(), p.account(user)?.uid);
    let gid = p.system.group_id(user).map_err(internal("look up the group"))?;
    p.system.make_folder(&home, uid, gid, path).map_err(|e| {
        panelkeel_log::error!("folder {path} of {user}: {e}");
        Failure::Rejected("The folder for the website could not be made. Is there a file with this name?".into())
    })
}

/// A checked subdomain, ready to be recorded.
fn new_subdomain<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    user: &str,
    text: &str,
    parent: Option<&str>,
    docroot: Option<&str>,
    canonical: bool,
) -> Result<(String, Subdomain), Failure> {
    let name = name(text)?;
    let (a, d) = (p.account(user)?, own(p, user));
    let parents = std::iter::once(&a.domain).chain(d.aliases.keys());
    let parent = match parent {
        Some(given) => {
            let given = validate::domain(given).map_err(Failure::Rejected)?;
            parents.into_iter().find(|p| **p == given)
        }
        None => parents.filter(|p| below(&name, p)).max_by_key(|p| p.len()),
    };
    let Some(parent) = parent.filter(|p| below(&name, p)) else {
        return reject("A subdomain must be part of the account's main domain, an addon domain or an alias.");
    };
    let label = name.strip_suffix(parent.as_str()).unwrap_or(&name).trim_end_matches('.');
    if RESERVED.contains(&label) || label.starts_with("www.") {
        return reject(format!("The name “{label}” is reserved."));
    }
    may_add(p, user, &name, !caller.is_administrator())?;
    room(p, user, Kind::Sub)?;
    let docroot = match docroot {
        Some(given) => chosen_folder(p, &a.home, given)?,
        None => default_folder(&name, parent, *parent == a.domain),
    };
    let parent = parent.clone();
    Ok((name, Subdomain { parent, docroot, canonical }))
}

pub(crate) fn owner<S: system::System>(p: &Inner<S>, caller: &Caller, domain: &str) -> Result<String, Failure> {
    // Undocumented privilege. These do what an account's own functions do.
    let accounts = p.scope(caller, &None, "cpanel-api")?;
    match all(p).find(|(user, name)| *name == domain && accounts.iter().any(|(u, _)| u == *user)) {
        Some((user, _)) => Ok(user.clone()),
        None => reject(missing(domain)),
    }
}

pub(crate) fn missing(domain: &str) -> String {
    format!("No account has the domain “{}”.", domain.escape_debug())
}

/// The account that has the domain, whoever asks.
pub(crate) fn owner_of<S: system::System>(p: &Inner<S>, domain: &str) -> Option<String> {
    let domain = name(domain).ok()?;
    all(p).find(|(_, n)| **n == domain).map(|(user, _)| user.clone())
}

pub(crate) const NO_PARENT: &str = "No account has a domain that this subdomain is part of.";

/// The account that has the domain above this name.
pub(crate) fn owner_of_parent<S: system::System>(p: &Inner<S>, text: &str) -> Option<String> {
    let wanted = name(text).ok()?;
    all(p).filter(|(_, n)| below(&wanted, n)).max_by_key(|(_, n)| n.len()).map(|(user, _)| user.clone())
}

/// The account whose website answers to this name.
pub(crate) fn owner_of_site<S: system::System>(p: &Inner<S>, text: &str) -> Option<String> {
    let wanted = name(text).ok()?;
    let answers = |user: &&String| websites(p, user).iter().any(|w| w.names().contains(&wanted));
    p.store.state.accounts.keys().find(answers).cloned()
}

/// The feature that a domain of the account belongs to.
pub(crate) fn feature_of<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> &'static [&'static str] {
    match name(domain).ok().and_then(|d| kind_of(p, user, &d).ok()) {
        Some(Kind::Sub) => &["subdomains"],
        Some(Kind::Addon) => &["addondomains"],
        Some(Kind::Alias) => &["parkeddomains"],
        // The part refuses these.
        Some(Kind::Main) | None => &[],
    }
}

/// The website that shows this alias or addon domain.
pub(crate) fn shown_on<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> Option<String> {
    let on = own(p, user).aliases.get(domain)?.on.clone();
    on.or_else(|| p.account(user).ok().map(|a| a.domain.clone()))
}

/// The account that a new subdomain belongs to, and the domain above it.
/// Without an account, the caller must be allowed to use the one found.
pub(crate) fn parent<S: system::System>(
    p: &Inner<S>,
    caller: &Caller,
    account: Option<&str>,
    subdomain: &str,
) -> Option<(String, Option<String>)> {
    let wanted = name(subdomain).ok()?;
    let accounts = p.scope(caller, &None, "cpanel-api").unwrap_or_default();
    let mine = |user: &str| account.map_or_else(|| accounts.iter().any(|(a, _)| a == user), |a| a == user);
    let found = all(p).filter(|(u, n)| below(&wanted, n) && mine(u)).max_by_key(|(_, n)| n.len());
    let found = found.map(|(u, n)| (u.clone(), Some(n.clone())));
    found.or_else(|| account.map(|a| (a.to_owned(), None)))
}

pub(crate) fn kind_of<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> Result<Kind, Failure> {
    let d = own(p, user);
    match d.aliases.get(domain) {
        Some(Alias { on: Some(_), .. }) => Ok(Kind::Addon),
        Some(_) => Ok(Kind::Alias),
        None if d.subdomains.contains_key(domain) => Ok(Kind::Sub),
        None if p.account(user)?.domain == domain => Ok(Kind::Main),
        None => reject(format!("The account has no domain “{}”.", domain.escape_debug())),
    }
}

fn docroot_of<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> String {
    let found = websites(p, user).into_iter().find(|w| w.name == domain || w.aliases.iter().any(|a| a == domain));
    found.map(|w| w.docroot).unwrap_or_default()
}

/// Whether a zone must be made for a new alias. One that the account has already is used as it is.
fn needs_zone<S: system::System>(p: &Inner<S>, user: &str, domain: &str) -> Result<bool, Failure> {
    match p.store.state.dns.zones.get(domain) {
        None => Ok(true),
        Some(z) if z.owner == user => Ok(false),
        Some(_) => reject(format!("A DNS zone for “{domain}” exists already.")),
    }
}

/// Checks an address that goes into the web server's configuration. Returns it without its scheme.
pub(crate) fn web_address(text: &str) -> Result<&str, Failure> {
    let wrong = "The target must be a complete address that begins with “http://” or “https://”. Encode special \
                 characters with “%”.";
    let rest = text.strip_prefix("https://").or(text.strip_prefix("http://"));
    let Some(rest) = rest.filter(|_| text.len() <= 1000) else { return reject(wrong) };
    // What the web server's configuration gives a meaning to is not among these.
    if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#@!&'()*+,;=%".contains(&b)) {
        return reject(wrong);
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = host.split_once(':').unwrap_or((host, "80"));
    if port.parse::<u16>().is_err() || host.parse::<std::net::Ipv4Addr>().is_err() && validate::domain(host).is_err() {
        return reject(wrong);
    }
    Ok(rest)
}

fn redirect<S: system::System>(p: &Inner<S>, user: &str, r: &mut Redirect) -> Result<(), Failure> {
    r.domain = validate::domain(&r.domain).map_err(Failure::Rejected)?;
    kind_of(p, user, &r.domain)?;
    let ordinary = |b: u8| b.is_ascii_alphanumeric() || b"/._~-".contains(&b);
    if !r.path.starts_with('/') || r.path.len() > 250 || !r.path.bytes().all(ordinary) {
        return reject("The path must begin with “/” and have only letters, digits, “-”, “_”, “.”, “~” and “/”.");
    }
    if r.path.len() > 1 {
        r.path.truncate(r.path.trim_end_matches('/').len().max(1));
    }
    let rest = web_address(&r.target)?;
    if r.wildcard && rest.contains(['%', '?', '#']) {
        return reject("The target of a wildcard redirect cannot contain “%”, “?” or “#”.");
    }
    let d = own(p, user);
    if d.redirects.len() >= MAX_REDIRECTS {
        return reject(format!("An account can have up to {MAX_REDIRECTS} redirects."));
    }
    if d.redirects.iter().any(|o| (&o.domain, &o.path) == (&r.domain, &r.path)) {
        return reject("There is a redirect for this path already. Delete it first.");
    }
    Ok(())
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let known = |p: &Inner<S>, user: &str| {
        caller.may_use(user)?;
        p.account(user).map(|_| ())
    };
    let changed = |p: &Inner<S>, user: String, domain: String, kind, notes| {
        let docroot = docroot_of(p, &user, &domain);
        Ok(Reply::Changed(Box::new(Changed { user, domain, kind, docroot, notes })))
    };
    match op {
        Op::List { account } => {
            let accounts = p.scope(caller, &account, "list-accts")?;
            Ok(Reply::Accounts(accounts.iter().filter_map(|(u, _)| describe(p, u)).collect()))
        }
        Op::AddSubdomain { account, name: text, parent: above, docroot, canonical } => {
            let user = match account {
                Some(user) => user,
                None => {
                    let wanted = name(&text)?;
                    let accounts = p.scope(caller, &None, "cpanel-api")?;
                    let parents = all(p).filter(|(u, n)| below(&wanted, n) && accounts.iter().any(|(a, _)| a == *u));
                    match parents.max_by_key(|(_, n)| n.len()) {
                        Some((user, _)) => user.clone(),
                        None => return reject(NO_PARENT),
                    }
                }
            };
            known(p, &user)?;
            let (name, new) = new_subdomain(p, caller, &user, &text, above.as_deref(), docroot.as_deref(), canonical)?;
            make_folder(p, &user, &new.docroot)?;
            let dns = Dns { new_names: host_names(&name), ..Dns::default() };
            let notes = apply(p, &user, dns, |d| {
                d.subdomains.insert(name.clone(), new);
            })?;
            changed(p, user, name, Kind::Sub, notes)
        }
        Op::AddAlias { account: user, domain, on } => {
            known(p, &user)?;
            let domain = new_domain(p, caller, &user, &domain)?;
            let on = on.map(|s| validate::domain(&s)).transpose().map_err(Failure::Rejected)?;
            // The main domain is the default.
            let on = on.filter(|s| p.account(&user).is_ok_and(|a| a.domain != *s));
            if on.as_ref().is_some_and(|s| !own(p, &user).subdomains.contains_key(s)) {
                return reject("The account has no such subdomain.");
            }
            let kind = if on.is_some() { Kind::Addon } else { Kind::Alias };
            room(p, &user, kind)?;
            let own_zone = needs_zone(p, &user, &domain)?;
            let dns = Dns { new_zone: own_zone.then(|| domain.clone()), ..Dns::default() };
            let notes = apply(p, &user, dns, |d| {
                d.aliases.insert(domain.clone(), Alias { on, own_zone });
            })?;
            changed(p, user, domain, kind, notes)
        }
        Op::Rename { account: user, domain, new } => {
            known(p, &user)?;
            let old = name(&domain)?;
            let kind = kind_of(p, &user, &old)?;
            let new = match kind {
                Kind::Main => new_name(p, caller, &user, &new)?,
                Kind::Addon | Kind::Alias => new_domain(p, caller, &user, &new)?,
                Kind::Sub => return reject("Only the main domain, addon domains and aliases can get another name."),
            };
            let notes = crate::accounts::renaming::run_domain(p, caller, &user, &old, &new)?;
            changed(p, user, new, kind, notes)
        }
        Op::AddAddon { account: user, domain, subdomain, docroot } => {
            known(p, &user)?;
            let domain = new_domain(p, caller, &user, &domain)?;
            let sub = validate::domain(&subdomain).map_err(Failure::Rejected)?;
            if below(&sub, &domain) || sub == domain {
                return reject("The subdomain must belong to another domain than the new one.");
            }
            room(p, &user, Kind::Addon)?;
            let new = match own(p, &user).subdomains.get(&sub) {
                None => Some(new_subdomain(p, caller, &user, &sub, None, docroot.as_deref(), false)?.1),
                Some(old) => {
                    let home = &p.account(&user)?.home;
                    if docroot.map(|t| chosen_folder(p, home, &t)).transpose()?.is_some_and(|f| f != old.docroot) {
                        return reject(format!("The subdomain {sub} exists already with another document root."));
                    }
                    None
                }
            };
            let own_zone = needs_zone(p, &user, &domain)?;
            let mut dns = Dns { new_zone: own_zone.then(|| domain.clone()), ..Dns::default() };
            if let Some(new) = &new {
                make_folder(p, &user, &new.docroot)?;
                dns.new_names = host_names(&sub);
            }
            let notes = apply(p, &user, dns, |d| {
                d.subdomains.extend(new.map(|n| (sub.clone(), n)));
                d.aliases.insert(domain.clone(), Alias { on: Some(sub), own_zone });
            })?;
            changed(p, user, domain, Kind::Addon, notes)
        }
        Op::Remove { account, domain, kind, subdomain } => {
            let domain = name(&domain)?;
            let user = match account {
                Some(user) => user,
                None => owner(p, caller, &domain)?,
            };
            known(p, &user)?;
            remove(p, user, domain, kind, subdomain)
        }
        Op::SetDocroot { account: user, domain, docroot } => {
            known(p, &user)?;
            let domain = name(&domain)?;
            let kind = kind_of(p, &user, &domain)?;
            let site = match kind {
                Kind::Sub => domain.clone(),
                Kind::Addon => own(p, &user).aliases[&domain].on.clone().unwrap_or_default(),
                _ => return reject("Only an administrator can change the document root of the main domain."),
            };
            let docroot = chosen_folder(p, &p.account(&user)?.home, &docroot)?;
            make_folder(p, &user, &docroot)?;
            let notes = apply(p, &user, Dns::default(), |d| {
                if let Some(s) = d.subdomains.get_mut(&site) {
                    s.docroot = docroot;
                }
            })?;
            changed(p, user, domain, kind, notes)
        }
        Op::SetMainDocroot { account: user, docroot } => {
            caller.need("cpanel-api")?;
            let a = p.account(&user)?.clone();
            let docroot = folder(&a.home, &docroot)?;
            if docroot != "public_html" && !docroot.starts_with("public_html/") {
                return reject("The document root must be public_html or a folder in it.");
            }
            let gid = p.system.group_id(&user).map_err(internal("look up the group"))?;
            if !p.system.has_folder(&a.home, a.uid, gid, &docroot).map_err(internal("look at the folder"))? {
                return reject("This folder does not exist.");
            }
            let notes = apply(p, &user, Dns::default(), |d| d.main_docroot = docroot)?;
            changed(p, user, a.domain, Kind::Main, notes)
        }
        Op::AddRedirect { account: user, redirect: mut new } => {
            known(p, &user)?;
            redirect(p, &user, &mut new)?;
            let domain = new.domain.clone();
            let kind = kind_of(p, &user, &domain)?;
            let notes = apply(p, &user, Dns::default(), |d| d.redirects.push(new))?;
            changed(p, user, domain, kind, notes)
        }
        Op::RemoveRedirect { account: user, domain, path } => {
            known(p, &user)?;
            let domain = validate::domain(&domain).map_err(Failure::Rejected)?;
            let kind = kind_of(p, &user, &domain)?;
            let same = |r: &Redirect| r.domain == domain && r.path.trim_end_matches('/') == path.trim_end_matches('/');
            if !own(p, &user).redirects.iter().any(same) {
                return reject("There is no such redirect.");
            }
            let notes = apply(p, &user, Dns::default(), |d| d.redirects.retain(|r| !same(r)))?;
            changed(p, user, domain, kind, notes)
        }
    }
}

fn remove<S: system::System>(
    p: &mut Inner<S>,
    user: String,
    domain: String,
    wanted: Option<Kind>,
    subdomain: Option<String>,
) -> Result<Reply, Failure> {
    let kind = kind_of(p, &user, &domain)?;
    let d = own(p, &user).into_owned();
    let docroot = docroot_of(p, &user, &domain);
    if wanted.is_some_and(|w| w != kind) {
        let what = match kind {
            Kind::Main => "the main domain",
            Kind::Addon => "an addon domain",
            Kind::Alias => "an alias",
            Kind::Sub => "a subdomain",
        };
        return reject(format!("“{domain}” is {what}."));
    }
    let list = |names: Vec<&String>| names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ");
    let using = |sub: &String| -> Vec<&String> {
        d.aliases.iter().filter(|(n, a)| a.on.as_ref() == Some(sub) && **n != domain).map(|(n, _)| n).collect()
    };
    let children: Vec<&String> = d.subdomains.iter().filter(|(_, s)| s.parent == domain).map(|(n, _)| n).collect();
    if !children.is_empty() && kind != Kind::Main {
        return reject(format!("First remove the subdomains of this domain: {}.", list(children)));
    }
    let mut dns = Dns::default();
    let mut notes = Vec::new();
    let mut gone = vec![domain.clone()];
    match kind {
        Kind::Main => return reject("The main domain goes only with the account."),
        Kind::Sub => {
            let addons = using(&domain);
            if !addons.is_empty() {
                return reject(format!("First remove the addon domains that use this subdomain: {}.", list(addons)));
            }
            dns.old_names = host_names(&domain);
        }
        Kind::Addon | Kind::Alias => {
            let alias = &d.aliases[&domain];
            if let Some(sub) = subdomain {
                let sub = validate::domain(&sub).map_err(Failure::Rejected)?;
                if alias.on.as_ref() != Some(&sub) {
                    return reject(format!("The domain “{domain}” does not belong to the subdomain “{sub}”."));
                }
                let others = using(&sub);
                if others.is_empty() {
                    dns.old_names = host_names(&sub);
                    gone.push(sub);
                } else {
                    notes.push(format!("The subdomain {sub} stays, because it is also used by {}.", list(others)));
                }
            }
            dns.old_zone = alias.own_zone.then(|| domain.clone());
        }
    }
    notes.extend(apply(p, &user, dns, |d| {
        for name in &gone {
            d.subdomains.remove(name);
            d.aliases.remove(name);
        }
        d.redirects.retain(|r| !gone.contains(&r.domain));
    })?);
    Ok(Reply::Changed(Box::new(Changed { user, domain, kind, docroot, notes })))
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
/// The zones go with the account's other zones.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    p.store.update(|s| {
        s.domains.accounts.remove(user);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Panel, store::Store};
    use panelkeel_proto::watch::Records;
    use panelkeel_proto::{Auth, Limits, Op as Any, Outcome, Reply as AnyReply, Request, dns as zones};

    /// bob may have three of each kind.
    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        let three = Some(3);
        let limits = Limits { subdomains: three, addon_domains: three, parked_domains: three, ..Limits::default() };
        any(&p, Any::AddPackage { name: "three".into(), limits }).unwrap();
        create(&p, "bob", "bob.example").unwrap();
        create(&p, "eve", "eve.example").unwrap();
        (p, dir)
    }

    fn any(p: &Panel<FakeSystem>, op: Any) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn create(p: &Panel<FakeSystem>, user: &str, domain: &str) -> Outcome {
        let (user, domain, package) = (user.into(), domain.into(), "three".into());
        any(p, Any::CreateAccount { user, domain, password: None, contact_email: String::new(), package })
    }

    /// Runs an operation as the account itself.
    fn own(p: &Panel<FakeSystem>, user: &str, op: Op) -> Result<Changed, String> {
        let caller = Caller {
            user: user.into(),
            acls: BTreeSet::new(),
            how: crate::session::How::Local,
            reach: crate::access::Reach::Own,
            member: None,
            mailbox: None,
            program: false,
        };
        match p.inner.lock().unwrap().run(caller, Any::Domains(op)) {
            Ok(AnyReply::Domains(Reply::Changed(c))) => Ok(*c),
            Ok(other) => panic!("{other:?}"),
            Err(Failure::Rejected(m)) => Err(m),
            Err(e) => Err(format!("{e:?}")),
        }
    }

    fn root(p: &Panel<FakeSystem>, op: Op) -> Result<Changed, String> {
        match any(p, Any::Domains(op)) {
            Ok(AnyReply::Domains(Reply::Changed(c))) => Ok(*c),
            Err(Failure::Rejected(m)) => Err(m),
            other => panic!("{other:?}"),
        }
    }

    fn sub(user: &str, name: &str, docroot: Option<&str>) -> Op {
        let docroot = docroot.map(Into::into);
        Op::AddSubdomain { account: Some(user.into()), name: name.into(), parent: None, docroot, canonical: false }
    }

    fn alias(user: &str, domain: &str) -> Op {
        Op::AddAlias { account: user.into(), domain: domain.into(), on: None }
    }

    fn addon(user: &str, domain: &str, subdomain: &str) -> Op {
        Op::AddAddon { account: user.into(), domain: domain.into(), subdomain: subdomain.into(), docroot: None }
    }

    fn remove(user: &str, domain: &str, subdomain: Option<&str>) -> Op {
        let subdomain = subdomain.map(Into::into);
        Op::Remove { account: Some(user.into()), domain: domain.into(), kind: None, subdomain }
    }

    fn zone(name: &str, owner: Option<&str>) -> Any {
        let (zone, ip, owner) = (name.into(), "192.0.2.7".into(), owner.map(Into::into));
        Any::Dns(zones::Op::AddZone { zone, ip, ipv6: None, template: zones::Template::Standard, owner })
    }

    fn redirect(path: &str, target: &str, wildcard: bool) -> Op {
        let redirect = Redirect {
            domain: "bob.example".into(),
            www: Www::Both,
            path: path.into(),
            target: target.into(),
            wildcard,
            permanent: true,
        };
        Op::AddRedirect { account: "bob".into(), redirect }
    }

    /// Everything that a change could leave behind.
    fn snapshot(p: &Panel<FakeSystem>, dir: &tempfile::TempDir) -> (String, String, Vec<String>, String) {
        let inner = p.inner.lock().unwrap();
        (
            std::fs::read_to_string(dir.path().join("state.json")).unwrap(),
            format!("{:?}", inner.system.sites),
            inner.system.ssl.keys.keys().map(|(u, k)| format!("{u} {k}")).collect(),
            format!("{:?}", inner.system.dns.zones),
        )
    }

    #[test]
    fn a_domain_brings_its_parts_and_takes_them_along() {
        let (p, d) = panel();
        let before = snapshot(&p, &d);
        assert_eq!(own(&p, "bob", sub("bob", "Shop.bob.example", None)).unwrap().docroot, "/home/bob/public_html/shop");
        own(&p, "bob", addon("bob", "second.example", "second.bob.example")).unwrap();
        own(&p, "bob", alias("bob", "www.third.example")).unwrap();
        own(&p, "bob", sub("bob", "blog.second.example", None)).unwrap();
        {
            let inner = p.inner.lock().unwrap();
            let sites = &inner.system.sites["bob"].websites;
            let names: Vec<_> = sites.iter().map(|w| w.names().join(" ")).collect();
            assert_eq!(
                names,
                [
                    "bob.example www.bob.example third.example www.third.example",
                    "blog.second.example www.blog.second.example",
                    "second.bob.example www.second.bob.example second.example www.second.example",
                    "shop.bob.example www.shop.bob.example",
                ]
            );
            assert_eq!(sites[1].docroot, "/home/bob/public_html/blog.second.example");
            for w in sites {
                let c = crate::certificates::split(&w.tls.as_ref().unwrap().certificates).unwrap();
                assert_eq!(crate::certificates::describe(&c[0]).unwrap().domains, w.names());
            }
            assert_eq!(inner.system.ssl.keys.keys().filter(|(u, _)| u == "bob").count(), 4, "one each");
            let zones = &inner.system.dns.zones;
            assert_eq!(
                zones.keys().collect::<Vec<_>>(),
                ["bob.example", "eve.example", "second.example", "third.example"]
            );
            assert!(zones["bob.example"].contains("www.shop") && zones["second.example"].contains("www.blog"));
        }
        let e = own(&p, "bob", remove("bob", "second.example", Some("second.bob.example"))).unwrap_err();
        assert!(e.contains("blog.second.example"), "{e}");
        assert!(own(&p, "bob", remove("bob", "second.bob.example", None)).unwrap_err().contains("second.example"));
        own(&p, "bob", remove("bob", "blog.second.example", None)).unwrap();
        assert!(own(&p, "bob", remove("bob", "second.example", Some("shop.bob.example"))).is_err());
        own(&p, "bob", remove("bob", "second.example", Some("second.bob.example"))).unwrap();
        own(&p, "bob", remove("bob", "third.example", None)).unwrap();
        own(&p, "bob", remove("bob", "shop.bob.example", None)).unwrap();
        assert!(own(&p, "bob", remove("bob", "bob.example", None)).is_err());
        let after = snapshot(&p, &d);
        assert_eq!((before.2.len(), before.1.matches("bob").count()), (after.2.len(), after.1.matches("bob").count()));
        assert!(!after.0.contains("shop") && !after.3.contains("shop"));

        // Everything goes with the account, and a new one with the same name begins empty.
        own(&p, "bob", addon("bob", "second.example", "second.bob.example")).unwrap();
        any(&p, Any::RemoveAccount { user: "bob".into(), keep_dns: false }).unwrap();
        let after = snapshot(&p, &d);
        assert!(!after.0.contains("bob.example") && !after.3.contains("second"));
        create(&p, "bob", "other.example").unwrap();
        assert_eq!(p.inner.lock().unwrap().system.sites["bob"].websites.len(), 1);
    }

    #[test]
    fn nobody_takes_what_belongs_to_others() {
        let (p, _d) = panel();
        own(&p, "bob", addon("bob", "second.example", "second.bob.example")).unwrap();
        own(&p, "bob", alias("bob", "deep.third.example")).unwrap();
        any(&p, zone("zone.example", Some("bob"))).unwrap();
        any(&p, zone("provider.example", None)).unwrap();
        any(&p, Any::Dns(zones::Op::SetNameServers([Some("ns1.hoster.example".into()), None, None, None]))).unwrap();
        for name in [
            "bob.example",
            "www.bob.example",
            "BOB.example",
            "x.bob.example",
            "second.example",
            "a.b.second.example",
            "deep.third.example",
            // The parent of another account's domain.
            "third.example",
            "zone.example",
            "x.zone.example",
            // The server's own: example.com holds its host name.
            "server.example.com",
            "x.server.example.com",
            "example.com",
            "hoster.example",
            "ns1.hoster.example",
            "provider.example",
            "x.provider.example",
            // Public suffixes.
            "co.uk",
            "github.io",
            "example",
            "*.evil.example",
            "a_b.example",
            "evil.example\nServerAlias x",
            "../evil.example",
            "",
        ] {
            assert!(own(&p, "eve", alias("eve", name)).is_err(), "alias {name}");
            assert!(own(&p, "eve", addon("eve", name, "x.eve.example")).is_err(), "addon {name}");
            let taken = !["third.example", "example.com", "hoster.example", "github.io", "co.uk"].contains(&name);
            let taken = taken && !["ns1.hoster.example", "x.provider.example", "x.server.example.com"].contains(&name);
            assert_eq!(create(&p, "mallory", name).is_err(), taken, "account {name}");
            if !taken {
                any(&p, Any::RemoveAccount { user: "mallory".into(), keep_dns: false }).unwrap();
            }
        }
        for name in
            ["x.bob.example", "*.bob.example", "*.second.example", "x.nobody.example", "eve.example", "*.example"]
        {
            assert!(own(&p, "eve", sub("eve", name, None)).is_err(), "{name}");
        }
        // Not twice within an account either, whatever the kind.
        own(&p, "eve", sub("eve", "a.eve.example", None)).unwrap();
        for op in [sub("eve", "a.eve.example", None), alias("eve", "a.eve.example"), alias("eve", "eve.example")] {
            assert!(own(&p, "eve", op).is_err());
        }
        // A wildcard may not cover what an administrator gave to someone else.
        create(&p, "carl", "carl.eve.example").unwrap_err();
        assert!(create(&p, "carl", "sub.fresh.example").is_ok());
        assert!(own(&p, "eve", alias("eve", "fresh.example")).unwrap_err().contains("part of this one"));

        // Other accounts' domains cannot be changed, and they look like missing ones.
        let not_mine = own(&p, "eve", remove("eve", "second.example", None)).unwrap_err();
        assert_eq!(not_mine.replace("second", "x"), own(&p, "eve", remove("eve", "x.example", None)).unwrap_err());
        for op in [
            Op::List { account: Some("bob".into()) },
            Op::List { account: None },
            remove("bob", "second.example", None),
            Op::Remove { account: None, domain: "second.example".into(), kind: None, subdomain: None },
            sub("bob", "x.bob.example", None),
            Op::SetMainDocroot { account: "eve".into(), docroot: "public_html/x".into() },
            Op::RemoveRedirect { account: "bob".into(), domain: "bob.example".into(), path: "/".into() },
        ] {
            assert!(own(&p, "eve", op).unwrap_err().contains("MissingPrivilege"));
        }
    }

    #[test]
    fn labels_and_folders_are_checked() {
        let (p, _d) = panel();
        for label in
            ["www", "mail", "ftp", "cpanel", "www.shop", "a_b", "-a", "a..b", "a b", "$(id)", "a\"b", "*.*", "a.*"]
        {
            assert!(own(&p, "bob", sub("bob", &format!("{label}.bob.example"), None)).is_err(), "{label}");
        }
        let long = format!("{}.bob.example", ["a"; 115].join("."));
        assert!(own(&p, "bob", sub("bob", &long, None)).unwrap_err().contains("230"));
        for folder in [
            "/",
            "",
            ".",
            "..",
            "../eve/public_html",
            "public_html/../../eve",
            "/home/eve/public_html/../../bob/x",
            ".ssh",
            ".cpanel/x",
            "mail",
            "mail/x",
            "/home/bob/etc",
            "ssl",
            "tmp",
            "cgi-bin",
            "a b",
            "a\"b",
            "a\nb",
            "a$b",
            "a%{HTTP_HOST}",
            "a*",
            "-p",
            "é",
        ] {
            assert!(own(&p, "bob", sub("bob", "x.bob.example", Some(folder))).is_err(), "{folder:?}");
        }
        // Another account's home is only a name inside the own one.
        let done = own(&p, "bob", sub("bob", "x.bob.example", Some("/home/eve/public_html"))).unwrap();
        assert_eq!(done.docroot, "/home/bob/public_html/home/eve/public_html");
        assert_eq!(
            own(&p, "bob", sub("bob", "*.bob.example", None)).unwrap().docroot,
            "/home/bob/public_html/_wildcard_"
        );
        let op = |docroot: &str| Op::SetDocroot {
            account: "bob".into(),
            domain: "x.bob.example".into(),
            docroot: docroot.into(),
        };
        assert_eq!(own(&p, "bob", op("/home/bob/public_html//y/")).unwrap().docroot, "/home/bob/public_html/y");
        assert!(own(&p, "bob", op("../x")).is_err());
        let main = |docroot: &str| root(&p, Op::SetMainDocroot { account: "bob".into(), docroot: docroot.into() });
        assert!(main("public_html/missing").is_err() && main("other").is_err() && main("public_htmlx").is_err());
        assert_eq!(main("public_html/y").unwrap().docroot, "/home/bob/public_html/y");
        assert_eq!(main("public_html").unwrap().docroot, "/home/bob/public_html");
    }

    #[test]
    fn the_package_limits_each_kind() {
        let (p, _d) = panel();
        for n in 1..=3 {
            own(&p, "bob", alias("bob", &format!("alias{n}.example"))).unwrap();
            own(&p, "bob", addon("bob", &format!("addon{n}.example"), &format!("a{n}.bob.example"))).unwrap();
        }
        assert!(own(&p, "bob", alias("bob", "alias4.example")).unwrap_err().contains("3 aliases"));
        assert!(own(&p, "bob", addon("bob", "addon4.example", "a4.bob.example")).unwrap_err().contains("addon"));
        assert!(own(&p, "bob", sub("bob", "x.bob.example", None)).unwrap_err().contains("3 subdomains"));
        create(&p, "carl", "carl.example").unwrap();
        any(&p, Any::ChangePackage { user: "carl".into(), package: "default".into() }).unwrap();
        assert!(own(&p, "carl", alias("carl", "x.example")).is_err(), "the documented default is none");
        p.inner.lock().unwrap().system.domains.room = Some(3);
        assert!(own(&p, "carl", sub("carl", "x.carl.example", None)).unwrap_err().contains("no room"));
    }

    #[test]
    fn a_failure_changes_nothing() {
        let (p, d) = panel();
        own(&p, "bob", addon("bob", "second.example", "second.bob.example")).unwrap();
        let before = snapshot(&p, &d);
        type Break = fn(&mut FakeSystem, bool);
        let breaks: [Break; 3] =
            [|s, on| s.fail_sites = on, |s, on| s.dns.fail = on, |s, on| s.domains.fail_folders = on];
        for (n, set) in breaks.into_iter().enumerate() {
            set(&mut p.inner.lock().unwrap().system, true);
            assert!(own(&p, "bob", sub("bob", "x.bob.example", None)).is_err(), "{n}");
            assert!(own(&p, "bob", addon("bob", "x.example", "x.bob.example")).is_err(), "{n}");
            if n < 2 {
                assert!(own(&p, "bob", alias("bob", "x.example")).is_err());
                let op = remove("bob", "second.example", Some("second.bob.example"));
                assert!(own(&p, "bob", op).is_err(), "{n}");
            }
            set(&mut p.inner.lock().unwrap().system, false);
            assert!(before == snapshot(&p, &d), "{n}");
        }
    }

    #[test]
    fn records_and_zones_of_the_customer_are_left_alone() {
        let (p, _d) = panel();
        let edit = |zone: &str, name: &str, ip: &str| {
            let record = zones::Record {
                line_index: None,
                dname: name.into(),
                ttl: 60,
                record_type: "A".into(),
                data: vec![ip.into()],
            };
            let (account, zone) = (Some("bob".into()), zone.into());
            let op =
                zones::Op::EditZone { account, zone, serial: None, add: vec![record], edit: vec![], remove: vec![] };
            any(&p, Any::Dns(op)).unwrap();
        };
        edit("bob.example", "shop", "198.51.100.9");
        own(&p, "bob", sub("bob", "shop.bob.example", None)).unwrap();
        let text = |zone: &str| p.inner.lock().unwrap().system.dns.zones[zone].clone();
        assert!(text("bob.example").contains("www.shop"));
        // A reset forgets the customer's records but not the subdomains.
        any(&p, Any::Dns(zones::Op::ResetZone { zone: Some("bob.example".into()), owner: None })).unwrap();
        assert!(text("bob.example").contains("www.shop") && !text("bob.example").contains("198.51.100.9"));
        edit("bob.example", "shop", "198.51.100.9");
        own(&p, "bob", remove("bob", "shop.bob.example", None)).unwrap();
        assert!(text("bob.example").contains("198.51.100.9") && !text("bob.example").contains("www.shop"));

        // A zone from before the domain stays when the domain goes.
        any(&p, zone("old.example", Some("bob"))).unwrap();
        own(&p, "bob", alias("bob", "old.example")).unwrap();
        own(&p, "bob", remove("bob", "old.example", None)).unwrap();
        assert!(text("old.example").contains("192.0.2.7"));

        any(&p, Any::Dns(zones::Op::RemoveZone { zone: "bob.example".into() })).unwrap();
        let done = own(&p, "bob", sub("bob", "shop.bob.example", None)).unwrap();
        assert!(done.notes[0].contains("no DNS zone"), "{:?}", done.notes);
    }

    #[test]
    fn redirects_cannot_leave_their_place() {
        let (p, _d) = panel();
        for path in ["old", "/a b", "/a\"b", "/a\nb", "/%{X}", "/$1", "/a\\", "/(a", "/é"] {
            assert!(own(&p, "bob", redirect(path, "http://x.example/", false)).is_err(), "{path:?}");
        }
        for target in [
            "x.example",
            "ftp://x.example",
            "javascript:alert(1)",
            "http://",
            "http:///x",
            "http://x.example/ y",
            "http://x.example/\"",
            "http://x.example/\n",
            "http://x.example/$1",
            "http://x.example/${HOME}",
            "http://x.example/%{ENV:X}",
            "http://x.example/\\1",
            "http://user@x.example/",
            "http://x.example:99999/",
            "http://[::1]/",
        ] {
            assert!(own(&p, "bob", redirect("/x", target, false)).is_err(), "{target:?}");
        }
        assert!(own(&p, "bob", redirect("/x", "http://x.example/?a", true)).is_err());
        own(&p, "bob", redirect("/x/", "http://x.example:8080/?a=%20b", false)).unwrap();
        assert!(own(&p, "bob", redirect("/x", "http://y.example", false)).unwrap_err().contains("already"));
        assert_eq!(p.inner.lock().unwrap().system.sites["bob"].websites[0].redirects.len(), 1);
        let gone = |path: &str| {
            own(
                &p,
                "bob",
                Op::RemoveRedirect { account: "bob".into(), domain: "bob.example".into(), path: path.into() },
            )
        };
        assert!(gone("/y").is_err());
        gone("/x").unwrap();
    }

    #[test]
    fn suspension_covers_every_website() {
        let (p, _d) = panel();
        own(&p, "bob", addon("bob", "second.example", "second.bob.example")).unwrap();
        let op = Any::SuspendAccount { user: "bob".into(), reason: String::new(), lock: false, leave_ftp: false };
        any(&p, op).unwrap();
        let state = || {
            let inner = p.inner.lock().unwrap();
            (inner.system.sites["bob"].suspended, inner.system.sites["bob"].websites.len())
        };
        assert_eq!(state(), (true, 2));
        // A change by an administrator does not lift it.
        root(&p, sub("bob", "x.bob.example", None)).unwrap();
        assert_eq!(state(), (true, 3));
    }

    #[test]
    fn verify_token_is_specific_and_stable() {
        let t = verify_token("secret", "bob", "a.example");
        assert_eq!(t.len(), 64, "hex of 32 bytes");
        assert_eq!(t, verify_token("secret", "bob", "a.example"), "stable");
        assert_eq!(t, verify_token("secret", "bob", "www.a.example"), "www. does not matter");
        assert_ne!(t, verify_token("secret", "eve", "a.example"), "tied to the account");
        assert_ne!(t, verify_token("secret", "bob", "b.example"), "tied to the domain");
        assert_ne!(t, verify_token("other", "bob", "a.example"), "tied to the secret");
    }

    #[test]
    fn ownership_is_proven_by_address_name_server_or_token() {
        let here: IpAddr = "203.0.113.5".parse().unwrap();
        let elsewhere: IpAddr = "198.51.100.9".parse().unwrap();
        let ips = [here];
        let ns = ["ns1.host.example".to_string()];
        let off = crate::settings::Values::default();
        let on = |name: &str| {
            serde_json::from_str::<crate::settings::Values>(&format!("{{\"Main/{name}\":\"1\"}}")).unwrap()
        };
        let token = verify_token("s", "bob", "a.example");
        let answered = |f: &dyn Fn(&mut DnsFacts)| {
            let mut d = DnsFacts { answered: true, ..DnsFacts::default() };
            f(&mut d);
            d
        };
        // `exact` is the name added; `reg` is the registrable domain it falls
        // back to (fetched only when the exact name gives no proof).
        let ok = |exact: &DnsFacts, reg: &DnsFacts, s: &crate::settings::Values| {
            owns(&ips, &ns, exact, || reg.clone(), s, &token, "a.example").is_ok()
        };
        let here_addr = answered(&|d| d.addresses = vec![here]);
        let here_ns = answered(&|d| d.nameservers = vec!["ns1.host.example.".into()]);
        let remote = answered(&|d| d.addresses = vec![elsewhere]);
        let with_token = answered(&|d| {
            d.addresses = vec![elsewhere];
            d.verify = vec![token.clone()];
        });
        let unregistered = answered(&|_| {});
        let none = DnsFacts::default();

        // No answer must never pass — neither for the exact name nor the
        // registrable domain it falls back to.
        assert!(!ok(&none, &here_addr, &off));
        assert!(!ok(&remote, &none, &off));
        // Points here is judged on the exact name, by address or name server,
        // and is not taken from the registrable domain.
        assert!(ok(&here_addr, &remote, &off));
        assert!(ok(&here_ns, &remote, &off));
        assert!(!ok(&remote, &here_addr, &off), "a subdomain that points away is not proven by its parent");
        // The token proves it at the exact name or at the registrable domain.
        assert!(ok(&with_token, &remote, &off));
        assert!(ok(&remote, &with_token, &off));
        // No proof: remote with no token, or another account's token.
        assert!(!ok(&remote, &remote, &off));
        let stolen = answered(&|d| {
            d.addresses = vec![elsewhere];
            d.verify = vec![verify_token("s", "eve", "a.example")];
        });
        assert!(!ok(&remote, &stolen, &off));
        // The settings switch each check off, and only its own case, judged on
        // the registrable domain.
        assert!(ok(&remote, &remote, &on("allowremotedomains")));
        assert!(!ok(&remote, &unregistered, &on("allowremotedomains")));
        assert!(ok(&remote, &unregistered, &on("allowunregistereddomains")));
        assert!(!ok(&remote, &remote, &on("allowunregistereddomains")));
    }

    #[test]
    fn a_customer_adds_a_domain_only_once_it_is_proven() {
        let (p, _d) = panel();
        // What the network-seeing helper will report for a name.
        let set = |p: &Panel<FakeSystem>, name: &str, records: Option<Records>| {
            p.with_system(|s| {
                s.server.now.lock().unwrap().records.insert(name.into(), records);
            });
        };
        let secret = p.inner.lock().unwrap().store.state.verify_secret.clone();
        assert_eq!(secret.len(), 64, "the server made a verify secret on first open");

        // Adds an alias as the account itself, through the path that proves it.
        // The caller is an ordinary customer (reach Own), so the proof runs.
        let prove = |p: &Panel<FakeSystem>, user: &str, domain: &str| -> Result<Changed, String> {
            let make = |_: &mut Inner<FakeSystem>| {
                Ok(Caller {
                    user: user.into(),
                    acls: BTreeSet::new(),
                    how: crate::session::How::Local,
                    reach: crate::access::Reach::Own,
                    member: None,
                    mailbox: None,
                    program: false,
                })
            };
            match p.run(&Auth::LocalRoot, Any::Domains(alias(user, domain)), make) {
                Ok(AnyReply::Domains(Reply::Changed(c))) => Ok(*c),
                Err(Failure::Rejected(m)) => Err(m),
                other => panic!("{other:?}"),
            }
        };

        // No answer from the helper (the default is overridden for this name):
        // the add is refused, never guessed.
        set(&p, "far.example", None);
        let e = prove(&p, "bob", "far.example").unwrap_err();
        assert!(e.contains("could not check"), "{e}");

        // Points here by address: allowed with no record of its own.
        set(&p, "here.example", Some(Records { addresses: vec!["192.0.2.1".parse().unwrap()], ..Default::default() }));
        set(&p, "_panelkeel-verify.here.example", Some(Records::default()));
        prove(&p, "bob", "here.example").unwrap();

        // Points away and has no token: refused, with the exact record to add.
        set(
            &p,
            "far.example",
            Some(Records { addresses: vec!["198.51.100.9".parse().unwrap()], ..Default::default() }),
        );
        set(&p, "_panelkeel-verify.far.example", Some(Records::default()));
        let e = prove(&p, "bob", "far.example").unwrap_err();
        let token = verify_token(&secret, "bob", "far.example");
        assert!(e.contains(&token) && e.contains("_panelkeel-verify.far.example"), "{e}");

        // The token proves ownership, even while the domain still points away.
        set(&p, "_panelkeel-verify.far.example", Some(Records { txt: vec![token], ..Default::default() }));
        prove(&p, "bob", "far.example").unwrap();

        // Points here is judged on the exact name: a subdomain that leads here
        // is allowed even when its registrable domain points elsewhere (a very
        // common customer setup).
        let away = || Some(Records { addresses: vec!["198.51.100.9".parse().unwrap()], ..Default::default() });
        let here = || Some(Records { addresses: vec!["192.0.2.1".parse().unwrap()], ..Default::default() });
        set(&p, "company.example", away());
        set(&p, "blog.company.example", here());
        prove(&p, "bob", "blog.company.example").unwrap();

        // But "is it registered?" is judged on the registrable domain: a
        // subdomain that does NOT lead here is refused when its registrable
        // domain is registered, even with allowunregistereddomains on (that
        // flag is only for names that are in no public DNS at all).
        set(&p, "other.example", away());
        set(&p, "shop.other.example", away());
        p.inner.lock().unwrap().store.state.settings =
            serde_json::from_str("{\"Main/allowunregistereddomains\":\"1\"}").unwrap();
        let e = prove(&p, "bob", "shop.other.example").unwrap_err();
        assert!(e.contains("must show that you own it") && e.contains("shop.other.example"), "{e}");

        // The proof is made for the name actually added: adding www.victim.example
        // really adds victim.example, so www leading here must not prove it when
        // victim.example points elsewhere. The message names victim.example.
        set(&p, "victim.example", away());
        set(&p, "www.victim.example", here());
        let e = prove(&p, "bob", "www.victim.example").unwrap_err();
        assert!(e.contains("must show that you own it") && e.contains("victim.example"), "{e}");
        assert!(!e.contains("www.victim.example"), "names the domain really added: {e}");

        // An administrator needs no proof: eve's remote domain goes straight in.
        p.inner.lock().unwrap().store.state.settings = crate::settings::Values::default();
        root(&p, alias("eve", "straight.example")).unwrap();
    }
}
