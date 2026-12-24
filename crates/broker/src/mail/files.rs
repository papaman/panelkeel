//! The files that Exim, Dovecot and SpamAssassin read for each message.
//!
//! They are always made from the whole record, and only what differs is
//! written. A program that reads one never sees half of it.

use super::{AccountMail, Outgoing, dovecot, routing, rules};
use crate::settings::{Key, Values};
use crate::store::{self, Account};
use panelkeel_places::here;
use panelkeel_proto::mail::{Quota, Routing};
use panelkeel_proto::profile::Role;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const DIR: &str = "/etc/panelkeel-mail";
/// Per account: who already got an automatic answer.
pub const SPOOL: &str = "/var/spool/panelkeel-mail";

pub(super) const LINKED_PEM: &str = "linked.pem";

/// Who may read a file besides root.
#[derive(Debug, Clone, PartialEq)]
pub enum Reader {
    Exim,
    Dovecot,
    Spamd,
    /// The group of the account, as which Exim opens it.
    Account(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct File {
    pub text: String,
    pub reader: Reader,
}

pub type Files = BTreeMap<PathBuf, File>;

/// How Dovecot passes a sign-in on, after it has checked the password. The rest of a line that has fields already.
pub(crate) fn proxy(host: &str) -> String {
    format!(" proxy=y host={host} starttls=yes")
}

/// Which servers have mail of accounts here, and whom to believe that it is they.
pub(super) fn linked(state: &store::State) -> Files {
    let names: String = state.nodes.keepers().into_iter().map(|h| format!("{h}: {h}\n")).collect();
    let mut trusted = String::new();
    if !names.is_empty() {
        // Without it only the certificates below count, and those are the servers' own.
        trusted = fs::read_to_string(here().authorities).unwrap_or_default();
        trusted.extend(state.nodes.certificates().into_iter().map(|c| format!("\n{c}\n")));
    }
    let file = |text| File { text, reader: Reader::Exim };
    [("linked", file(names)), (LINKED_PEM, file(trusted))].map(|(n, f)| (Path::new(DIR).join(n), f)).into()
}

/// `system` tells the password field and the group of a user of this server.
pub fn render(state: &store::State, host: &str, system: impl Fn(&str) -> (Option<String>, u32)) -> Files {
    let mut files = Files::new();
    let none = AccountMail::default();
    // Lines of the files that hold all accounts.
    let [
        mut owners,
        mut local,
        mut backup,
        mut accounts,
        mut boxes,
        mut uids,
        mut forwards,
        mut replies,
        mut lists,
        mut waiting,
    ] = std::array::from_fn(|_| String::new());
    let mut archives = String::new();
    let archiving = state.settings.flag(&super::ARCHIVE);
    let on = |off: &Key| !state.settings.flag(off);
    let (filters_spam, has_folder) = (on(&super::NO_SPAM_FILTER), on(&super::NO_SPAM_FOLDER));
    let (mut logins, mut users) = (String::new(), String::new());
    let mut redirects = state.mail.redirects.clone();
    let mut add = |path: PathBuf, text: String, reader: Reader| {
        files.insert(path, File { text, reader });
    };
    let etc = |dir: &str, name: &str| Path::new("/etc").join(dir).join(name);
    let own = |dir: &str, name: &str| Path::new(DIR).join(dir).join(name);

    for (user, a) in &state.accounts {
        let m = state.mail.accounts.get(user).unwrap_or(&none);
        let suspended = a.suspension.is_some();
        let (field, gid) = system(user);
        // The other server filters, sorts and answers. Here is only who the mail belongs to.
        let keeper = state.nodes.keeper_of(user);
        let closed = state.nodes.is_closed(user);
        let domains = super::domains_of(state, user);
        for domain in &domains {
            owners += &format!("{domain}: {user}\n");
            if let Some(to) = m.redirects.get(domain) {
                redirects.entry(domain.clone()).or_insert_with(|| to.clone());
            }
            match routing(state, host, user, domain).0 {
                Routing::Secondary if !state.profile.on(Role::RelayMail) => {}
                Routing::Secondary => backup += &format!("{domain}\n"),
                Routing::Remote => {}
                Routing::Local | Routing::Auto => local += &format!("{domain}\n"),
            }
            add(etc("valiases", domain), aliases(m, user, domain, suspended), Reader::Exim);
            if let Some(kept) = m.archives.get(domain).filter(|k| archiving && keeper.is_none() && !k.is_empty()) {
                let kinds: String = kept.keys().map(|k| format!(" {}=1", k.name())).collect();
                archives += &format!("{domain}:{kinds}\n");
            }
            if let Some(to) = m.domain_forwards.get(domain) {
                add(etc("vdomainaliases", domain), format!("{domain}: {to}\n"), Reader::Exim);
            }
            if m.filters.iter().any(|f| f.enabled) {
                let text = rules::filter_text(&m.filters, user, host);
                add(etc("vfilters", domain), text, Reader::Account(user.clone()));
            }
        }
        let delete = |score: Option<u32>| score.map(|s| format!(" delete={s}")).unwrap_or_default();
        let count = if state.settings.flag(&crate::lists::COUNT) { " lists=count" } else { "" };
        let limit = per_hour(a, &state.settings).map(|n| {
            let most = n.saturating_mul(state.settings.number(&super::CUTOFF)) / 100;
            format!(" perhour={n} most={most}")
        });
        let limit = limit.unwrap_or_default() + if m.paused { " paused=1" } else { "" };
        let mut m = m.clone();
        m.spam.enabled &= filters_spam;
        m.spam.folder &= has_folder;
        let m = &m;
        let place = keeper.map(|h| format!(" linked={h}")).unwrap_or_default();
        let place = place + if closed { " moving=1" } else { "" };
        accounts += &format!(
            "{user}: user={user} home={} suspended={} out={}{limit}{count}{place} spam={}{} domains=\"{}\"\n",
            a.home,
            suspended as u8,
            outgoing(m.outgoing),
            (m.spam.enabled && keeper.is_none()) as u8,
            delete(m.spam.delete_from),
            domains.join(" : ")
        );
        uids += &format!("{}: {user}\n", a.uid);
        if !m.forward.is_empty() {
            forwards += &format!("{user}: {}\n", m.forward.join(", "));
        } else if let Some(host) = keeper {
            forwards += &format!("{user}: {user}@{host}\n");
        }
        if m.spam.enabled && !m.spam.preferences.is_empty() {
            let lines = m.spam.preferences.iter().flat_map(|(n, all)| all.iter().map(move |v| format!("{n} {v}\n")));
            let text =
                "# Written by the panel. Changes here are overwritten.\n".to_owned() + &lines.collect::<String>();
            add(own("spam", user).join("user_prefs"), text, Reader::Spamd);
        }

        // Everybody may know the password of a demo account.
        let demo = state.account_part.demos.contains(user);
        let proxy = keeper.map(|h| format!("::::::{}", proxy(h).trim_start())).unwrap_or_default();
        if !suspended
            && !demo
            && !closed
            && let Some(hash) = field.filter(|h| h.starts_with('$'))
        {
            logins += &format!("{user}:{hash}{proxy}\n");
        }
        // The first is for signing in, the second is how Exim names it.
        for name in [user.clone(), format!("{user}@{host}")].into_iter().filter(|_| keeper.is_none()) {
            let line = mailbox_line(&name, a, gid, "mail", None, m, m.auto_create);
            // Only the account itself sees what is kept, not the owner of one mailbox.
            let kept = if archiving && !m.archives.is_empty() { " userdb_namespace/archive/disabled=no" } else { "" };
            users += &format!("{}{kept}\n", line.trim_end());
        }
        for (address, b) in &m.boxes {
            let Some((local, domain)) = address.split_once('@') else { continue };
            let refuse = if b.incoming_suspended { "suspend" } else { "ok" };
            boxes += &format!("{address}: in={refuse} out={}{}\n", outgoing(b.outgoing), delete(b.delete_spam_from));
            if !suspended && !b.login_suspended && !closed {
                logins += &format!("{address}:{}{proxy}\n", b.hash.0);
            }
            if keeper.is_none() {
                let dir = format!("mail/{domain}/{local}");
                users += &mailbox_line(address, a, gid, &dir, b.quota_mb, m, b.auto_create);
            }
        }
        // Its programs do not run while it is suspended, and nobody could read what waits.
        for name in m.waiting.iter().filter(|_| !suspended && on(&super::NO_WAITING)) {
            let main = name == user;
            let address = if main { format!("{user}@{host}") } else { name.clone() };
            waiting += &format!("{address}: user={user} main={} box={address} home={}\n", u8::from(main), a.home);
        }
        lists.extend(m.lists.iter().filter(|_| on(&super::NO_LISTS)).map(|l| format!("{l}: 1\n")));
        for (address, r) in &m.responders {
            let body = own("replies", address);
            let remember = Path::new(SPOOL).join(user).join(address);
            replies += &rules::responder_line(address, r, &body.to_string_lossy(), &remember.to_string_lossy());
            add(body, rules::responder_body(address, &r.body), Reader::Account(user.clone()));
        }
        for (address, filters) in &m.box_filters {
            if filters.iter().any(|f| f.enabled) {
                let text = rules::filter_text(filters, user, host);
                add(own("filters", address), text, Reader::Account(user.clone()));
            }
        }
        for domain in &domains {
            if let Some(d) = state.mail.dkim.get(domain).filter(|d| d.sign) {
                add(own("dkim", domain), d.key.0.clone(), Reader::Exim);
            }
        }
    }
    add(etc("", "userdomains"), owners, Reader::Exim);
    add(etc("", "localdomains"), local, Reader::Exim);
    add(etc("", "secondarymx"), backup, Reader::Exim);
    let lines = |all: &mut dyn Iterator<Item = String>| all.collect::<String>();
    add(etc("", "manualmx"), lines(&mut redirects.iter().map(|(d, to)| format!("{d}: {to}\n"))), Reader::Exim);
    // Which of them are the administrator's.
    add(own("", "redirects"), lines(&mut state.mail.redirects.keys().map(|d| format!("{d}\n"))), Reader::Exim);
    for (name, text) in [
        ("accounts", accounts),
        ("boxes", boxes),
        ("uids", uids),
        ("system", forwards),
        ("replies.list", replies),
        ("lists", lists),
        ("archives", archives),
        ("verify", waiting),
    ] {
        add(own("", name), text, Reader::Exim);
    }
    add(own("", "viruses"), crate::protection::viruses::line(state), Reader::Exim);
    add(own("", "greylist"), crate::protection::greylist::lines(state), Reader::Exim);
    add(own("", "logins"), logins, Reader::Dovecot);
    add(own("", "users"), users, Reader::Dovecot);
    files
}

fn outgoing(o: Outgoing) -> &'static str {
    match o {
        Outgoing::Allowed => "ok",
        Outgoing::Held => "hold",
        Outgoing::Refused => "suspend",
    }
}

/// The form that the public documentation shows: `address: destination, destination`.
fn aliases(m: &AccountMail, user: &str, domain: &str, suspended: bool) -> String {
    let write = |to: &String| match to.strip_prefix('|') {
        // Programs of a suspended account do not run, and its mail is kept.
        Some(_) if suspended => user.to_owned(),
        Some(_) => format!("\"{to}\""),
        None => to.clone(),
    };
    let mut text = String::new();
    for (address, to) in m.forwarders.iter().filter(|(a, _)| a.rsplit_once('@').is_some_and(|(_, d)| d == domain)) {
        let to: Vec<_> = to.iter().map(write).collect();
        text += &format!("{address}: {}\n", to.join(", "));
    }
    text + &format!("*: {}\n", m.defaults.get(domain).map_or(user.to_owned(), write))
}

/// The empty fields are a password, and a real name.
fn mailbox_line(
    name: &str,
    a: &Account,
    gid: u32,
    dir: &str,
    quota: Option<u64>,
    m: &AccountMail,
    create: bool,
) -> String {
    let (uid, home) = (a.uid, &a.home);
    let bytes = quota.unwrap_or(0).saturating_mul(1 << 20);
    let mut line =
        format!("{name}::{uid}:{gid}::{home}::{}", dovecot::place_and_quota(&format!("{home}/{dir}"), bytes));
    if create {
        line += " userdb_lda_mailbox_autocreate=yes";
    }
    if m.spam.enabled && m.spam.folder {
        line += &dovecot::first_rules(&format!("{DIR}/sieve/spam.sieve"));
    }
    line + "\n"
}

/// How many messages an account can send in an hour.
fn per_hour(a: &Account, v: &Values) -> Option<u64> {
    [a.limits.email_per_hour, v.maybe(&super::PER_HOUR)].into_iter().flatten().min()
}

/// A quota of this many MB, 4 PB, is none.
pub const MOST_MB: u64 = 4 << 30;

/// The quota of a new mailbox and the largest one, in MB. The package can say less than the server's settings.
pub fn quotas(a: &Account, v: &Values) -> (u64, u64) {
    let largest = [a.limits.mailbox_quota_mb, a.limits.quota_mb].into_iter().flatten().filter(|n| *n > 0).min();
    let largest = largest.unwrap_or(MOST_MB).min(MOST_MB);
    let usual = if v.text(&super::QUOTA_KIND) == "unlimited" { MOST_MB } else { v.number(&super::QUOTA_MB) };
    (largest.min(usual), largest)
}

pub fn quota(a: &Account, v: &Values, wanted: Quota) -> Result<Option<u64>, String> {
    let (default, largest) = quotas(a, v);
    let limited = largest < MOST_MB;
    match wanted {
        Quota::Default => Ok(Some(default).filter(|n| *n < MOST_MB)),
        // Documented: the largest possible one is used instead.
        Quota::Unlimited | Quota::Mb(0) => Ok(limited.then_some(largest)),
        Quota::Mb(n) if n > largest => Err(format!("The quota cannot be more than {largest} MB.")),
        Quota::Mb(n) => Ok(Some(n)),
    }
}

// ---- writing ----

fn group(name: &str) -> io::Result<u32> {
    let text = fs::read_to_string("/etc/group")?;
    let line = text.lines().find(|l| l.split(':').next() == Some(name));
    line.and_then(|l| l.split(':').nth(2)?.parse().ok())
        .ok_or_else(|| io::Error::other(format!("there is no group {name}")))
}

pub(crate) fn put(path: &Path, text: &str, reader: &str) -> io::Result<()> {
    let gid = group(reader)?;
    if let Some(dir) = path.parent().filter(|d| !d.exists()) {
        fs::create_dir(dir)?;
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o750))?;
        std::os::unix::fs::chown(dir, Some(0), Some(gid))?;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // Never the name of a domain or an address.
    let tmp = path.with_file_name(format!(".{name}:new"));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    fchown(&f, Some(0), Some(gid))?;
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o640))?;
    // Dovecot sees a change by the size and the whole second of the time, so a
    // second password within one second would go unnoticed.
    if let Ok(before) = fs::metadata(path).and_then(|m| m.modified()) {
        f.set_modified(SystemTime::now().max(before + Duration::from_secs(1)))?;
    }
    f.sync_all()?;
    fs::rename(&tmp, path)
}

fn reader(r: &Reader) -> &str {
    match r {
        Reader::Exim => here().exim_user,
        Reader::Dovecot => "dovecot",
        Reader::Spamd => here().spamd_user,
        Reader::Account(user) => user,
    }
}

/// Makes the files on disk match `new`. `old` is what this broker wrote
/// before: of the files that are not in `new`, only those are removed.
pub fn write(old: &Files, new: &Files) -> io::Result<()> {
    let mut undo: Vec<(&Path, Option<String>)> = vec![];
    let mut change = || -> io::Result<()> {
        for (path, file) in new.iter().filter(|(p, f)| old.get(*p) != Some(f)) {
            let before = match fs::read_to_string(path) {
                Ok(text) => Some(text),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            if before.as_ref() == Some(&file.text) && fs::metadata(path)?.gid() == group(reader(&file.reader))? {
                continue;
            }
            undo.push((path, before));
            put(path, &file.text, reader(&file.reader))?;
        }
        for (path, file) in old.iter().filter(|(p, _)| !new.contains_key(*p)) {
            undo.push((path, Some(file.text.clone())));
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            if let (Reader::Spamd, Some(dir)) = (&file.reader, path.parent()) {
                // The account's own directory. It stays if something else is in it.
                let _ = fs::remove_dir(dir);
            }
        }
        Ok(())
    };
    let result = change();
    if result.is_err() {
        for (path, before) in undo.into_iter().rev() {
            let restored = match before {
                None => fs::remove_file(path),
                Some(text) => {
                    let file = old.get(path).or(new.get(path));
                    put(path, &text, file.map_or("root", |f| reader(&f.reader)))
                }
            };
            if let Err(e) = restored {
                panelkeel_log::error!("could not restore {}: {e}", path.display());
            }
        }
    }
    result
}
