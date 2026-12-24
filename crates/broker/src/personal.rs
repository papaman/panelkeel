//! What customers decide about their account for themselves, and the messages
//! they get about it: signs of a stranger, and limits that come near.

use crate::server::message;
use crate::settings::{Key, KeyKind, Values};
use crate::{Caller, FakeSystem, Inner, Panel, internal, random_text, reject, system, validate};
use panelkeel_proto::{Failure, personal::*, server::Importance};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Name, meaning, and whether it is on until the customer says otherwise. Only
/// those that are really sent. The names are documented, the start values are not.
const NOTICES: &[(&str, &str, bool)] = &[
    (LOGIN, "Somebody signs in to the account from a new network", false),
    (KNOWN_NETWORK, "Also when it is a network that signed in before", false),
    (CONTACT, "The contact addresses change", true),
    (PASSWORD, "The password changes", true),
    (TWO_FACTOR, "Two-factor sign-in is turned on or off", true),
    (EXTERNAL, "Somebody connects a sign-in with another provider", true),
    (DISK, "The disk space is nearly used up", true),
    (TRAFFIC, "The traffic of the month is nearly used up", true),
    ("notify_autossl_expiry", "A certificate ended and could not be renewed", true),
    ("notify_autossl_expiry_coverage", "A certificate ends soon and some of its names cannot be renewed", true),
    ("notify_autossl_renewal", "A certificate was renewed", true),
    ("notify_autossl_renewal_coverage", "Names of a certificate can no longer be renewed", true),
    ("notify_autossl_renewal_coverage_reduced", "A new certificate covers fewer names", true),
    ("notify_autossl_renewal_uncovered_domains", "A website has names without a certificate", true),
    (LOGIN_OFF, "Messages about sign-ins are turned off", true),
    (CONTACT_OFF, "Messages about contact addresses are turned off", true),
    (PASSWORD_OFF, "Messages about the password are turned off", true),
    (TWO_FACTOR_OFF, "Messages about two-factor sign-in are turned off", true),
    (EXTERNAL_OFF, "Messages about sign-ins with other providers are turned off", true),
];
const LOGIN: &str = "notify_account_login";
const KNOWN_NETWORK: &str = "notify_account_login_for_known_netblock";
const CONTACT: &str = "notify_contact_address_change";
pub(crate) const PASSWORD: &str = "notify_password_change";
pub(crate) const TWO_FACTOR: &str = "notify_twofactorauth_change";
const EXTERNAL: &str = "notify_account_authn_link";
const DISK: &str = "notify_disk_limit";
const TRAFFIC: &str = "notify_bandwidth_limit";
const LOGIN_OFF: &str = "notify_account_login_notification_disabled";
const CONTACT_OFF: &str = "notify_contact_address_change_notification_disabled";
const PASSWORD_OFF: &str = "notify_password_change_notification_disabled";
const TWO_FACTOR_OFF: &str = "notify_twofactorauth_change_notification_disabled";
const EXTERNAL_OFF: &str = "notify_account_authn_link_notification_disabled";
/// A thief would turn a message off first, so that has a message of its own.
const WATCHED: &[(&str, &str)] = &[
    (LOGIN, LOGIN_OFF),
    (CONTACT, CONTACT_OFF),
    (PASSWORD, PASSWORD_OFF),
    (TWO_FACTOR, TWO_FACTOR_OFF),
    (EXTERNAL, EXTERNAL_OFF),
];

/// Percent of a limit. One message for each, until the use falls below it again.
struct Step {
    percent: Key,
    /// Whether whoever the account belongs to hears of it too.
    tell_owner: Key,
    /// The documented event.
    event: &'static str,
}

const PART: &str = "messages to customers";
const PERCENT: KeyKind = KeyKind::NumberOr(1, 100, "undef");
const WARN: Step = Step {
    percent: Key::main("emailusers_diskusage_warn_percent", PERCENT, "80", PART),
    tell_owner: Key::main("emailusers_diskusage_warn_contact_admin", KeyKind::Flag, "0", PART),
    event: "warn",
};
const CRITICAL: Step = Step {
    percent: Key::main("emailusers_diskusage_critical_percent", PERCENT, "90", PART),
    tell_owner: Key::main("emailusers_diskusage_critical_contact_admin", KeyKind::Flag, "1", PART),
    event: "critical",
};
const FULL: Step = Step {
    percent: Key::main("emailusers_diskusage_full_percent", PERCENT, "98", PART),
    tell_owner: Key::main("emailusers_diskusage_full_contact_admin", KeyKind::Flag, "1", PART),
    event: "fail",
};
const NO_DISK: Key = Key::main("skipdiskcheck", KeyKind::Flag, "0", PART);
const TELL_TRAFFIC: Key = Key::main("emailusersbandwidthexceed", KeyKind::Flag, "1", PART);

pub const SETTINGS: &[Key] = &[
    NO_DISK,
    WARN.percent,
    WARN.tell_owner,
    CRITICAL.percent,
    CRITICAL.tell_owner,
    FULL.percent,
    FULL.tell_owner,
    TELL_TRAFFIC,
    // The percent is in the name: `traffic_levels`.
    Key::main("emailusersbandwidthexceed70", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed75", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed80", KeyKind::Flag, "1", PART),
    Key::main("emailusersbandwidthexceed85", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed90", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed95", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed97", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed98", KeyKind::Flag, "0", PART),
    Key::main("emailusersbandwidthexceed99", KeyKind::Flag, "0", PART),
];

/// The steps that the administrator turned on, and the end.
fn traffic_levels(v: &Values) -> Vec<u8> {
    if !v.flag(&TELL_TRAFFIC) {
        return vec![];
    }
    let percent = |k: &Key| k.name.strip_prefix(TELL_TRAFFIC.name)?.parse().ok();
    let mut all: Vec<u8> = SETTINGS.iter().filter(|k| v.flag(k)).filter_map(percent).collect();
    all.push(100);
    all
}
const KNOWN_NETWORKS: usize = 20;
/// Older versions of a page of news are no reason to fill the answer.
const MOST_NEWS: u64 = 256 << 10;
const NEWS: &str = "/var/cpanel/news";
/// Nobody empties it if a program of the server keeps failing.
const MOST_WAITING: usize = 1000;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, Choices>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Choices {
    /// The first is in the account's record.
    second_address: String,
    /// Only what the customer chose.
    notices: BTreeMap<String, bool>,
    last_address: Option<IpAddr>,
    /// The newest is the last.
    networks: Vec<ipnet::IpNet>,
    disk_level: u8,
    /// The month, such as 2026-12, and the level.
    traffic_level: (String, u8),
    cache_id: Option<u32>,
}

/// Messages that wait until the state is unlocked, because sending takes long.
pub(crate) type Outbox = Vec<(String, String)>;

pub trait System {
    /// A page of the administrator's news. Nothing if there is none.
    fn news(&self, name: &str) -> io::Result<Option<String>>;
}

impl System for system::Linux {
    fn news(&self, name: &str) -> io::Result<Option<String>> {
        let options = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
            .open(Path::new(NEWS).join(name));
        let file = match options {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("the news is not a file"));
        }
        let mut text = Vec::new();
        file.take(MOST_NEWS).read_to_end(&mut text)?;
        Ok(Some(String::from_utf8_lossy(&text).into_owned()))
    }
}

#[derive(Default)]
pub struct Fake {
    pub news: BTreeMap<String, String>,
}

impl System for FakeSystem {
    fn news(&self, name: &str) -> io::Result<Option<String>> {
        Ok(self.personal.news.get(name).cloned())
    }
}

/// Neighbours of an address. Customers get another address of the same network every few days.
pub(crate) fn network(ip: IpAddr) -> ipnet::IpNet {
    let length = if ip.is_ipv4() { 24 } else { 64 };
    ipnet::IpNet::new(ip, length).map_or(ip.into(), |n| n.trunc())
}

fn level(levels: &[u8], used: u64, limit: u64) -> u8 {
    let percent = if limit == 0 { 100 } else { used as u128 * 100 / limit as u128 };
    levels.iter().rev().find(|l| percent >= u128::from(**l)).copied().unwrap_or(0)
}

fn addresses(first: &str, second: &str) -> Vec<String> {
    [first, second].iter().filter(|a| !a.is_empty()).map(ToString::to_string).collect()
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Contacts { account } => {
            caller.may_use(&account)?;
            p.contacts(&account).map(Reply::Contacts)
        }
        // Handled in `Panel::with_password`.
        Op::SetContacts { .. } => Err(Failure::AccessDenied),
        Op::Notices { account } => {
            caller.may_use(&account)?;
            let to = p.contacts(&account)?;
            let problem = match (p.system.machine().has_mail(), to.is_empty()) {
                (false, _) => Some("This server has no mail server, so it cannot send messages."),
                (true, true) => Some("The account has no contact address, so messages have nowhere to go."),
                _ => None,
            };
            let known = p.notices();
            let all = known.map(|(name, about, _)| Notice {
                name: (*name).into(),
                about: (*about).into(),
                on: p.wants(&account, name),
            });
            Ok(Reply::Notices { all: all.collect(), problem: problem.map(Into::into) })
        }
        Op::SetNotices { account, changes } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            if let Some(unknown) = changes.keys().find(|n| !p.notices().any(|(k, ..)| k == n)) {
                return reject(format!("This server sends no messages named “{}”.", unknown.escape_debug()));
            }
            for (name, disabled) in WATCHED {
                if changes.get(*name) == Some(&false) && p.wants(&account, name) {
                    let about = NOTICES.iter().find(|(n, ..)| n == name).map_or("", |(_, about, _)| about);
                    let text = format!("The account “{account}” no longer gets this message: {about}.\n\n{IF_NOT_YOU}");
                    p.notify(&account, disabled, "A message was turned off", &text);
                }
            }
            p.choose(&account, |c| c.notices.extend(changes))?;
            Ok(Reply::Done)
        }
        Op::LastSignIn { account } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            Ok(Reply::Address(p.choices(&account).last_address))
        }
        Op::SetLanguage { account, language } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            if !LANGUAGES.iter().any(|(code, ..)| *code == language) {
                return reject(format!("The panel does not have the language “{}”.", language.escape_debug()));
            }
            p.save(|s| {
                if let Some(a) = s.accounts.get_mut(&account) {
                    a.limits.language = language;
                }
            })?;
            Ok(Reply::Done)
        }
        Op::News { account, kind } => {
            caller.may_use(&account)?;
            let owner = p.account(&account)?.owner.clone();
            let name = match kind {
                NewsKind::Everyone => "global-news".to_owned(),
                // Whose provider is the administrator has nothing to do with resellers.
                NewsKind::OfResellers if owner == "root" => return Ok(Reply::News(None)),
                NewsKind::OfResellers => "global-resold".into(),
                NewsKind::Owner if owner.is_empty() || owner.contains(['/', '.']) => return Ok(Reply::News(None)),
                NewsKind::Owner => format!("{owner}/news"),
            };
            p.system.news(&name).map(Reply::News).map_err(internal("read the news"))
        }
        Op::CacheId { account, renew } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            if let (false, Some(id)) = (renew, p.choices(&account).cache_id) {
                return Ok(Reply::CacheId(id));
            }
            let digits = random_text(8, b"123456789").map_err(internal("choose a number"))?;
            let id = digits.parse().unwrap_or(1);
            p.choose(&account, |c| c.cache_id = Some(id))?;
            Ok(Reply::CacheId(id))
        }
    }
}

const IF_NOT_YOU: &str = "If this was not you, change the password of the account at once, and ask your provider.";

impl<S: system::System> Inner<S> {
    fn choices(&self, user: &str) -> Choices {
        self.store.state.personal.accounts.get(user).cloned().unwrap_or_default()
    }

    fn choose(&mut self, user: &str, change: impl FnOnce(&mut Choices)) -> Result<(), Failure> {
        let mut new = self.choices(user);
        change(&mut new);
        if new == self.choices(user) {
            return Ok(());
        }
        self.save(|s| _ = s.personal.accounts.insert(user.into(), new)).map(|_| ())
    }

    pub(crate) fn contacts(&self, user: &str) -> Result<Vec<String>, Failure> {
        Ok(addresses(&self.account(user)?.contact_email, &self.choices(user).second_address))
    }

    /// The messages of this server.
    fn notices(&self) -> impl Iterator<Item = &'static (&'static str, &'static str, bool)> + use<'_, S> {
        // Without the kernel's count, the size of a home is only known after a walk through all of it.
        let counts = self.system.quota_problem().is_none();
        // The administrator can switch off what customers hear about certificates.
        let sent = |name: &str| !name.starts_with("notify_autossl_") || self.store.state.ssl.tells_customers(name);
        NOTICES.iter().filter(move |(name, ..)| (counts || *name != DISK) && sent(name))
    }

    pub(crate) fn wants(&self, user: &str, name: &str) -> bool {
        let chosen = self.store.state.personal.accounts.get(user).and_then(|c| c.notices.get(name));
        chosen.copied().unwrap_or_else(|| NOTICES.iter().any(|(n, _, on)| *n == name && *on))
    }

    /// Sends the customer a message, if they want this kind.
    pub(crate) fn notify(&mut self, user: &str, name: &str, subject: &str, text: &str) {
        if let (true, Ok(to)) = (self.wants(user, name), self.contacts(user)) {
            self.send_to(&to, subject, text);
        }
    }

    pub(crate) fn send_to(&mut self, to: &[String], subject: &str, text: &str) {
        let host = self.system.hostname();
        for to in to {
            if self.outbox.len() < MOST_WAITING {
                self.outbox.push((to.clone(), message(&host, to, Importance::Medium, subject, text)));
            }
        }
    }

    /// Of the reseller that an account belongs to, or of the administrator.
    fn contacts_of_owner(&self, owner: &str) -> Vec<String> {
        let own = if owner == "root" { vec![] } else { self.contacts(owner).unwrap_or_default() };
        if !own.is_empty() {
            return own;
        }
        addresses(self.store.state.settings.text(&crate::server::CONTACT), "")
    }

    /// The password was checked before.
    pub(crate) fn set_contacts(&mut self, user: &str, old: &[String], new: &[String]) -> Result<Reply, Failure> {
        let before = self.contacts(user)?;
        let clean = |all: &[String]| {
            let mut all: Vec<String> = all.iter().map(|a| a.trim().to_owned()).filter(|a| !a.is_empty()).collect();
            all.dedup();
            all
        };
        let (old, new) = (clean(old), clean(new));
        let sorted = |mut all: Vec<String>| {
            all.sort();
            all
        };
        if sorted(old) != sorted(before.clone()) {
            return reject("The addresses until now are others. Look again, and repeat the change.");
        }
        if new.len() > MOST_ADDRESSES {
            return reject(format!("An account has at most {MOST_ADDRESSES} contact addresses."));
        }
        for address in &new {
            validate::email(address).map_err(Failure::Rejected)?;
        }
        let mut new = new.into_iter();
        let (first, second) = (new.next().unwrap_or_default(), new.next().unwrap_or_default());
        self.save(|s| {
            if let Some(a) = s.accounts.get_mut(user) {
                a.contact_email = first;
            }
            s.personal.accounts.entry(user.into()).or_default().second_address = second;
        })?;
        self.contacts_changed(user, before);
        Ok(Reply::Done)
    }

    /// Tells the old addresses too: a thief would change them first.
    pub(crate) fn contacts_changed(&mut self, user: &str, before: Vec<String>) {
        let Ok(now) = self.contacts(user) else { return };
        if now == before || !self.wants(user, CONTACT) {
            return;
        }
        let list = |all: &[String]| if all.is_empty() { "none".to_owned() } else { all.join(", ") };
        let text = format!(
            "The contact addresses of the account “{user}” changed.\n\nBefore: {}\nNow: {}\n\n{IF_NOT_YOU}",
            list(&before),
            list(&now)
        );
        let mut to = before;
        to.extend(now);
        to.sort();
        to.dedup();
        self.send_to(&to, "The contact addresses changed", &text);
    }

    pub(crate) fn password_changed(&mut self, user: &str) {
        let text = format!("The password of the account “{user}” changed.\n\n{IF_NOT_YOU}");
        self.notify(user, PASSWORD, "The password changed", &text);
    }

    pub(crate) fn two_factor_changed(&mut self, user: &str, on: bool) {
        let what = if on { "on" } else { "off" };
        let text = format!("Two-factor sign-in of the account “{user}” was turned {what}.\n\n{IF_NOT_YOU}");
        self.notify(user, TWO_FACTOR, &format!("Two-factor sign-in was turned {what}"), &text);
    }

    pub(crate) fn external_link_added(&mut self, user: &str, provider: &str, name: &str) {
        let text = format!(
            "“{name}” at {provider} can now sign in to the account “{user}” without its password.\n\n{IF_NOT_YOU}"
        );
        self.notify(user, EXTERNAL, &format!("Sign-in with {provider} was connected"), &text);
    }

    /// A customer signed in, and not an operator in their place.
    pub(crate) fn signed_in(&mut self, user: &str, ip: IpAddr) {
        let ip = ip.to_canonical();
        let network = network(ip);
        let known = self.choices(user).networks.contains(&network);
        let kept = self.choose(user, |c| {
            c.last_address = Some(ip);
            if !known {
                c.networks.push(network);
                let surplus = c.networks.len().saturating_sub(KNOWN_NETWORKS);
                c.networks.drain(..surplus);
            }
        });
        if kept.is_err() {
            // Nobody is kept out because of this. The log has the error.
            return;
        }
        if !known || self.wants(user, KNOWN_NETWORK) {
            let which = if known { "" } else { " This network did not sign in before." };
            let text = format!("Somebody signed in to the account “{user}” from {ip}.{which}\n\n{IF_NOT_YOU}");
            self.notify(user, LOGIN, &format!("Sign-in from {ip}"), &text);
        }
    }

    /// Runs every few minutes, with the bytes that the websites sent in this month.
    pub(crate) fn watch_limits(&mut self, user: &str, month: &str, sent: u64) -> Result<(), Failure> {
        let account = self.account(user)?.clone();
        let before = self.choices(user);
        let mb = |bytes: u64| bytes >> 20;
        let settings = &self.store.state.settings;
        let limit = account.limits.bandwidth_mb.filter(|_| crate::stats::limits_traffic(settings));
        let traffic = limit.map_or(0, |limit| level(&traffic_levels(settings), sent, limit << 20));
        let last = if before.traffic_level.0 == month { before.traffic_level.1 } else { 0 };
        if traffic > last {
            let limit = account.limits.bandwidth_mb.unwrap_or(0);
            let end = if traffic >= 100 { " Its websites stop until the next month begins." } else { "" };
            let text = format!(
                "The websites of the account “{user}” sent {} MB in this month, and {limit} MB are allowed.{end}",
                mb(sent)
            );
            self.notify(user, TRAFFIC, &format!("{traffic} % of the traffic is used up"), &text);
        }
        let mut disk = 0;
        let settings = &self.store.state.settings;
        let steps =
            [&WARN, &CRITICAL, &FULL].map(|s| (settings.maybe(&s.percent), settings.flag(&s.tell_owner), s.event));
        let on = !settings.flag(&NO_DISK);
        if let (Some(limit), None) = (account.limits.quota_mb.filter(|_| on), self.system.quota_problem()) {
            let (used, _) = self.system.quota_usage(account.uid).map_err(internal("read the disk usage"))?;
            let percent = |p: Option<u64>| p.and_then(|p| u8::try_from(p).ok());
            let mut levels: Vec<u8> = steps.iter().filter_map(|(p, ..)| percent(*p)).collect();
            levels.sort_unstable();
            disk = level(&levels, used, limit << 20);
            // Of two steps with the same percent the worse one counts.
            let step = steps.iter().rev().find(|(p, ..)| percent(*p) == Some(disk));
            if let Some((_, tell_owner, event)) = step.filter(|_| disk > before.disk_level) {
                self.disk_levels.push((user.into(), event));
                let text = format!(
                    "The account “{user}” uses {} MB of its {limit} MB of disk space. Without space, email is refused, \
                     and websites and databases can fail.",
                    mb(used)
                );
                self.notify(user, DISK, &format!("{disk} % of the disk space is used up"), &text);
                if *tell_owner {
                    let to = self.contacts_of_owner(&account.owner);
                    self.send_to(&to, &format!("{user} uses {disk} % of its disk space"), &text);
                }
            }
        }
        self.choose(user, |c| {
            c.disk_level = disk;
            c.traffic_level = if traffic == 0 { Default::default() } else { (month.into(), traffic) };
        })
    }
}

impl<S: system::System> Panel<S> {
    /// Runs the hooks for accounts whose disk space came near its limit.
    pub(crate) fn tell_disk_levels(&self) {
        let all = std::mem::take(&mut self.lock().disk_levels);
        for (user, event) in all {
            let hooked = self.event("DiskQuota", event, None, |p| {
                let Ok(a) = p.account(&user) else { return json!({}) };
                let (used, files) = p.system.quota_usage(a.uid).unwrap_or_default();
                let contacts = p.contacts(&user).unwrap_or_default();
                json!({
                    // Bytes, as documented, although the names speak of blocks.
                    "blocks_limit": a.limits.quota_mb.unwrap_or(0) << 20, "blocks_used": used,
                    // 0: there is no limit for the number of files.
                    "inodes_limit": 0, "inodes_used": files,
                    // Undocumented what is in these two.
                    "contact_info": { "email": contacts.first(), "second_email": contacts.get(1) },
                    "cpuser": { "USER": user, "DOMAIN": a.domain, "OWNER": a.owner, "PLAN": a.package, "IP": a.ip },
                })
            });
            // Documented with this stage only.
            let _ = self.begin_stage(&hooked, "pre");
        }
    }

    /// Sends what waits, without holding up others.
    pub(crate) fn deliver(&self) {
        let (machine, all) = {
            let mut p = self.lock();
            if p.outbox.is_empty() {
                return;
            }
            (p.system.machine(), std::mem::take(&mut p.outbox))
        };
        if !machine.has_mail() {
            return;
        }
        for (to, text) in all {
            if let Err(e) = machine.send_message(&to, &text) {
                panelkeel_log::error!("a message to a customer could not be sent: {e}");
            }
        }
    }
}

/// Runs before the system user goes.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.store.state.personal.accounts.contains_key(user) {
        p.store.update(|s| s.personal.accounts.remove(user))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
