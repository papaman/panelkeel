//! Rules and record of the accounts' mail. What the servers read is made from
//! this record in `files`.

mod archives;
pub(crate) mod copy;
mod dovecot;
pub(crate) mod files;
pub(crate) use files::SPOOL;
mod linux;
mod records;
pub(crate) use records::named;
pub(crate) mod rules;
pub(crate) mod sni;

pub use files::{File, Files, Reader};
pub use linux::{ArchiveCleaner, Owner, System};
pub(crate) use rules::{address, local_part};

use crate::security::strength;
use records::Wanted;

use crate::settings::{Key, KeyKind, Values};
use crate::store;
use crate::{
    Caller, FakeSystem, Inner, dns, internal, nodes, random_text, reject, session, system, validate, webmail,
    zone::Zone,
};
use panelkeel_proto::{Failure, Secret, mail::*, security::Use};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

const DKIM: Key = Key::main("create_account_dkim", KeyKind::Flag, "1", "mail");
const DMARC: Key = Key::main("create_account_dmarc", KeyKind::Flag, "1", "mail");
pub(crate) const ARCHIVE: Key = Key::main("emailarchive", KeyKind::Flag, "1", "mail");
const SPF: Key = Key::main("create_account_spf", KeyKind::Flag, "1", "mail");

/// The most that any account sends in an hour. A package can say less.
const PER_HOUR: Key = Key::main("maxemailsperhour", KeyKind::NumberOr(1, 1_000_000, "undef"), "undef", "mail");
/// In percent of the limit: what is above the limit waits in the queue, what is above this is refused.
const CUTOFF: Key = Key::main("email_send_limits_defer_cutoff", KeyKind::Number(100, 10_000), "125", "mail");
const DEFAULT_ADDRESS: Key =
    Key::main("defaultmailaction", KeyKind::Choice(&["localuser", "fail", "blackhole"]), "localuser", "mail");
const QUOTA_KIND: Key = Key::main(
    "email_account_quota_default_selected",
    KeyKind::Choice(&["userdefined", "unlimited"]),
    "userdefined",
    "mail",
);
const QUOTA_MB: Key =
    Key::main("email_account_quota_userdefined_default_value", KeyKind::Number(1, files::MOST_MB), "32768", "mail");
pub(crate) const NO_SPAM_FILTER: Key = Key::main("skipspamassassin", KeyKind::Flag, "0", "mail");
pub(crate) const NO_SPAM_FOLDER: Key = Key::main("skipspambox", KeyKind::Flag, "0", "mail");
pub(crate) const NO_LISTS: Key = Key::main("skipmailman", KeyKind::Flag, "0", "mail");
pub(crate) const NO_WAITING: Key = Key::main("skipboxtrapper", KeyKind::Flag, "0", "mail");
pub(crate) const NO_WEBMAIL: Key = Key::main("skiproundcube", KeyKind::Flag, "0", "mail");

pub const SETTINGS: &[Key] = &[
    DKIM,
    DMARC,
    SPF,
    ARCHIVE,
    PER_HOUR,
    CUTOFF,
    DEFAULT_ADDRESS,
    QUOTA_KIND,
    QUOTA_MB,
    NO_SPAM_FILTER,
    NO_SPAM_FOLDER,
    NO_LISTS,
    NO_WAITING,
    NO_WEBMAIL,
];

/// Whether the mail server's files change with this setting.
pub(crate) fn in_files(name: &str) -> bool {
    [ARCHIVE, PER_HOUR, CUTOFF, NO_SPAM_FILTER, NO_SPAM_FOLDER, NO_LISTS, NO_WAITING].iter().any(|k| k.name == name)
}

/// Where mail for unknown addresses of a new domain goes, unless it is the account.
fn first_default(v: &Values) -> Option<String> {
    match v.text(&DEFAULT_ADDRESS) {
        "fail" => Some(":fail: Nobody has this address.".into()),
        "blackhole" => Some(":blackhole:".into()),
        _ => None,
    }
}

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub accounts: BTreeMap<String, AccountMail>,
    /// By domain.
    pub dkim: BTreeMap<String, Dkim>,
    pub default_dmarc: Option<String>,
    /// Since when the domain's account has it. What the log says about it before is not that account's business.
    pub domains_since: BTreeMap<String, i64>,
    /// Domain and mail server, as the administrator set them. They count before those of the accounts.
    pub redirects: BTreeMap<String, String>,
    /// Mailing lists that no account has any more, and that still have to be deleted in Mailman.
    pub lists_left: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountMail {
    pub outgoing: Outgoing,
    /// Where the main mailbox's mail goes instead.
    pub forward: Vec<String>,
    pub auto_create: bool,
    /// All addresses are complete.
    pub boxes: BTreeMap<String, StoredBox>,
    /// Destinations as the forwarding file has them.
    pub forwarders: BTreeMap<String, Vec<String>>,
    /// By domain, like the two below. Without an entry it is the account itself.
    pub defaults: BTreeMap<String, String>,
    pub domain_forwards: BTreeMap<String, String>,
    pub routing: BTreeMap<String, Routing>,
    pub redirects: BTreeMap<String, String>,
    /// Addresses of mailing lists.
    pub lists: BTreeSet<String>,
    pub responders: BTreeMap<String, Responder>,
    pub filters: Vec<Filter>,
    pub box_filters: BTreeMap<String, Vec<Filter>>,
    pub spam: Spam,
    /// By domain.
    pub archives: BTreeMap<String, Archive>,
    /// For domains that come later.
    pub archive_default: Archive,
    /// What the owners of mailboxes chose for themselves. The main one has the name of the account.
    pub owners: BTreeMap<String, crate::mailbox::Owner>,
    /// By mailing list: the mailboxes that look after it.
    pub delegates: BTreeMap<String, BTreeSet<String>>,
    /// Mailboxes where mail from unknown senders waits. The main one has the name of the account.
    pub waiting: BTreeSet<String>,
    /// Too much of its mail could not be delivered, see `delivery::senders`.
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBox {
    /// In the form of /etc/shadow.
    pub hash: Secret,
    pub quota_mb: Option<u64>,
    #[serde(default)]
    pub login_suspended: bool,
    #[serde(default)]
    pub incoming_suspended: bool,
    #[serde(default)]
    pub outgoing: Outgoing,
    #[serde(default)]
    pub auto_create: bool,
    #[serde(default)]
    pub delete_spam_from: Option<u32>,
}

impl PartialEq for StoredBox {
    fn eq(&self, other: &Self) -> bool {
        let rest = |b: &Self| {
            (b.quota_mb, b.login_suspended, b.incoming_suspended, b.outgoing, b.auto_create, b.delete_spam_from)
        };
        self.hash.0 == other.hash.0 && rest(self) == rest(other)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dkim {
    pub key: Secret,
    /// Whether mail is signed. The record must be in the DNS first.
    pub sign: bool,
}

/// What the servers' files hold now, as far as this broker wrote them.
pub type Live = Files;

impl AccountMail {
    /// New accounts look for spam and keep it apart, but delete nothing.
    pub(crate) fn fresh() -> Self {
        Self { spam: Spam { enabled: true, folder: true, ..Spam::default() }, ..Self::default() }
    }

    /// The lists that this mailbox looks after.
    pub(crate) fn delegated<'a>(&'a self, login: &'a str) -> impl Iterator<Item = &'a String> {
        self.delegates.iter().filter(move |(list, all)| self.lists.contains(*list) && all.contains(login)).map(|d| d.0)
    }

    /// Nothing about a mailbox stays for the next one with its address.
    fn mailbox_gone(&mut self, address: &str) {
        self.responders.remove(address);
        self.box_filters.remove(address);
        self.waiting.remove(address);
        self.owners.remove(address);
        self.delegates.values_mut().for_each(|d| _ = d.remove(address));
        self.delegates.retain(|_, d| !d.is_empty());
    }
}

/// The account that has this mailbox, or whose main mailbox it is. The name is in small letters.
pub(crate) fn owner_of(state: &store::State, login: &str) -> Option<String> {
    if state.accounts.contains_key(login) {
        return Some(login.into());
    }
    state.mail.accounts.iter().find(|(_, m)| m.boxes.contains_key(login)).map(|(user, _)| user.clone())
}

/// The domains that an account has mail for: all of them. Subdomains too, as documented.
pub(crate) use crate::domains::names as domains_of;

/// What the server does with mail for a domain, and why it cannot know better.
/// Judged by the zone on this server alone: the broker has no network to ask others.
pub(crate) fn routing(state: &store::State, host: &str, user: &str, domain: &str) -> (Routing, Option<String>) {
    let chosen = state.mail.accounts.get(user).and_then(|m| m.routing.get(domain).copied());
    if let Some(r @ (Routing::Local | Routing::Secondary | Routing::Remote)) = chosen {
        return (r, None);
    }
    let unsure = |why: &str| (Routing::Local, Some(format!("{why} The server accepts the domain's mail.")));
    let Some(zone) = dns::holding(state, domain).and_then(|(name, z)| Zone::parse(name, &z.text).ok()) else {
        return unsure("There is no DNS zone for this domain here.");
    };
    let root = format!("{domain}.");
    let mut exchangers: Vec<(u32, String)> = zone
        .stored()
        .into_iter()
        .filter(|r| r.record_type == "MX" && r.name == root)
        .filter_map(|r| {
            Some((r.data.first()?.parse().ok()?, r.data.get(1)?.trim_end_matches('.').to_ascii_lowercase()))
        })
        .collect();
    exchangers.sort();
    let Some(best) = exchangers.first().map(|(p, _)| *p) else {
        return unsure("The domain has no MX record.");
    };
    // Some: whether the name leads here. None: not known here.
    let ours = |name: &str| {
        if name == host || state.nodes.host_of(user) == Some(name) {
            return Some(true);
        }
        let inside = dns::holding(state, name).map(|z| z.0) == dns::holding(state, domain).map(|z| z.0);
        let address = zone.address(name);
        match (&address, inside) {
            (Some(ip), _) => Some(*ip == state.shared_ip || state.accounts.get(user).is_some_and(|a| *ip == a.ip)),
            // A name elsewhere is taken as another server.
            (None, false) => Some(false),
            (None, true) => None,
        }
    };
    let here = |first: bool| exchangers.iter().any(|(p, n)| (*p == best) == first && ours(n) == Some(true));
    if here(true) {
        (Routing::Local, None)
    } else if exchangers.iter().any(|(p, n)| *p == best && ours(n).is_none()) {
        unsure("The name of the mail exchanger has no address in this zone.")
    } else if here(false) {
        (Routing::Secondary, None)
    } else {
        (Routing::Remote, None)
    }
}

/// Keeps `domains_since` in step with the accounts' domains.
fn note_domains<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    let state = &p.store.state;
    let now: std::collections::BTreeSet<_> = state.accounts.keys().flat_map(|u| domains_of(state, u)).collect();
    if now.iter().eq(state.mail.domains_since.keys()) {
        return Ok(());
    }
    p.store.update(|s| {
        s.mail.domains_since.retain(|d, _| now.contains(d));
        for domain in now {
            s.mail.domains_since.entry(domain).or_insert_with(crate::now);
        }
    })
}

// ---- for the other parts ----

fn text(f: Failure) -> io::Error {
    io::Error::other(format!("{f:?}"))
}

/// Runs once the account and its DNS zone exist. An error undoes the whole creation.
pub(crate) fn account_created<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    let owner = p.mail_owner(user).map_err(text)?;
    p.system.remember_answers(&owner, true)?;
    let mut fresh = AccountMail::fresh();
    if let Some(to) = first_default(&p.store.state.settings) {
        fresh.defaults = domains_of(&p.store.state, user).into_iter().map(|d| (d, to.clone())).collect();
    }
    p.store.update(|s| s.mail.accounts.insert(user.into(), fresh))?;
    note_domains(p)?;
    let settings = &p.store.state.settings;
    let (spf, dkim) = (settings.flag(&SPF), settings.flag(&DKIM));
    // Documented: DMARC needs both of the others.
    let wanted = Wanted { spf, dkim, dmarc: spf && dkim && settings.flag(&DMARC) };
    records::first(p, user, &domains_of(&p.store.state, user), wanted).map_err(text)?;
    p.publish_mail()
}

/// Runs while the system user still exists. Must accept an account that this part knows nothing about.
pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    let Ok(a) = p.account(user).cloned() else { return Ok(()) };
    let logins = logins(&p.store.state, user);
    let domains = domains_of(&p.store.state, user);
    // Published without the account first, so that nothing new arrives.
    let mut without = p.store.state.clone();
    without.accounts.remove(user);
    // Each step is tried even if one before it failed. What stays on disk goes with the next change.
    let published = p.publish_mail_of(&without);
    let recorded = p.store.update(|s| {
        s.mail.lists_left.extend(s.mail.accounts.remove(user).into_iter().flat_map(|m| m.lists));
        s.mail.dkim.retain(|d, _| !domains.contains(d));
        s.mail.domains_since.retain(|d, _| !domains.contains(d));
    });
    // Its gid does not matter for a removal.
    let owner = Owner { user: user.into(), uid: a.uid, gid: a.uid, home: a.home };
    let remembered = p.system.remember_answers(&owner, false);
    let sessions = p.system.end_mail_sessions(&logins).and(p.forget_webmail(user, &logins));
    let deleted = p.system.queue().and_then(|all| {
        let mine = all.into_iter().filter(|q| q.account.as_deref() == Some(user)).map(|q| q.id);
        p.system.release_mail(&mine.collect::<Vec<_>>(), true)
    });
    published.and(recorded).and(remembered).and(sessions).and(deleted)
}

/// Follows a change of the account's domains, which is done already. Returns what the caller should know.
pub(crate) fn domains_changed<S: system::System>(p: &mut Inner<S>, user: &str, before: &[String]) -> Vec<String> {
    let now = domains_of(&p.store.state, user);
    if p.system.mail_host().is_none() || now == before {
        return vec![];
    }
    let mut notes = vec![];
    if let Err(e) = note_domains(p) {
        panelkeel_log::error!("mail: the date of a domain could not be saved: {e}");
    }
    let mut failed = |what: String, e: Failure| {
        panelkeel_log::error!("mail: {what}: {e:?}");
        notes.push(what);
    };
    let gone: Vec<_> = before.iter().filter(|d| !now.contains(d)).cloned().collect();
    let mut state = p.store.state.clone();
    let mut closed = vec![];
    let mut lists_left = BTreeSet::new();
    let default = first_default(&state.settings);
    if let Some(m) = state.mail.accounts.get_mut(user) {
        let stays = |address: &String| address.rsplit_once('@').is_none_or(|(_, d)| !gone.iter().any(|g| g == d));
        closed.extend(m.boxes.keys().filter(|a| !stays(a)).cloned());
        m.boxes.retain(|a, _| stays(a));
        m.forwarders.retain(|a, _| stays(a));
        let (lists, left) = std::mem::take(&mut m.lists).into_iter().partition(stays);
        m.lists = lists;
        lists_left = left;
        m.responders.retain(|a, _| stays(a));
        m.box_filters.retain(|a, _| stays(a));
        m.waiting.retain(stays);
        m.owners.retain(|a, _| stays(a));
        m.delegates.retain(|list, all| {
            all.retain(stays);
            stays(list) && !all.is_empty()
        });
        m.defaults.retain(|d, _| !gone.contains(d));
        m.domain_forwards.retain(|d, _| !gone.contains(d));
        m.routing.retain(|d, _| !gone.contains(d));
        m.archives.retain(|d, _| !gone.contains(d));
        // Undocumented: the setting speaks of new accounts, and says nothing about their later domains.
        if let Some(to) = default {
            for domain in now.iter().filter(|d| !before.contains(d)) {
                m.defaults.insert(domain.clone(), to.clone());
            }
        }
        if !m.archive_default.is_empty() {
            for domain in now.iter().filter(|d| !before.contains(d)) {
                m.archives.insert(domain.clone(), m.archive_default.clone());
            }
        }
        m.redirects.retain(|d, _| !gone.contains(d));
    }
    state.mail.lists_left.extend(lists_left);
    state.mail.dkim.retain(|d, _| !gone.contains(d));
    let ended = p.record_mail(state).and_then(|()| {
        if closed.is_empty() {
            return Ok(());
        }
        p.end_sessions(&closed)?;
        p.forget_webmail(user, &closed).map_err(internal("delete the webmail settings"))
    });
    if let Err(e) = ended {
        failed("The mail server does not know about this change yet.".into(), e);
    }
    // Subdomains get theirs when somebody asks: they would fill the zone.
    let zones = &p.store.state.dns.zones;
    let new: Vec<_> = now.into_iter().filter(|d| !before.contains(d) && zones.contains_key(d)).collect();
    let wanted = Wanted { spf: true, dkim: true, dmarc: true };
    if let Err(e) =
        records::first(p, user, &new, wanted).and_then(|()| p.publish_mail().map_err(internal("sign the mail")))
    {
        failed("The SPF, DKIM and DMARC records for the new domain could not be made.".into(), e);
    }
    if !closed.is_empty() {
        notes.push(format!(
            "These mailboxes are closed: {}. Their messages are still in the mail folder.",
            closed.join(", ")
        ));
    }
    notes
}

/// Mail still arrives for a suspended account. Nobody can sign in or send, and none of its programs run.
pub(crate) fn account_suspended<S: system::System>(p: &mut Inner<S>, user: &str, suspended: bool) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    p.publish_mail()?;
    if suspended {
        let logins = logins(&p.store.state, user);
        p.system.end_mail_sessions(&logins)?;
    }
    Ok(())
}

/// After a change of something that the files depend on: a password, a package or a DNS zone.
pub(crate) fn refresh<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    if p.system.mail_host().is_some() { p.publish_mail() } else { Ok(()) }
}

/// Whether a stored password is of a kind that both the system and the mail server read.
pub(crate) fn check_password_hash(text: &str) -> Result<(), String> {
    rules::password_hash(text)
}

/// The main mailbox has the account's password.
pub(crate) fn password_changed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    p.publish_mail()?;
    p.system.end_mail_sessions(&[user.to_owned()])
}

impl<S: system::System> crate::Panel<S> {
    pub fn publish_all_mail(&self) {
        if let Err(e) = start(&mut self.lock()) {
            panelkeel_log::error!("mail: the settings could not be written: {e}");
        }
    }
}

/// At the start: accounts from before this part get their record, and all files are compared.
fn start<S: system::System>(p: &mut Inner<S>) -> io::Result<()> {
    if p.system.mail_host().is_none() {
        return Ok(());
    }
    let users: Vec<_> = p.store.state.accounts.keys().cloned().collect();
    for user in &users {
        if !p.store.state.mail.accounts.contains_key(user) {
            p.store.update(|s| s.mail.accounts.insert(user.clone(), AccountMail::fresh()))?;
        }
        let owner = p.mail_owner(user).map_err(text)?;
        p.system.remember_answers(&owner, true)?;
    }
    note_domains(p)?;
    p.publish_mail()
}

pub(crate) fn logins(state: &store::State, user: &str) -> Vec<String> {
    let boxes = state.mail.accounts.get(user).into_iter().flat_map(|m| m.boxes.keys().cloned());
    std::iter::once(user.to_owned()).chain(boxes).collect()
}

impl<S: system::System> Inner<S> {
    pub(crate) fn publish_mail(&mut self) -> io::Result<()> {
        let state = self.store.state.clone();
        self.publish_mail_of(&state)
    }

    fn publish_mail_of(&mut self, state: &store::State) -> io::Result<()> {
        let host = self.system.mail_host().ok_or_else(|| io::Error::other("no mail server is set up"))?;
        let mut trouble = None;
        let mut known = BTreeMap::new();
        for user in state.accounts.keys() {
            let found = self.system.password_field(user).and_then(|f| Ok((f, self.system.group_id(user)?)));
            match found {
                Ok(found) => drop(known.insert(user.clone(), found)),
                Err(e) => trouble = Some(e),
            }
        }
        // An account without its system user has no working mailbox. The others go on.
        if let Some(e) = trouble {
            panelkeel_log::error!("mail: a system user could not be read: {e}");
        }
        let mut state = state.clone();
        state.accounts.retain(|u, _| known.contains_key(u));
        let mut new = files::render(&state, &host, |user| known.get(user).cloned().unwrap_or_default());
        let text = webmail::file(&self.live.webmail, &state, |user| known.get(user)?.0.clone());
        new.insert(Path::new(files::DIR).join("webmail"), files::File { text, reader: files::Reader::Dovecot });
        new.extend(sni::render(self, &state));
        new.extend(files::linked(&state));
        self.system.publish_mail(&self.mail, &new)?;
        self.mail = new;
        self.mail_changed();
        Ok(())
    }

    /// Publishes the changed settings of one account, then records them.
    pub(crate) fn change_mail<T>(
        &mut self,
        account: &str,
        change: impl FnOnce(&mut AccountMail) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut state = self.store.state.clone();
        let mail = state.mail.accounts.entry(account.into()).or_insert_with(AccountMail::fresh);
        let result = change(mail)?;
        nodes::may_have(&self.store.state, account, mail)?;
        self.record_mail(state)?;
        Ok(result)
    }

    /// Publishes a changed record, then stores it, and takes it back if that fails.
    pub(crate) fn record_mail(&mut self, state: store::State) -> Result<(), Failure> {
        self.publish_mail_of(&state).map_err(internal("change the mail settings"))?;
        if let Err(e) = self.store.update(|s| s.mail = state.mail) {
            if let Err(undo) = self.publish_mail() {
                panelkeel_log::error!("mail: could not go back to the recorded settings: {undo}");
            }
            return Err(internal("save the change")(e));
        }
        Ok(())
    }

    fn may_use_password(&self, password: &str) -> Result<(), Failure> {
        validate::password(password).map_err(Failure::Rejected)?;
        strength::require(self, Use::Pop, password)
    }

    pub(crate) fn mail_owner(&self, account: &str) -> Result<Owner, Failure> {
        let a = self.account(account)?;
        let gid = self.system.group_id(account).map_err(internal("look up the group"))?;
        Ok(Owner { user: account.into(), uid: a.uid, gid, home: a.home.clone() })
    }

    pub(crate) fn mail_of(&self, account: &str) -> AccountMail {
        self.store.state.mail.accounts.get(account).cloned().unwrap_or_else(AccountMail::fresh)
    }

    /// The domain in lower case, if it belongs to the account.
    pub(crate) fn own_domain(&self, account: &str, domain: &str) -> Result<String, Failure> {
        let wanted = domain.to_ascii_lowercase();
        if domains_of(&self.store.state, account).contains(&wanted) {
            return Ok(wanted);
        }
        reject(format!("The account has no domain “{}”.", domain.escape_debug()))
    }

    /// An address at one of the account's domains, in its stored form.
    pub(crate) fn own_address(&self, account: &str, address: &str) -> Result<String, Failure> {
        let Some((local, domain)) = address.rsplit_once('@') else {
            return reject(format!("“{}” is not a complete email address.", address.escape_debug()));
        };
        let domain = self.own_domain(account, domain)?;
        Ok(format!("{}@{domain}", rules::local_part(local).map_err(Failure::Rejected)?))
    }

    /// An address that a mailbox, forwarder or automatic answer can have.
    fn free_address(&self, account: &str, address: &str) -> Result<String, Failure> {
        let address = self.own_address(account, address)?;
        match crate::lists::taken(self.mail_of(account).lists.iter(), &address) {
            Some(list) => reject(format!("The address “{address}” belongs to the mailing list “{list}”.")),
            None => Ok(address),
        }
    }

    /// The name that signs in to a mailbox of the account: an address, or the account itself.
    pub(crate) fn own_mailbox(&self, account: &str, address: &str) -> Result<String, Failure> {
        if address == account {
            return Ok(address.into());
        }
        let address = self.own_address(account, address)?;
        if self.mail_of(account).boxes.contains_key(&address) { Ok(address) } else { missing(&address) }
    }

    /// All changes or none. Returns where the mail of each domain went before.
    fn redirect(&mut self, account: Option<&str>, all: Vec<(String, Option<String>)>) -> Result<Reply, Failure> {
        let host = self.system.mail_host().unwrap_or_default();
        let mut state = self.store.state.clone();
        let mut before: Vec<(String, Option<String>)> = vec![];
        for (domain, to) in all {
            let domain = match account {
                Some(a) => self.own_domain(a, &domain)?,
                None => validate::domain(&domain).map_err(Failure::Rejected)?,
            };
            if before.iter().any(|(d, _)| *d == domain) {
                return reject(format!("“{domain}” is named twice."));
            }
            if domain == host {
                return reject("The server's own mail cannot go elsewhere.");
            }
            let to = to.map(|t| rules::mail_server(&t, account.is_none())).transpose().map_err(Failure::Rejected)?;
            if account.is_some() && state.mail.redirects.contains_key(&domain) {
                return reject(format!("The server's administrator decided where the mail of “{domain}” goes."));
            }
            if let (Some(a), Some(_)) = (account, &to)
                && routing(&state, &host, a, &domain).0 != Routing::Local
            {
                return reject(format!(
                    "The mail of “{domain}” does not come to this server, so it cannot be redirected."
                ));
            }
            // The administrator's word also ends what the owner of the domain chose.
            let mut old = state.mail.redirects.remove(&domain);
            for m in state.mail.accounts.values_mut() {
                old = old.or(m.redirects.remove(&domain));
            }
            if let Some(to) = to {
                match account {
                    Some(a) => {
                        let mail = state.mail.accounts.entry(a.into()).or_insert_with(AccountMail::fresh);
                        mail.redirects.insert(domain.clone(), to);
                    }
                    None => drop(state.mail.redirects.insert(domain.clone(), to)),
                }
            }
            before.push((domain, old));
        }
        self.record_mail(state)?;
        Ok(Reply::Redirected(before))
    }

    /// The filter's text must work before it can hold up mail.
    pub(crate) fn try_filters(&mut self, filters: &[Filter], user: &str) -> Result<(), Failure> {
        let host = self.system.mail_host().unwrap_or_default();
        let real = rules::filter_text(filters, user, &host);
        for text in [Some(real), rules::expressions(filters)].into_iter().flatten() {
            let message = "From: a@example.com\nTo: b@example.com\nSubject: Test\n\nTest\n";
            if let Err(why) = self.system.try_filter(&text, message).map_err(internal("test the filter"))? {
                return reject(format!("The mail server does not accept this filter: {why}"));
            }
        }
        Ok(())
    }

    fn overview(&self, account: &str) -> Result<Overview, Failure> {
        let a = self.account(account)?;
        let m = self.mail_of(account);
        let host = self.system.mail_host().unwrap_or_default();
        let (default_quota, largest_quota) = files::quotas(a, &self.store.state.settings);
        let domain = |name: String| {
            let (detected, warning) = routing(&self.store.state, &host, account, &name);
            Domain {
                default: m.defaults.get(&name).cloned().unwrap_or_else(|| account.into()),
                forward_to: m.domain_forwards.get(&name).cloned(),
                routing: m.routing.get(&name).copied().unwrap_or_default(),
                dkim: records::has(&self.store.state, &name, records::DKIM),
                spf: records::has(&self.store.state, &name, records::SPF),
                detected,
                warning,
                name,
            }
        };
        let mailbox = |(address, b): (&String, &StoredBox)| Mailbox {
            address: address.clone(),
            quota_mb: b.quota_mb,
            login_suspended: b.login_suspended,
            incoming_suspended: b.incoming_suspended,
            outgoing: b.outgoing,
            auto_create: b.auto_create,
            delete_spam_from: b.delete_spam_from,
        };
        Ok(Overview {
            domains: domains_of(&self.store.state, account).into_iter().map(domain).collect(),
            mailboxes: m.boxes.iter().map(mailbox).collect(),
            forwarders: m.forwarders.iter().flat_map(|(a, to)| to.iter().map(|t| (a.clone(), t.clone()))).collect(),
            responders: m.responders,
            filters: m.filters,
            mailbox_filters: m.box_filters,
            spam: m.spam,
            outgoing: m.outgoing,
            main_auto_create: m.auto_create,
            host,
            default_quota,
            largest_quota,
        })
    }

    /// Lets go the held messages that nothing holds back any more.
    pub(crate) fn release_held(&mut self, account: &str) -> Result<(), Failure> {
        let m = self.mail_of(account);
        let free = |q: &Queued| {
            let sign_in = q.sign_in.as_ref().and_then(|s| m.boxes.get(&s.to_ascii_lowercase()));
            q.held
                && q.frozen
                && q.account.as_deref() == Some(account)
                && m.outgoing != Outgoing::Held
                && sign_in.is_none_or(|b| b.outgoing != Outgoing::Held)
        };
        let all = self.system.queue().map_err(internal("read the mail queue"))?;
        let ids: Vec<_> = all.into_iter().filter(free).map(|q| q.id).collect();
        self.system.release_mail(&ids, false).map_err(internal("release the held mail"))
    }

    pub(crate) fn end_sessions(&mut self, logins: &[String]) -> Result<(), Failure> {
        if self.live.end_mail(logins) {
            self.publish_mail().map_err(internal("end the webmail sessions"))?;
        }
        self.system.end_mail_sessions(logins).map_err(internal("end the mail sessions"))
    }

    /// For the password that a user of the account has for several services.
    pub(crate) fn set_mail_hash(&mut self, account: &str, address: &str, hash: &Secret) -> Result<(), Failure> {
        self.change_mail(account, |m| match m.boxes.get_mut(address) {
            Some(b) => {
                b.hash = hash.clone();
                Ok(())
            }
            None => missing(address),
        })?;
        self.end_sessions(&[address.to_owned()])
    }

    pub(crate) fn suspend_mail_login(&mut self, account: &str, address: &str, on: bool) -> Result<(), Failure> {
        change_mailbox(self, account, address, Change::SuspendLogin(on)).map(drop)
    }

    fn send_settings(&mut self, account: &str, address: &str, to: &str) -> Result<(), Failure> {
        let owner = self.mail_owner(account)?;
        let host = self.system.mail_host().unwrap_or_default();
        let text = format!(
            "To: {to}\nSubject: Mail settings for {address}\nMIME-Version: 1.0\n\
             Content-Type: text/plain; charset=utf-8\n\n\
             These are the settings for your mail program.\n\n\
             User name: {address}\nPassword: the password of the mailbox\n\n\
             Incoming mail (IMAP): {host}, port 993, SSL/TLS\n\
             Incoming mail (POP3): {host}, port 995, SSL/TLS\n\
             Outgoing mail (SMTP): {host}, port 465, SSL/TLS, with the same user name and password\n"
        );
        self.system.send_mail(&owner, to, &text).map_err(internal("send the settings"))
    }
}

/// Leaves what is about this mailbox. The rest is not its owner's business.
fn narrow(all: &mut Overview, login: &str) {
    let own = |a: &str| a == login;
    let domain = login.split_once('@').map(|(_, d)| d);
    all.domains.retain(|d| Some(&*d.name) == domain);
    for d in &mut all.domains {
        d.default.clear();
        (d.forward_to, d.warning) = (None, None);
    }
    all.mailboxes.retain(|b| own(&b.address));
    all.forwarders.retain(|(a, _)| own(a));
    all.responders.retain(|a, _| own(a));
    all.filters.clear();
    all.mailbox_filters.retain(|a, _| own(a));
    all.spam.preferences.clear();
}

fn missing<T>(address: &str) -> Result<T, Failure> {
    reject(format!("There is no mailbox “{}”.", address.escape_debug()))
}

fn no_filter<T>(name: &str) -> Result<T, Failure> {
    reject(format!("There is no filter named “{}”.", name.escape_debug()))
}

pub(crate) fn hash_password(password: &str) -> Result<Secret, Failure> {
    use sha_crypt::{Algorithm, CustomizedPasswordHasher, Params, ShaCrypt};
    let salt = random_text(12, b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789");
    let salt = salt.map_err(internal("store the password"))?;
    // The default of the format, 5000, because every program that signs in with IMAP waits for it.
    let made = Params::new(5000).map_err(io::Error::other).and_then(|params| {
        ShaCrypt::new(Algorithm::Sha512Crypt, params)
            .hash_password_with_params(password.as_bytes(), salt.as_bytes(), params)
            .map_err(io::Error::other)
    });
    Ok(Secret(made.map_err(internal("store the password"))?.to_string()))
}

/// Forwarders that decide about all mail of an address cannot stand beside others.
fn stops(to: &str) -> bool {
    to.starts_with(':')
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // First of all, whose mail it is.
    let account = match &op {
        Op::Overview { account }
        | Op::Usage { account, .. }
        | Op::AddMailbox { account, .. }
        | Op::DeleteMailbox { account, .. }
        | Op::ChangeMailbox { account, .. }
        | Op::CheckPassword { account, .. }
        | Op::Held { account, .. }
        | Op::AddForwarders { account, .. }
        | Op::DeleteForwarder { account, .. }
        | Op::SetDefault { account, .. }
        | Op::ForwardDomain { account, .. }
        | Op::SetResponder { account, .. }
        | Op::StoreFilter { account, .. }
        | Op::ChangeFilter { account, .. }
        | Op::OrderFilters { account, .. }
        | Op::TryFilters { account, .. }
        | Op::SetSpam { account, .. }
        | Op::ClearSpam { account }
        | Op::SetRouting { account, .. }
        | Op::SetRedirects { account: Some(account), .. }
        | Op::Folders { account, .. }
        | Op::Expunge { account, .. }
        | Op::EndSessions { account }
        | Op::SendSettings { account, .. }
        | Op::Archives { account }
        | Op::SpamTests { account }
        | Op::SetArchives { account, .. }
        | Op::Domains { account: Some(account), .. }
        | Op::CheckDomains { account: Some(account), .. } => {
            caller.may_use(account)?;
            p.account(account)?;
            account.clone()
        }
        Op::SetAccountOutgoing { account, .. } => {
            caller.need("suspend-acct")?;
            p.account(account)?;
            account.clone()
        }
        // The public chart does not list these, so only full administrators may call them.
        Op::ForwardUser { account, .. }
        | Op::UserForward { account }
        | Op::Reapply { account }
        | Op::RepairFiles { account } => {
            caller.need("all")?;
            p.account(account)?;
            account.clone()
        }
        Op::Domains { account: None, .. }
        | Op::CheckDomains { account: None, .. }
        | Op::SetRedirects { account: None, .. }
        | Op::WriteFiles
        | Op::Queue
        | Op::DefaultDmarc
        | Op::SetDefaultDmarc(_) => {
            caller.need("all")?;
            String::new()
        }
    };
    let only_reads =
        matches!(op, Op::Overview { .. } | Op::DefaultDmarc | Op::CheckDomains { .. } | Op::UserForward { .. });
    if p.system.mail_host().is_none() && !only_reads {
        return reject("No mail server is set up on this server.");
    }
    let suspended = !account.is_empty() && p.account(&account)?.suspension.is_some();
    let refuse = Failure::Rejected;

    match op {
        Op::Overview { .. } => {
            let mut all = p.overview(&account)?;
            if let Some(login) = &caller.mailbox {
                narrow(&mut all, login);
            }
            Ok(Reply::Overview(Box::new(all)))
        }
        Op::Usage { addresses, .. } => {
            let mut dirs = vec![];
            for a in addresses {
                let name = p.own_mailbox(&account, &a)?;
                let dir = name.split_once('@').map_or("mail".into(), |(l, d)| format!("mail/{d}/{l}"));
                dirs.push((name, dir));
            }
            Ok(Reply::Usage(p.system.mail_usage(&p.mail_owner(&account)?, dirs)))
        }
        Op::AddMailbox { address, password, quota, welcome, .. } => {
            let address = p.free_address(&account, &address)?;
            let a = p.account(&account)?;
            let quota_mb = files::quota(a, &p.store.state.settings, quota).map_err(refuse)?;
            let m = p.mail_of(&account);
            if m.boxes.contains_key(&address) {
                return reject(format!("The mailbox “{address}” exists already."));
            }
            if a.limits.email_accounts.is_some_and(|most| m.boxes.len() as u64 >= most) {
                return reject("The account has reached its limit of mailboxes.");
            }
            if m.forwarders.get(&address).is_some_and(|to| to.iter().any(|t| stops(t))) {
                return reject("A forwarder refuses or discards all mail for this address. Delete it first.");
            }
            let hash = match password {
                NewPassword::Plain(s) => {
                    p.may_use_password(&s.0)?;
                    hash_password(&s.0)?
                }
                NewPassword::Hash(s) => {
                    rules::password_hash(&s.0).map_err(refuse)?;
                    s
                }
            };
            let new = StoredBox {
                hash,
                quota_mb,
                login_suspended: false,
                incoming_suspended: false,
                outgoing: Outgoing::Allowed,
                auto_create: false,
                delete_spam_from: None,
            };
            p.change_mail(&account, |m| {
                m.boxes.insert(address.clone(), new);
                Ok(())
            })?;
            if welcome {
                p.send_settings(&account, &address, &address)?;
            }
            Ok(Reply::Done)
        }
        Op::DeleteMailbox { address, keep_files, .. } => {
            let address = p.own_address(&account, &address)?;
            let owner = p.mail_owner(&account)?;
            p.change_mail(&account, |m| {
                if m.boxes.remove(&address).is_none() {
                    return missing(&address);
                }
                m.mailbox_gone(&address);
                Ok(())
            })?;
            crate::people::service_gone(p, &account, &address, panelkeel_proto::people::Service::Email);
            crate::calendars::user_gone(p, &account, &address);
            p.end_sessions(std::slice::from_ref(&address))?;
            p.forget_webmail(&account, std::slice::from_ref(&address))
                .map_err(internal("delete the mailbox's webmail settings"))?;
            if let (false, Some((local, domain))) = (keep_files, address.split_once('@')) {
                let dir = format!("mail/{domain}/{local}");
                p.system.remove_mail(&owner, &dir).map_err(internal("delete the mailbox's messages"))?;
                // Whom it knew, and what still waited.
                let dir = format!("etc/{domain}/{local}/boxtrapper");
                p.system.remove_mail(&owner, &dir).map_err(internal("delete the mailbox's waiting mail"))?;
                p.delete_there(&account, &address)?;
            }
            Ok(Reply::Done)
        }
        Op::ChangeMailbox { address, change, .. } => change_mailbox(p, &account, &address, change),
        Op::CheckPassword { address, password, .. } => {
            let address = p.own_address(&account, &address)?;
            let Some(b) = p.mail_of(&account).boxes.remove(&address) else { return missing(&address) };
            Ok(Reply::Fits(session::password_fits(&password.0, &b.hash.0)))
        }
        Op::Held { address, delete, .. } => {
            let address = p.own_mailbox(&account, &address)?;
            let all = p.system.queue().map_err(internal("read the mail queue"))?;
            let mine = |q: &Queued| {
                q.held
                    && q.frozen
                    && q.account.as_deref() == Some(&account)
                    // Programs of the account do not sign in.
                    && q.sign_in.as_deref().unwrap_or(&account).eq_ignore_ascii_case(&address)
            };
            let ids: Vec<_> = all.into_iter().filter(mine).map(|q| q.id).collect();
            if delete {
                p.system.release_mail(&ids, true).map_err(internal("delete the held mail"))?;
            }
            Ok(Reply::Count(ids.len() as u64))
        }
        Op::AddForwarders { address, to, .. } => {
            let address = p.free_address(&account, &address)?;
            let home = p.account(&account)?.home.clone();
            let mut new = vec![];
            for t in &to {
                new.push(rules::target(t, &account, &home).map_err(refuse)?);
            }
            p.change_mail(&account, |m| {
                let all = m.forwarders.entry(address.clone()).or_default();
                for to in new {
                    if all.contains(&to) {
                        return reject(format!("The forwarder from “{address}” to “{to}” exists already."));
                    }
                    all.push(to);
                }
                if all.is_empty() {
                    return reject("Name a destination.");
                }
                // Undocumented limit: each message is copied to all of them.
                if all.len() > 100 {
                    return reject("An address can have at most 100 forwarders.");
                }
                if all.iter().any(|t| stops(t)) && (all.len() > 1 || m.boxes.contains_key(&address)) {
                    return reject(
                        "Refusing or discarding mail is not possible beside a mailbox or another forwarder.",
                    );
                }
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::DeleteForwarder { address, to, .. } => {
            let address = p.own_address(&account, &address)?;
            // `list_forwarders` shows them as stored, but a program may also be named by its path alone.
            let same = |t: &String| {
                t.eq_ignore_ascii_case(&to)
                    || t.strip_prefix('|') == Some(&to)
                    || to == ":fail:" && t.starts_with(":fail:")
            };
            p.change_mail(&account, |m| {
                let all = m.forwarders.get_mut(&address);
                let Some((at, all)) = all.and_then(|a| Some((a.iter().position(same)?, a))) else {
                    return reject("This forwarder does not exist.");
                };
                all.remove(at);
                if all.is_empty() {
                    m.forwarders.remove(&address);
                }
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::SetDefault { domain, to, .. } => {
            let domain = p.own_domain(&account, &domain)?;
            let to = rules::target(&to, &account, &p.account(&account)?.home).map_err(refuse)?;
            p.change_mail(&account, |m| {
                m.defaults.insert(domain, to);
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::ForwardDomain { domain, to, .. } => {
            let domain = p.own_domain(&account, &domain)?;
            let to = to.map(|t| validate::domain(&t)).transpose().map_err(refuse)?;
            p.change_mail(&account, |m| match to {
                Some(to) if to == domain => reject("A domain cannot be forwarded to itself."),
                Some(to) => {
                    m.domain_forwards.insert(domain, to);
                    Ok(())
                }
                None if m.domain_forwards.remove(&domain).is_none() => reject("This domain is not forwarded."),
                None => Ok(()),
            })?;
            Ok(Reply::Done)
        }
        Op::SetResponder { address, responder, .. } => {
            let address = match responder {
                Some(_) => p.free_address(&account, &address)?,
                None => p.own_address(&account, &address)?,
            };
            let new = responder.map(|r| rules::responder(r, &address)).transpose().map_err(refuse)?;
            let gone = new.is_none();
            p.change_mail(&account, |m| {
                let old = match new {
                    Some(new) => m.responders.insert(address, new),
                    None => m.responders.remove(&address),
                };
                if gone && old.is_none() { reject("There is no automatic answer for this address.") } else { Ok(()) }
            })?;
            Ok(Reply::Done)
        }
        Op::StoreFilter { address, replaces, filter, .. } => {
            let address = address.map(|a| p.own_mailbox(&account, &a)).transpose()?.filter(|a| *a != account);
            let home = &p.account(&account)?.home;
            let filter = rules::filter(filter, &account, home).map_err(refuse)?;
            if let Some(login) = &caller.mailbox {
                crate::mailbox::saves_at_home(&filter, home, login)?;
            }
            let mut all = filters_of(&p.mail_of(&account), address.as_deref());
            let old = replaces.unwrap_or_else(|| filter.name.clone());
            let renamed = old != filter.name;
            if renamed && all.iter().any(|f| f.name == filter.name) {
                return reject("Another filter has this name already.");
            }
            match all.iter().position(|f| f.name == old) {
                Some(at) => all[at] = filter,
                None if renamed => return no_filter(&old),
                None if all.len() >= 1000 => return reject("There are too many filters."),
                None => all.push(filter),
            }
            p.try_filters(&all, &account)?;
            p.set_filters(&account, address, all)
        }
        Op::ChangeFilter { address, name, change, .. } => {
            let address = address.map(|a| p.own_mailbox(&account, &a)).transpose()?.filter(|a| *a != account);
            let mut all = filters_of(&p.mail_of(&account), address.as_deref());
            let Some(at) = all.iter().position(|f| f.name == name) else { return no_filter(&name) };
            match change {
                FilterChange::Delete => drop(all.remove(at)),
                FilterChange::Enable => all[at].enabled = true,
                FilterChange::Disable => all[at].enabled = false,
            }
            p.set_filters(&account, address, all)
        }
        Op::OrderFilters { address, names, .. } => {
            let address = Some(p.own_mailbox(&account, &address)?).filter(|a| *a != account);
            let mut rest = filters_of(&p.mail_of(&account), address.as_deref());
            let mut sorted = vec![];
            for name in names {
                let Some(at) = rest.iter().position(|f| f.name == name) else { return no_filter(&name) };
                sorted.push(rest.remove(at));
            }
            sorted.append(&mut rest);
            p.set_filters(&account, address, sorted)
        }
        Op::TryFilters { address, message, .. } => {
            let address = address.map(|a| p.own_mailbox(&account, &a)).transpose()?.filter(|a| *a != account);
            let all = filters_of(&p.mail_of(&account), address.as_deref());
            if all.is_empty() {
                return reject("There is no filter to test.");
            }
            if message.len() > 100_000 {
                return reject("The message for the test is too long.");
            }
            let host = p.system.mail_host().unwrap_or_default();
            let text = rules::filter_text(&all, &account, &host);
            match p.system.try_filter(&text, &message).map_err(internal("test the filter"))? {
                Ok((result, reasoning)) => Ok(Reply::Trial { result, reasoning }),
                Err(why) => reject(format!("The test failed: {why}")),
            }
        }
        Op::SetSpam { change, .. } => {
            let mailbox = match &change {
                SpamChange::DeleteFrom { address: Some(a), .. } => {
                    Some(p.own_mailbox(&account, a)?).filter(|a| *a != account)
                }
                _ => None,
            };
            if let SpamChange::DeleteFrom { score: Some(s), .. } = change
                && !(1..=9990).contains(&s)
            {
                return reject("The score must be above 0 and below 1000.");
            }
            p.change_mail(&account, |m| {
                match change {
                    SpamChange::Enabled(on) => m.spam.enabled = on,
                    SpamChange::Folder(on) => m.spam.folder = on,
                    SpamChange::DeleteFrom { score, .. } => match mailbox.and_then(|a| m.boxes.get_mut(&a)) {
                        Some(b) => b.delete_spam_from = score,
                        None => {
                            m.spam.delete_from = score;
                            // Documented: for all mailboxes.
                            m.boxes.values_mut().for_each(|b| b.delete_spam_from = None);
                        }
                    },
                    SpamChange::Preference { name, values } => {
                        let values = rules::preference(&name, &values).map_err(Failure::Rejected)?;
                        if values.is_empty() {
                            m.spam.preferences.remove(&name);
                        } else {
                            m.spam.preferences.insert(name, values);
                        }
                    }
                }
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::ClearSpam { .. } => {
            for login in logins(&p.store.state, &account) {
                let folder = "INBOX.spam";
                let there = p.system.folders(&login).map_err(internal("read the mail folders"))?;
                if there.iter().any(|f| f.name == folder && f.messages > 0) {
                    let everything = ["all".to_owned()];
                    let done = p.system.expunge(&login, &Folder::Name(folder.into()), &everything);
                    done.map_err(internal("empty the spam folder"))?.map_err(Failure::Rejected)?;
                }
            }
            Ok(Reply::Done)
        }
        Op::SetRouting { domain, routing, .. } => {
            let domain = p.own_domain(&account, &domain)?;
            p.change_mail(&account, |m| {
                m.routing.insert(domain, routing);
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::SetRedirects { account, redirects } => p.redirect(account.as_deref(), redirects),
        Op::WriteFiles => {
            // As if nothing were known about them, so that each is compared with the disk.
            let mut unknown = p.mail.clone();
            unknown.values_mut().for_each(|f| f.text = "\0".into());
            p.mail = unknown;
            p.publish_mail().map_err(internal("write the mail settings"))?;
            Ok(Reply::Done)
        }
        Op::Folders { address, .. } => {
            let login = p.own_mailbox(&account, &address)?;
            Ok(Reply::Folders(p.system.folders(&login).map_err(internal("read the mail folders"))?))
        }
        Op::Expunge { address, folder, query, .. } => {
            let login = p.own_mailbox(&account, &address)?;
            let query = rules::query(&query).map_err(refuse)?;
            let all = p.system.folders(&login).map_err(internal("read the mail folders"))?;
            // Only a folder that exists by exactly this name: Dovecot would take patterns too.
            let found = all.into_iter().find(|f| match &folder {
                Folder::Name(n) => f.name == *n,
                Folder::Guid(g) => f.guid == *g,
            });
            let Some(found) = found else { return reject("There is no such mail folder.") };
            let done = p.system.expunge(&login, &Folder::Guid(found.guid), &query);
            done.map_err(internal("delete the messages"))?.map_err(refuse)?;
            Ok(Reply::Done)
        }
        Op::EndSessions { .. } => {
            let logins = logins(&p.store.state, &account);
            p.end_sessions(&logins)?;
            Ok(Reply::Done)
        }
        Op::SendSettings { address, to, .. } => {
            let address = p.own_mailbox(&account, &address)?;
            let to = rules::address(&to).map_err(refuse)?;
            if suspended {
                return reject("The account is suspended.");
            }
            p.send_settings(&account, &address, &to)?;
            Ok(Reply::Done)
        }
        Op::Domains { account, domains, action } => records::change(p, account.as_deref(), domains, action),
        Op::CheckDomains { account, domains } => records::check(p, account.as_deref(), domains),
        Op::SetAccountOutgoing { outgoing, .. } => {
            p.change_mail(&account, |m| {
                m.outgoing = outgoing;
                Ok(())
            })?;
            if outgoing != Outgoing::Held {
                p.release_held(&account)?;
            }
            Ok(Reply::Done)
        }
        Op::ForwardUser { to, .. } => {
            let host = p.system.mail_host().unwrap_or_default();
            let mut all = vec![];
            for a in to {
                // Its own name means its own mailbox, so then nothing is forwarded.
                if a == account {
                    continue;
                }
                let another = p.account(&a).is_ok();
                all.push(if another { format!("{a}@{host}") } else { rules::address(&a).map_err(refuse)? });
            }
            let to = all;
            p.change_mail(&account, |m| {
                m.forward = to;
                Ok(())
            })?;
            Ok(Reply::Done)
        }
        Op::UserForward { .. } => Ok(Reply::Texts(p.mail_of(&account).forward)),
        Op::Archives { .. } => archives::read(p, &account),
        Op::SetArchives { domains, keep, .. } => archives::set(p, &account, domains, keep),
        Op::SpamTests { .. } => {
            Ok(Reply::SpamTests(p.system.spam_tests().map_err(internal("read the rules of the spam filter"))?))
        }
        Op::Queue => Ok(Reply::Queue(p.system.queue().map_err(internal("read the mail queue"))?)),
        Op::RepairFiles { .. } => {
            let owner = p.mail_owner(&account)?;
            let (changed, foreign) =
                p.system.repair_mail(&owner).map_err(internal("change the permissions of the messages"))?;
            Ok(Reply::Repaired { changed, foreign })
        }
        Op::Reapply { .. } => {
            // Forgets what was written, so that every file is compared with the disk.
            let known = std::mem::take(&mut p.mail);
            let owner = p.mail_owner(&account)?;
            let done = p.system.remember_answers(&owner, true).and_then(|()| p.publish_mail());
            if done.is_err() {
                p.mail = known;
            }
            done.map_err(internal("repair the mail settings"))?;
            Ok(Reply::Done)
        }
        Op::DefaultDmarc => Ok(Reply::Texts(vec![records::default_dmarc(&p.store.state)])),
        Op::SetDefaultDmarc(record) => {
            let record = record.map(|r| records::dmarc(&r)).transpose().map_err(refuse)?;
            p.save(|s| s.mail.default_dmarc = record)?;
            Ok(Reply::Done)
        }
    }
}

/// Of a mailbox, or of the whole account.
fn filters_of(m: &AccountMail, address: Option<&str>) -> Vec<Filter> {
    match address {
        Some(a) => m.box_filters.get(a).cloned().unwrap_or_default(),
        None => m.filters.clone(),
    }
}

impl<S: system::System> Inner<S> {
    fn set_filters(&mut self, account: &str, address: Option<String>, all: Vec<Filter>) -> Result<Reply, Failure> {
        self.change_mail(account, |m| {
            match address {
                None => m.filters = all,
                Some(a) if all.is_empty() => drop(m.box_filters.remove(&a)),
                Some(a) => drop(m.box_filters.insert(a, all)),
            }
            Ok(())
        })?;
        Ok(Reply::Done)
    }
}

pub(crate) fn change_mailbox<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    address: &str,
    change: Change,
) -> Result<Reply, Failure> {
    let address = if address == account { address.to_owned() } else { p.own_address(account, address)? };
    if address == account {
        // The others belong to the whole account, and the administrator decides about them.
        let Change::AutoCreate(on) = change else {
            return reject("This is not possible for the account's main mailbox.");
        };
        p.change_mail(account, |m| {
            m.auto_create = on;
            Ok(())
        })?;
        return Ok(Reply::Done);
    }
    let kick = matches!(change, Change::Password(_) | Change::SuspendLogin(true));
    let release = matches!(change, Change::Outgoing(Outgoing::Allowed | Outgoing::Refused));
    let quota = match &change {
        Change::Quota(q) => {
            files::quota(p.account(account)?, &p.store.state.settings, *q).map_err(Failure::Rejected)?
        }
        _ => None,
    };
    if let Change::Password(new) = &change {
        p.may_use_password(&new.0)?;
    }
    p.change_mail(account, |m| {
        let Some(b) = m.boxes.get_mut(&address) else { return missing(&address) };
        match change {
            Change::Password(new) => b.hash = hash_password(&new.0)?,
            Change::Quota(_) => b.quota_mb = quota,
            Change::SuspendLogin(on) => b.login_suspended = on,
            Change::SuspendIncoming(on) => b.incoming_suspended = on,
            Change::Outgoing(o) => b.outgoing = o,
            Change::AutoCreate(on) => b.auto_create = on,
        }
        Ok(())
    })?;
    if kick {
        p.end_sessions(&[address])?;
    }
    if release {
        p.release_held(account)?;
    }
    Ok(Reply::Done)
}

/// What the tests' system remembers for this part.
pub struct Fake {
    pub host: Option<String>,
    pub files: Files,
    pub fail: bool,
    pub queue: Vec<Queued>,
    pub removed: Vec<String>,
    pub sent: Vec<String>,
    pub kicked: Vec<String>,
    pub cleaned: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    pub reloads: usize,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            host: Some("server.example.com".into()),
            files: Files::new(),
            fail: false,
            queue: vec![],
            removed: vec![],
            sent: vec![],
            kicked: vec![],
            cleaned: Default::default(),
            reloads: 0,
        }
    }
}

impl System for FakeSystem {
    fn mail_host(&self) -> Option<String> {
        self.mail.host.clone()
    }
    fn mail_server_certificate(&self) -> String {
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into()
    }
    fn reload_mail(&mut self) -> io::Result<()> {
        self.mail.reloads += 1;
        Ok(())
    }
    fn publish_mail(&mut self, _: &Files, new: &Files) -> io::Result<()> {
        if self.mail.fail {
            return Err(io::Error::other("told to fail"));
        }
        self.mail.files = new.clone();
        Ok(())
    }
    fn remember_answers(&mut self, _: &Owner, _: bool) -> io::Result<()> {
        Ok(())
    }
    fn mail_usage(&self, _: &Owner, dirs: Vec<(String, String)>) -> Vec<Usage> {
        dirs.into_iter().map(|(address, _)| Usage { address, bytes: 1 << 20, changed: 5 }).collect()
    }
    fn remove_mail(&mut self, owner: &Owner, dir: &str) -> io::Result<()> {
        if !self.backup.root.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(self.backup.root.join(owner.home.trim_start_matches('/')).join(dir));
        }
        self.mail.removed.push(dir.into());
        Ok(())
    }
    fn make_mail_folder(&mut self, owner: &Owner) -> io::Result<()> {
        if self.backup.root.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(self.backup.root.join(owner.home.trim_start_matches('/')).join("mail"))
    }
    fn repair_mail(&mut self, _: &Owner) -> io::Result<(u64, u64)> {
        Ok((2, 1))
    }
    fn try_filter(&mut self, text: &str, _: &str) -> io::Result<Result<(String, String), String>> {
        if text.contains("matches \"[\"") {
            return Ok(Err("Filter error: bad expression".into()));
        }
        let result = "Testing Exim filter file \"filter\"\n\nFiltering did not set up a significant delivery.\n";
        Ok(Ok((result.into(), "read_message_body 5\n Condition is true: $header_to: contains x ".into())))
    }
    fn queue(&self) -> io::Result<Vec<Queued>> {
        Ok(self.mail.queue.clone())
    }
    fn release_mail(&mut self, ids: &[String], delete: bool) -> io::Result<()> {
        self.mail.queue.retain(|q| !(delete && ids.contains(&q.id)));
        self.mail.queue.iter_mut().filter(|q| ids.contains(&q.id)).for_each(|q| q.frozen = false);
        Ok(())
    }
    fn folders(&self, login: &str) -> io::Result<Vec<FolderStatus>> {
        let folder =
            |name: &str| FolderStatus { guid: format!("{login}-{name}"), name: name.into(), messages: 2, bytes: 9 };
        Ok(vec![folder("INBOX"), folder("INBOX.spam")])
    }
    fn expunge(&mut self, login: &str, folder: &Folder, query: &[String]) -> io::Result<Result<(), String>> {
        self.mail.removed.push(format!("{login} {folder:?} {}", query.join(" ")));
        Ok(Ok(()))
    }
    fn end_mail_sessions(&mut self, logins: &[String]) -> io::Result<()> {
        self.mail.kicked.extend(logins.iter().cloned());
        Ok(())
    }
    fn archive_cleaner(&self) -> ArchiveCleaner {
        let cleaned = self.mail.cleaned.clone();
        Box::new(move |owner, domain, kind, first| {
            cleaned.lock().unwrap().push(format!("{} {domain} {kind} {first}", owner.user));
            Ok(())
        })
    }
    fn spam_tests(&self) -> io::Result<Vec<SpamTest>> {
        Ok(vec![SpamTest { name: "ALL_CAPS".into(), kind: "body".into(), program: false, score: 1.5 }])
    }
    fn send_mail(&mut self, owner: &Owner, to: &str, message: &str) -> io::Result<()> {
        self.mail.sent.push(format!("{} {to}\n{message}", owner.user));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
