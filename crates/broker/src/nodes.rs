//! Other servers with this panel: those that work for this one (links), and
//! those that get the same settings (the group).
//!
//! The broker has no network. `panelkeel-transport` carries each question, as
//! it does for backups, so none of these may wait while the state is locked.
//! Answers may come from a hostile server: they have a size, and every text is
//! cut and checked before it is kept.
//!
//! `away` is about accounts here with their mail on a linked server, `kept`
//! about accounts of other servers whose mail is here.

mod away;
mod kept;

pub(crate) use away::{account_removed, is_remote, mail_is_here, may_have};
pub(crate) use kept::webmail_keys;

use crate::backup::Remote;
use crate::store::VERSION;
use crate::{Caller, Inner, Panel, access, backup, hash, internal, now, reject, session, settings, store, system};
use panelkeel_proto::nodes::*;
use panelkeel_proto::profile::{Profile, Role};
use panelkeel_proto::transfer::{Kind, Login};
use panelkeel_proto::{Failure, Op as AnyOp, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Of the other server's administration.
const PORT: u16 = 2087;
const MOST: usize = 100;
/// How long an answer about a linked server is good, in seconds.
const FRESH: i64 = 3600;
const DAY: i64 = 86400;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    links: BTreeMap<String, Link>,
    members: BTreeMap<String, Key>,
    /// Accounts here with their mail elsewhere.
    away: BTreeMap<String, away::Away>,
    /// What a linked server still has to forget: the account, and the alias of the server.
    gone: BTreeMap<String, String>,
    /// Accounts whose mail is here for another server. They are among the accounts of this one too.
    kept: BTreeMap<String, kept::Kept>,
}

/// What the panel remembers while it runs.
#[derive(Default)]
pub(crate) struct Live {
    away: away::Live,
    kept: kept::Live,
}

impl State {
    /// Whether no server works for this one.
    pub(crate) fn is_free(&self) -> bool {
        self.links.is_empty()
    }

    /// The name of the server that has or gets this account's mail.
    pub(crate) fn host_of(&self, user: &str) -> Option<&str> {
        Some(self.links.get(&self.away.get(user)?.alias)?.host.as_str())
    }

    /// What administrators call the server that has this account's mail.
    pub(crate) fn alias_of(&self, user: &str) -> Option<&str> {
        self.away.get(user).filter(|a| a.stage != Stage::Going).map(|a| a.alias.as_str())
    }

    /// The name of the server, if everything about the account's mail counts there now.
    pub(crate) fn keeper_of(&self, user: &str) -> Option<&str> {
        self.host_of(user).filter(|_| self.away.get(user).is_some_and(|a| a.stage != Stage::Going))
    }

    /// Whether the messages are on their way, so that nothing may be added or changed.
    pub(crate) fn is_closed(&self, user: &str) -> bool {
        self.away.get(user).is_some_and(|a| a.stage != Stage::There) || self.kept.get(user).is_some_and(|k| k.closed)
    }

    /// Whether only its mail is here, for another server.
    pub(crate) fn keeps(&self, user: &str) -> bool {
        self.kept.contains_key(user)
    }

    pub(crate) fn keeps_any(&self) -> bool {
        !self.kept.is_empty()
    }

    /// Servers whose accounts have their mail here. What they pass on was checked there.
    pub(crate) fn partners(&self) -> std::collections::BTreeSet<IpAddr> {
        self.kept.values().flat_map(|k| k.addresses.iter().copied()).collect()
    }

    /// Hosts that keep mail for accounts here.
    pub(crate) fn keepers(&self) -> std::collections::BTreeSet<&str> {
        self.away.keys().filter_map(|u| self.host_of(u)).collect()
    }

    /// Their certificates, for those that no authority vouches for.
    pub(crate) fn certificates(&self) -> std::collections::BTreeSet<&str> {
        let links = self.away.values().filter_map(|a| self.links.get(&a.alias));
        links.map(|l| l.about.certificate.as_str()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Link {
    host: String,
    key: Key,
    /// What the server said last.
    about: About,
    last_check: i64,
    /// Why the last question got no answer.
    #[serde(default)]
    problem: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Key {
    user: String,
    token: Secret,
    /// The accepted key of the server's certificate. Empty if an authority vouches for it.
    fingerprint: String,
}

impl Key {
    fn at(&self, host: &str) -> Remote {
        Remote {
            host: host.into(),
            port: PORT,
            user: self.user.clone(),
            kind: Kind::Server,
            login: Login::Token(self.token.clone()),
            key: self.fingerprint.clone(),
        }
    }
}

impl Link {
    fn node(&self, alias: &str) -> Node {
        let a = &self.about;
        Node {
            alias: alias.into(),
            host: self.host.clone(),
            user: self.key.user.clone(),
            verified: self.key.fingerprint.is_empty(),
            last_check: self.last_check,
            problem: self.problem.clone(),
            version: a.level.clone(),
            services: a.services.clone(),
            settings: a.settings.clone(),
            mail: a.mail,
        }
    }
}

fn check_alias(alias: &str) -> Result<(), Failure> {
    let good =
        (1..=50).contains(&alias.len()) && alias.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if good { Ok(()) } else { reject("The alias can have up to 50 letters, digits, “-” and “_”.") }
}

fn check_login(user: &str, token: &Secret) -> Result<(), Failure> {
    if user.is_empty() || user.len() > 64 || !user.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return reject("The user name is not valid.");
    }
    if token.0.is_empty() || token.0.len() > 256 || !token.0.bytes().all(|b| b.is_ascii_graphic()) {
        return reject("The API token is not valid.");
    }
    Ok(())
}

/// A name, or where `address` allows it an IP address.
fn check_host(host: &str, address: bool) -> Result<String, Failure> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return if address { Ok(host) } else { reject("Give the name of the server, not its IP address.") };
    }
    crate::validate::domain(&host).map_err(|_| Failure::Rejected("The host name is not valid.".into()))
}

/// Whether version `a` is older than `b`.
fn is_older(a: &str, b: &str) -> bool {
    store::numbers(a) < store::numbers(b)
}

/// Tells two keys apart. Documented as a short form of the key; a part of it would help who guesses.
fn signature(token: &Secret) -> String {
    let all = hash(&format!("signature {}", token.0));
    all.as_bytes().chunks(2).take(16).map(String::from_utf8_lossy).collect::<Vec<_>>().join(":")
}

fn code(profile: Profile) -> &'static str {
    match profile {
        Profile::Standard => "STANDARD",
        Profile::Mail => "MAILNODE",
        Profile::Dns => "DNSNODE",
        Profile::Database => "DATABASENODE",
    }
}

fn no_link<T>() -> Result<T, Failure> {
    reject("There is no linked server with this alias.")
}

fn no_member<T>() -> Result<T, Failure> {
    reject("There is no server with this name in the group.")
}

fn strange() -> Failure {
    Failure::Rejected("The other server's answer is not that of this panel.".into())
}

/// Whatever the other server said, in a size and form that can be kept and shown.
fn read_about(mut data: Value) -> Result<About, Failure> {
    let mut a: About = serde_json::from_value(data["about"].take()).map_err(|_| strange())?;
    let line = |t: &str, most: usize| backup::line(t).chars().take(most).collect::<String>();
    if a.id.len() != 64 || store::numbers(&a.version).is_empty() {
        return Err(strange());
    }
    for text in [&mut a.id, &mut a.version, &mut a.level, &mut a.profile] {
        *text = line(text, 64);
    }
    a.services.truncate(100);
    a.services.iter_mut().for_each(|s| *s = line(s, 64));
    a.settings = std::mem::take(&mut a.settings)
        .into_iter()
        .take(10)
        .map(|(m, all)| (line(&m, 64), all.into_iter().take(100).map(|(k, v)| (line(&k, 64), v)).collect()))
        .collect();
    if a.certificate.len() > 1 << 16 || !is_certificate(&a.certificate) {
        a.certificate.clear();
    }
    a.links.truncate(MOST);
    for n in &mut a.links {
        for text in [&mut n.alias, &mut n.host, &mut n.user, &mut n.version] {
            *text = line(text, 253);
        }
        n.services.truncate(100);
        n.services.iter_mut().for_each(|s| *s = line(s, 64));
        // Shown to nobody, and of a server that this one does not know.
        (n.problem, n.settings) = Default::default();
    }
    Ok(a)
}

/// Whether the text is nothing but certificates, because mail servers get it.
fn is_certificate(text: &str) -> bool {
    text.lines().all(|l| {
        matches!(l, "" | "-----BEGIN CERTIFICATE-----" | "-----END CERTIFICATE-----")
            || l.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    })
}

/// What the state says when no question is needed.
fn all<S>(p: &Inner<S>) -> Vec<Node> {
    p.store.state.nodes.links.iter().map(|(alias, l)| l.node(alias)).collect()
}

impl<S: system::System> Panel<S> {
    pub(crate) fn run_nodes(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let op = AnyOp::Nodes(op);
        session::gate(caller, &op)?;
        access::check(&self.lock(), caller, &op)?;
        // Whoever creates an account may let it follow its reseller. The rest is the administrator's.
        if !matches!(op, AnyOp::Nodes(Op::Distribute { alias: None, .. })) {
            caller.need("all")?;
        }
        let AnyOp::Nodes(op) = op else { return Err(Failure::AccessDenied) };
        match op {
            Op::Distribute { account, alias } => self.distribute(caller, &account, alias),
            Op::Return { account } => self.bring_mail_back(&account),
            Op::Abandon { alias, accounts } => self.abandon(&alias, &accounts),
            Op::Distributed => Ok(Reply::Distributed(self.distributed())),
            Op::Kept => Ok(Reply::Kept(self.kept())),
            Op::Keep { from, record, new } => self.keep(&from, &record, new),
            Op::Ask { from, account, op } => self.answer_about_mail(&from, &account, *op),
            Op::Drop { from, account } => self.drop_kept(&from, &account),
            Op::Receipt { from, id } => self.receipt(&from, &id),
            // Comes with a file, see `run_with_file`.
            Op::Stream { .. } => Err(Failure::AccessDenied),
            Op::Describe => Ok(Reply::About(Box::new(self.about_this_server()?))),
            Op::Look(target) => {
                let host = check_host(&target.host, target.any_certificate)?;
                check_login(&target.user, &target.token)?;
                let (key, about) = self.reach(&host, target)?;
                Ok(Reply::Looked { about: Box::new(about), verified: key.fingerprint.is_empty() })
            }
            Op::Link { alias, target } => self.link(&alias, target),
            Op::Change { alias, changes } => self.change_link(&alias, changes),
            Op::Unlink { alias, expire } => self.unlink(&alias, expire),
            Op::List => {
                let old: Vec<String> = {
                    let p = self.lock();
                    let links = p.store.state.nodes.links.iter();
                    links.filter(|(_, l)| l.last_check + FRESH < now()).map(|(a, _)| a.clone()).collect()
                };
                // Side by side, because one that is away takes its time.
                std::thread::scope(|s| {
                    for alias in &old {
                        s.spawn(|| self.look_again(alias));
                    }
                });
                Ok(Reply::Nodes(all(&self.lock())))
            }
            Op::Get { alias } => {
                self.look_again(&alias)?;
                let p = self.lock();
                match p.store.state.nodes.links.get(&alias) {
                    Some(l) => Ok(Reply::Node(Box::new(l.node(&alias)))),
                    None => no_link(),
                }
            }
            Op::Members => {
                let p = self.lock();
                let members = p.store.state.nodes.members.iter().map(|(name, k)| member(name, k));
                Ok(Reply::Members(members.collect()))
            }
            Op::AddMember { name, user, key, fingerprint } => {
                let name = check_host(&name, false)?;
                if self.lock().store.state.nodes.members.len() >= MOST {
                    return reject(format!("The group can have {MOST} servers."));
                }
                if self.lock().store.state.nodes.members.contains_key(&name) {
                    return reject("This server is in the group already.");
                }
                self.save_member(&name, user, key, fingerprint)
            }
            Op::ChangeMember { name, user, key, fingerprint } => {
                let name = check_host(&name, false)?;
                let Some(old) = self.lock().store.state.nodes.members.get(&name).cloned() else { return no_member() };
                let kept = Some(old.fingerprint).filter(|f| !f.is_empty());
                self.save_member(&name, user.unwrap_or(old.user), key.unwrap_or(old.token), fingerprint.or(kept))
            }
            Op::RemoveMember { name } => {
                let name = check_host(&name, false)?;
                let mut p = self.lock();
                let Some(old) = p.store.state.nodes.members.get(&name).cloned() else { return no_member() };
                p.save(|s| {
                    s.nodes.members.remove(&name);
                })?;
                Ok(Reply::Member(member(&name, &old)))
            }
            Op::Push { name } => self.push(name),
        }
    }

    /// What this server tells another one that has its administrator's token.
    fn about_this_server(&self) -> Result<About, Failure> {
        let services = self.enabled_services().map_err(internal("read the services"))?;
        let p = self.lock();
        let profile = &p.store.state.profile;
        let on = |r| profile.on(r);
        Ok(About {
            id: hash(&format!("server {}", p.store.state.verify_secret)),
            version: VERSION.into(),
            level: String::new(),
            profile: code(profile.current()).into(),
            services,
            // Whether the spam filter is forced on every account, which this panel does not do.
            settings: BTreeMap::from([("Mail".into(), BTreeMap::from([("globalspamassassin".into(), 0)]))]),
            mail: p.system.mail_host().is_some() && on(Role::ReceiveMail) && on(Role::LocalMail),
            certificate: p.system.mail_server_certificate(),
            links: all(&p),
        })
    }

    /// Asks a server who it is, and which key it has. Nothing secret is sent before the key is settled.
    fn reach(&self, host: &str, target: Target) -> Result<(Key, About), Failure> {
        let fingerprint = if target.any_certificate {
            // The key of this moment. Whoever has another one later gets no login.
            match backup::identify(self, host, PORT)? {
                Some(shown) => backup::read_fingerprint(&shown)?,
                None => String::new(),
            }
        } else {
            String::new()
        };
        let key = Key { user: target.user, token: target.token, fingerprint };
        let about = self.ask_about(&key.at(host))?;
        Ok((key, about))
    }

    fn ask_about(&self, remote: &Remote) -> Result<About, Failure> {
        read_about(remote.call(self, "panelkeel_node_status", &[])?)
    }

    /// Whether the server can work for this one.
    fn check_partner(&self, alias: &str, about: &About) -> Result<(), Failure> {
        let own = self.about_this_server()?;
        if about.id == own.id {
            return reject("This is this server itself.");
        }
        if is_older(&about.version, VERSION) {
            return reject(format!(
                "The other server has version {}, which is older than this one ({VERSION}). Update it first.",
                about.version
            ));
        }
        if !about.links.is_empty() {
            return reject("Other servers work for that one, so it cannot work for another.");
        }
        let p = self.lock();
        match p.store.state.nodes.links.iter().find(|(a, l)| *a != alias && l.about.id == about.id) {
            Some((other, _)) => reject(format!("This server is linked already, as “{other}”.")),
            None => Ok(()),
        }
    }

    fn link(&self, alias: &str, mut target: Target) -> Result<Reply, Failure> {
        check_alias(alias)?;
        target.host = check_host(&target.host, false)?;
        check_login(&target.user, &target.token)?;
        let free = |p: &Inner<S>| {
            if p.store.state.profile.current() != Profile::Standard {
                return reject("Only a server with the standard profile can have others that work for it.");
            }
            if p.store.state.nodes.keeps_any() {
                return reject("This server keeps mail for another one, so no other can work for it.");
            }
            let links = &p.store.state.nodes.links;
            if links.contains_key(alias) {
                return reject("There is a linked server with this alias already.");
            }
            if links.values().any(|l| l.host == target.host) {
                return reject("This server is linked already.");
            }
            if links.len() >= MOST { reject(format!("This server can have {MOST} linked ones.")) } else { Ok(()) }
        };
        free(&self.lock())?;
        let host = target.host.clone();
        let (key, about) = self.reach(&host, target.clone())?;
        self.check_partner(alias, &about)?;
        let mut p = self.lock();
        // Another request can have been faster.
        free(&p)?;
        let link = Link { host, key, about, last_check: now(), problem: String::new() };
        p.save(|s| {
            s.nodes.links.insert(alias.into(), link);
        })?;
        Ok(Reply::Done)
    }

    fn change_link(&self, alias: &str, changes: Changes) -> Result<Reply, Failure> {
        let Some(old) = self.lock().store.state.nodes.links.get(alias).cloned() else { return no_link() };
        let host = match &changes.host {
            Some(h) => check_host(h, false)?,
            None => old.host.clone(),
        };
        if self.lock().store.state.nodes.links.iter().any(|(a, l)| a != alias && l.host == host) {
            return reject("This server is linked already.");
        }
        if host != old.host {
            // DNS records name it.
            away::unused(&self.lock(), alias)?;
        }
        let target = Target {
            host: host.clone(),
            user: changes.user.unwrap_or(old.key.user.clone()),
            token: changes.token.unwrap_or(old.key.token.clone()),
            any_certificate: changes.any_certificate.unwrap_or(true),
        };
        check_login(&target.user, &target.token)?;
        let (key, about) = if changes.any_certificate.is_none() && host == old.host {
            // Documented: any certificate is good then. Whoever answers in the server's place
            // would get the token this way, so the accepted key stays until somebody says otherwise.
            let key = Key { user: target.user, token: target.token, fingerprint: old.key.fingerprint };
            let about = self.ask_about(&key.at(&host))?;
            (key, about)
        } else {
            self.reach(&host, target)?
        };
        self.check_partner(alias, &about)?;
        let mut p = self.lock();
        if about.id != old.about.id {
            away::unused(&p, alias)?;
        }
        if !p.store.state.nodes.links.contains_key(alias) {
            return no_link();
        }
        let link = Link { host, key, about, last_check: now(), problem: String::new() };
        p.save(|s| {
            s.nodes.links.insert(alias.into(), link);
        })?;
        Ok(Reply::Done)
    }

    /// Asks a linked server again, and keeps what it says. That it is away is no error here.
    fn look_again(&self, alias: &str) -> Result<(), Failure> {
        let Some(old) = self.lock().store.state.nodes.links.get(alias).cloned() else { return no_link() };
        let found = self.ask_about(&old.key.at(&old.host)).and_then(|about| match about.id == old.about.id {
            true => Ok(about),
            false => reject("Another server answers under this name. If you replaced it, unlink it and link it again."),
        });
        self.lock().save(|s| {
            // Not if somebody changed or removed it meanwhile.
            let Some(link) = s.nodes.links.get_mut(alias).filter(|l| l.key == old.key && l.host == old.host) else {
                return;
            };
            match found {
                Ok(about) => (link.about, link.last_check, link.problem) = (about, now(), String::new()),
                Err(Failure::Rejected(why)) => link.problem = why,
                Err(_) => link.problem = "It cannot be asked.".into(),
            }
        })?;
        Ok(())
    }

    fn unlink(&self, alias: &str, expire: bool) -> Result<Reply, Failure> {
        let Some(old) = self.lock().store.state.nodes.links.get(alias).cloned() else { return no_link() };
        away::without_mail(&self.lock(), alias)?;
        if self.lock().store.state.nodes.gone.values().any(|a| a == alias) {
            self.drop_old_copies();
        }
        if expire {
            // First, because afterwards nobody has the token to do it with.
            self.expire(&old.key.at(&old.host), &old.key.token).map_err(|e| match e {
                Failure::Rejected(why) => Failure::Rejected(format!(
                    "The server is still linked, because its token could not be given an end: {why}"
                )),
                other => other,
            })?;
        }
        let mut p = self.lock();
        away::without_mail(&p, alias)?;
        // A server that never answers again must not keep its link forever.
        let left = p.store.state.nodes.gone.iter().filter(|(_, a)| *a == alias);
        let left: Vec<String> = left.map(|(user, _)| user.clone()).collect();
        p.save(|s| {
            s.nodes.links.remove(alias);
            s.nodes.gone.retain(|_, a| a != alias);
        })?;
        let problem = match left.is_empty() {
            true => String::new(),
            false => format!(
                "The server still has old copies of the mail of: {}. Delete these accounts there.",
                left.join(", ")
            ),
        };
        Ok(Reply::Node(Box::new(Node { problem, ..old.node(alias) })))
    }

    /// The token keeps its name, privileges and addresses.
    fn expire(&self, remote: &Remote, token: &Secret) -> Result<(), Failure> {
        let found = remote.call(self, "api_token_get_details", &[("token", &token.0)])?;
        let name = found["name"].as_str().ok_or_else(strange)?.to_owned();
        let texts = |v: &Value| -> Vec<String> {
            v.as_array().into_iter().flatten().filter_map(|t| t.as_str().map(Into::into)).collect()
        };
        let end = (now() + DAY).to_string();
        let mut form = vec![("token_name".to_owned(), name), ("expires_at".to_owned(), end)];
        let acls = texts(&found["acls"]).into_iter().enumerate();
        form.extend(acls.map(|(n, acl)| (format!("acl-{n}"), acl)));
        let ips = texts(&found["whitelist_ips"]).into_iter().enumerate();
        form.extend(ips.map(|(n, ip)| (format!("whitelist_ip-{n}"), ip)));
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        remote.call(self, "api_token_update", &form).map(drop)
    }

    // ---- the group ----

    fn save_member(
        &self,
        name: &str,
        user: String,
        token: Secret,
        fingerprint: Option<String>,
    ) -> Result<Reply, Failure> {
        check_login(&user, &token)?;
        let fingerprint = match fingerprint.as_deref().filter(|f| !f.trim().is_empty()) {
            Some(f) => backup::read_fingerprint(f)?,
            None => String::new(),
        };
        let key = Key { user, token, fingerprint };
        // Undocumented whether it is asked. A wrong login would otherwise show up only with the next change.
        if self.ask_about(&key.at(name))?.id == self.about_this_server()?.id {
            return reject("This is this server itself.");
        }
        let shown = member(name, &key);
        self.lock().save(|s| {
            s.nodes.members.insert(name.into(), key);
        })?;
        Ok(Reply::Member(shown))
    }

    fn push(&self, name: Option<String>) -> Result<Reply, Failure> {
        let (members, sent) = {
            let p = self.lock();
            let mut members = p.store.state.nodes.members.clone();
            if let Some(name) = name {
                let name = check_host(&name, false)?;
                members.retain(|n, _| *n == name);
                if members.is_empty() {
                    return no_member();
                }
            }
            (members, settings::for_others(&p.store.state.settings))
        };
        if members.is_empty() {
            return reject("The group has no servers yet.");
        }
        let text = serde_json::to_string(&sent).map_err(|e| internal("write the settings")(e.into()))?;
        let one = |name: &String, key: &Key| {
            #[derive(Deserialize)]
            struct Taken {
                changed: Vec<String>,
                unknown: Vec<String>,
            }
            let answer = key.at(name).call(self, "panelkeel_take_settings", &[("settings", &text)]);
            let taken = answer.and_then(|v| serde_json::from_value::<Taken>(v).map_err(|_| strange()));
            let short = |all: Vec<String>| all.iter().take(500).map(|t| backup::line(t)).collect();
            let name = name.clone();
            match taken {
                Ok(t) => Pushed { name, problem: String::new(), changed: short(t.changed), unknown: short(t.unknown) },
                Err(Failure::Rejected(problem)) => Pushed { name, problem, ..Pushed::default() },
                Err(_) => Pushed { name, problem: "It cannot be asked.".into(), ..Pushed::default() },
            }
        };
        let done = std::thread::scope(|s| {
            let all: Vec<_> = members.iter().map(|(name, key)| s.spawn(move || one(name, key))).collect();
            all.into_iter().filter_map(|t| t.join().ok()).collect()
        });
        Ok(Reply::Pushed(done))
    }
}

fn member(name: &str, key: &Key) -> Member {
    Member { name: name.into(), user: key.user.clone(), signature: signature(&key.token) }
}
