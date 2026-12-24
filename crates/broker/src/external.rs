//! Sign-in with an identity that another provider confirms (OpenID Connect,
//! the code flow with PKCE).
//!
//! The provider only says who somebody is there. Which login here that is, was
//! decided by somebody who knew the login's password, or by an administrator.
//! An email address from a provider never opens anything.

pub(crate) mod token;

use crate::security::guard;
use crate::session::How;
use crate::{
    Caller, Inner, Panel, hash, internal, now, people, random_text, reject, resellers, session, store, system, validate,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use panelkeel_proto::external::{Button, Change, Checked, Client, Door, Link, Op, Proven, Provider, Reply};
use panelkeel_proto::external::{RETURN, SERVICES, START, port, service_name};
use panelkeel_proto::watch::{Answer, Question, Web};
use panelkeel_proto::{Failure, Secret, session::Service};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use token::{Identity, Keys, Problem, Wanted};

/// Time for somebody to sign in at the provider, and then here.
const PATIENCE: i64 = 10 * 60;
const MOST_ATTEMPTS: usize = 5_000;
/// From one address, in the time above. Many people can share one.
const MOST_FROM_ONE: u32 = 100;
/// How many questions to providers wait at once. Strangers can cause them.
const MOST_AT_ONCE: usize = 8;
/// Documented.
const KEEP: i64 = 24 * 60 * 60;
const KEEP_FAILURE: i64 = 60;
/// A stranger's token can name any key, and must not make this server ask each time.
const KEYS_AGAIN: i64 = 5 * 60;
const MOST_PROVIDERS: usize = 50;
const MOST_LINKS: usize = 20;
const LONGEST_ICON: usize = 64 * 1024;
const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// By ID. One that comes with the panel is here once something about it changed.
    providers: BTreeMap<String, Stored>,
    links: Vec<StoredLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    name: String,
    issuer: String,
    /// By the name of the service.
    #[serde(default)]
    doors: BTreeMap<String, StoredDoor>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct StoredDoor {
    enabled: bool,
    client: Option<Client>,
    display: Change,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredLink {
    login: String,
    /// The account that the login belongs to, or `root`.
    account: String,
    /// A mailbox can have the name of a team user, and is still somebody else.
    mailbox: bool,
    provider: String,
    subject: String,
    name: String,
    at: i64,
}

impl StoredLink {
    fn shown(&self) -> Link {
        Link {
            login: self.login.clone(),
            provider: self.provider.clone(),
            subject: self.subject.clone(),
            name: self.name.clone(),
            at: self.at,
        }
    }

    fn is(&self, provider: &str, subject: &str) -> bool {
        self.provider == provider && self.subject == subject
    }
}

/// ID, name and issuer.
const BUILT_IN: &[(&str, &str, &str)] = &[("google", "Google", "https://accounts.google.com")];

impl State {
    fn provider(&self, id: &str) -> Option<Stored> {
        let built_in = || {
            let (_, name, issuer) = BUILT_IN.iter().find(|(own, ..)| *own == id)?;
            Some(Stored { name: name.to_string(), issuer: issuer.to_string(), doors: BTreeMap::new() })
        };
        self.providers.get(id).cloned().or_else(built_in)
    }

    fn ids(&self) -> Vec<String> {
        let mut all: Vec<_> =
            BUILT_IN.iter().map(|(id, ..)| id.to_string()).chain(self.providers.keys().cloned()).collect();
        all.sort();
        all.dedup();
        all
    }

    /// The mailboxes of an account that are gone.
    pub(crate) fn forget_mailboxes(&mut self, account: &str, logins: &[String]) {
        self.links.retain(|l| !(l.mailbox && l.account == account && logins.contains(&l.login)));
    }

    pub(crate) fn forget_member(&mut self, login: &str) {
        self.links.retain(|l| l.mailbox || l.login != login);
    }

    pub(crate) fn has_links_of(&self, account: &str) -> bool {
        self.links.iter().any(|l| l.account == account)
    }
}

/// Everything that a restart forgets.
#[derive(Default)]
pub(crate) struct Live {
    /// By the hash of the browser's secret.
    attempts: HashMap<String, Attempt>,
    begun: HashMap<IpAddr, (i64, u32)>,
    known: HashMap<String, Known>,
    asking: usize,
}

struct Attempt {
    provider: String,
    service: Service,
    state: String,
    nonce: String,
    verifier: Secret,
    began: i64,
    connect: bool,
    /// Set once the provider confirmed somebody.
    proven: Option<(Identity, i64)>,
}

struct Known {
    /// Another address makes it useless.
    issuer: String,
    at: i64,
    about: Result<Arc<About>, Trouble>,
    keys: Option<(i64, Arc<Keys>)>,
}

/// What a provider publishes about itself.
#[derive(Debug)]
struct About {
    issuer: String,
    authorize: String,
    token: String,
    keys: String,
    secret_in_form: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Trouble {
    /// It can pass.
    Silent(String),
    /// Only a change here or there helps.
    Unusable(String),
}

impl Trouble {
    pub(crate) fn text(&self) -> &str {
        match self {
            Self::Silent(text) | Self::Unusable(text) => text,
        }
    }
}

const BUSY: &str = "Too many people are signing in. Try again in a minute.";

fn secret() -> Result<String, Failure> {
    random_text(64, LETTERS).map_err(internal("generate a secret"))
}

/// The documented form of an ID.
fn is_id(id: &str) -> bool {
    let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b);
    (1..=64).contains(&id.len()) && id.bytes().all(good) && id.bytes().any(|b| b.is_ascii_alphanumeric())
}

/// An address that this server and browsers can be sent to.
fn is_address(url: &str) -> bool {
    let host = url.strip_prefix("https://").and_then(|r| r.split(['/', '?']).next()).unwrap_or_default();
    let good = |b: u8| b.is_ascii_graphic() && !b"\"\\<>#@".contains(&b);
    url.len() <= 1000 && !host.is_empty() && !host.starts_with(':') && url.bytes().all(good)
}

fn encoded(text: &str) -> String {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    text.bytes().map(|b| if safe(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

fn read_about(issuer: &str, text: &str) -> Result<About, String> {
    #[derive(Deserialize)]
    struct Published {
        issuer: String,
        authorization_endpoint: String,
        token_endpoint: String,
        jwks_uri: String,
        #[serde(default)]
        token_endpoint_auth_methods_supported: Vec<String>,
        #[serde(default)]
        code_challenge_methods_supported: Option<Vec<String>>,
    }
    let p: Published =
        serde_json::from_str(text).map_err(|_| "What it publishes about itself is not complete.".to_owned())?;
    // Or one provider could speak for another one.
    if p.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err("It gives another address for itself than the one that is set here.".into());
    }
    if ![&p.authorization_endpoint, &p.token_endpoint, &p.jwks_uri].iter().all(|u| is_address(u)) {
        return Err("It gives an address that does not begin with https:// or is not valid.".into());
    }
    if p.code_challenge_methods_supported.is_some_and(|all| !all.iter().any(|m| m == "S256")) {
        return Err("It does not support PKCE with S256.".into());
    }
    let methods = p.token_endpoint_auth_methods_supported;
    let has = |name: &str| methods.iter().any(|m| m == name);
    // The standard's default is the header.
    let secret_in_form = has("client_secret_post") && !has("client_secret_basic");
    if !methods.is_empty() && !secret_in_form && !has("client_secret_basic") {
        return Err("It accepts no client that has a secret.".into());
    }
    Ok(About {
        issuer: p.issuer,
        authorize: p.authorization_endpoint,
        token: p.token_endpoint,
        keys: p.jwks_uri,
        secret_in_form,
    })
}

fn returns(host: &str, service: Service, id: &str) -> String {
    format!("https://{host}:{}/{RETURN}/{id}", port(service))
}

fn button(host: &str, id: &str, stored: &Stored, service: Service) -> Button {
    let own = stored.doors.get(service_name(service)).map(|d| d.display.clone()).unwrap_or_default();
    let name = own.name.unwrap_or_else(|| stored.name.clone());
    Button {
        provider: id.into(),
        label: own.label.unwrap_or_else(|| format!("Sign in with {name}")),
        name,
        // Documented.
        color: own.color.unwrap_or_else(|| "cccccc".into()),
        text_color: own.text_color.unwrap_or_else(|| "000000".into()),
        icon: own.icon.unwrap_or_default(),
        icon_type: own.icon_type.unwrap_or_default(),
        link: format!("https://{host}:{}/{START}/{id}", port(service)),
        documentation: stored.issuer.clone(),
    }
}

fn changed(old: &Change, new: Change) -> Result<Change, Failure> {
    let color = |c: Option<String>| match c.map(|c| c.trim_start_matches('#').to_ascii_lowercase()) {
        Some(c) if c.len() != 6 || !c.bytes().all(|b| b.is_ascii_hexdigit()) => {
            reject("A color must have six hexadecimal digits, such as “1a73e8”.")
        }
        c => Ok(c),
    };
    for (what, text) in [("name", &new.name), ("label", &new.label)] {
        if let Some(text) = text {
            validate::line(what, text, 100).map_err(Failure::Rejected)?;
            if text.trim().is_empty() {
                return reject(format!("The {what} cannot be empty."));
            }
        }
    }
    let old = old.clone();
    let all = Change {
        color: color(new.color)?.or(old.color),
        text_color: color(new.text_color)?.or(old.text_color),
        name: new.name.or(old.name),
        label: new.label.or(old.label),
        icon: new.icon.or(old.icon),
        icon_type: new.icon_type.or(old.icon_type),
    };
    let icon = all.icon.as_deref().unwrap_or_default();
    if !icon.is_empty() {
        let content = STANDARD.decode(icon).ok().filter(|c| c.len() <= LONGEST_ICON);
        let kind = all.icon_type.as_deref().unwrap_or_default();
        if content.is_none() || !["image/svg+xml", "image/png"].contains(&kind) {
            return reject("An icon must be an SVG or PNG picture of at most 64 KiB in base64, with its “icon_type”.");
        }
    }
    Ok(all)
}

impl<S: system::System> Panel<S> {
    /// Beside the lock, because some of it asks the provider. `session::gate` and `access::check` came first.
    pub(crate) fn external(&self, caller: &Caller, op: Op, ip: Option<IpAddr>) -> Result<Reply, Failure> {
        match op {
            Op::Begin { provider, service, host, connect } => {
                self.begin_external(&provider, service, &host, connect, ip)
            }
            Op::Finish { provider, service, attempt, state, code, issuer } => {
                self.finish_external(&provider, service, &attempt, &state, code, issuer, ip)
            }
            Op::Check => {
                caller.need("all")?;
                self.check_providers()
            }
            op => run(&mut self.lock(), caller, op),
        }
    }

    /// Asks somebody on the network, without the lock. `waiting` counts how many of a kind do so.
    pub(crate) fn outside(
        &self,
        web: Web,
        waiting: fn(&mut session::Live) -> &mut usize,
        most: usize,
    ) -> Result<(u16, Secret), Trouble> {
        let machine = {
            let mut p = self.lock();
            if *waiting(&mut p.live) >= most {
                return Err(Trouble::Silent(BUSY.into()));
            }
            *waiting(&mut p.live) += 1;
            p.system.machine()
        };
        let answer = machine.ask(&Question::Web(Box::new(web)));
        *waiting(&mut self.lock().live) -= 1;
        match answer {
            Ok(Answer::Web(Ok(answer))) => Ok(answer),
            Ok(Answer::Web(Err(why))) => Err(Trouble::Silent(format!("It does not answer: {why}"))),
            Ok(_) => Err(Trouble::Silent("There was an unexpected answer.".into())),
            Err(e) => {
                panelkeel_log::error!("another program could not be asked: {e}");
                Err(Trouble::Silent("This server could not ask it.".into()))
            }
        }
    }

    fn ask_provider(&self, web: Web) -> Result<(u16, Secret), Trouble> {
        self.outside(web, |live| &mut live.external.asking, MOST_AT_ONCE)
    }

    fn page(&self, url: &str) -> Result<String, Trouble> {
        match self.ask_provider(Web { url: url.into(), form: None, basic: None, only: None })? {
            (200, text) => Ok(text.0),
            (status, _) if status >= 500 || status == 429 => Err(Trouble::Silent(format!("It answers {status}."))),
            (status, _) => Err(Trouble::Unusable(format!("It answers {status} at {url}."))),
        }
    }

    fn about(&self, id: &str, issuer: &str, fresh: bool) -> Result<Arc<About>, Trouble> {
        if let Some(k) = self.lock().live.external.known.get(id).filter(|k| !fresh && k.issuer == issuer) {
            let keep = if k.about.is_ok() { KEEP } else { KEEP_FAILURE };
            if now() < k.at + keep {
                return k.about.clone();
            }
        }
        let address = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let about =
            self.page(&address).and_then(|text| read_about(issuer, &text).map(Arc::new).map_err(Trouble::Unusable));
        if about.as_ref().is_err_and(|t| t.text() == BUSY) {
            return about;
        }
        let known = Known { issuer: issuer.into(), at: now(), about: about.clone(), keys: None };
        self.lock().live.external.known.insert(id.into(), known);
        about
    }

    /// `again` if a token names a key that is not among those we know.
    fn keys(&self, id: &str, about: &About, again: bool) -> Result<Arc<Keys>, Trouble> {
        let keep = if again { KEYS_AGAIN } else { KEEP };
        if let Some(Known { keys: Some((at, keys)), .. }) = self.lock().live.external.known.get(id)
            && now() < at + keep
        {
            return Ok(keys.clone());
        }
        let text = self.page(&about.keys)?;
        let keys = Keys::read(&text).ok_or_else(|| Trouble::Unusable("Its list of keys cannot be read.".into()))?;
        let keys = Arc::new(keys);
        if let Some(k) = self.lock().live.external.known.get_mut(id) {
            k.keys = Some((now(), keys.clone()));
        }
        Ok(keys)
    }

    fn begin_external(
        &self,
        id: &str,
        service: Service,
        host: &str,
        connect: bool,
        ip: Option<IpAddr>,
    ) -> Result<Reply, Failure> {
        let (name, issuer, client, here) = {
            let mut p = self.lock();
            let (stored, client) = open_door(&p.store.state, id, service)?;
            let here = p.system.hostname().to_ascii_lowercase();
            if host.trim_end_matches('.').to_ascii_lowercase() != here {
                let more = if connect { "?connect=1" } else { "" };
                return Ok(Reply::Elsewhere(format!("https://{here}:{}/{START}/{id}{more}", port(service))));
            }
            let begun = &mut p.live.external.begun;
            begun.retain(|_, (since, _)| now() < *since + PATIENCE);
            if let Some(ip) = ip {
                let (_, count) = begun.entry(guard::source(ip)).or_insert((now(), 0));
                *count += 1;
                if *count > MOST_FROM_ONE {
                    return reject("Too many sign-ins began at this address. Try again in ten minutes.");
                }
            }
            (stored.name, stored.issuer, client, here)
        };
        let about = self.about(id, &issuer, false).map_err(|t| {
            panelkeel_log::warn!("sign-in with {id} does not work: {}", t.text());
            Failure::Rejected(format!("{name} cannot be used at the moment. Sign in with your password."))
        })?;
        let (attempt, state, nonce, verifier) = (secret()?, secret()?, secret()?, secret()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let more = if about.authorize.contains('?') { '&' } else { '?' };
        let fields = [
            ("response_type", "code"),
            // Documented.
            ("scope", "openid profile email"),
            ("client_id", &client.id),
            ("redirect_uri", &returns(&here, service, id)),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        let fields: Vec<_> = fields.iter().map(|(n, v)| format!("{n}={}", encoded(v))).collect();
        let address = format!("{}{more}{}", about.authorize, fields.join("&"));
        let attempts = &mut self.lock().live.external.attempts;
        attempts.retain(|_, a| now() < a.began + PATIENCE);
        if attempts.len() >= MOST_ATTEMPTS {
            return reject(BUSY);
        }
        let made = Attempt {
            provider: id.into(),
            service,
            state: hash(&state),
            nonce,
            verifier: Secret(verifier),
            began: now(),
            connect,
            proven: None,
        };
        attempts.insert(hash(&attempt), made);
        Ok(Reply::Begun { attempt: Secret(attempt), address })
    }

    #[expect(clippy::too_many_arguments, reason = "each is a field of the operation")]
    fn finish_external(
        &self,
        id: &str,
        service: Service,
        attempt: &Secret,
        state: &Secret,
        code: Secret,
        issuer: Option<String>,
        ip: Option<IpAddr>,
    ) -> Result<Reply, Failure> {
        let key = hash(&attempt.0);
        let (made, stored, client, here) = {
            let mut p = self.lock();
            // Taken away first: the address with the code works once, whatever happens next.
            let made = p.live.external.attempts.remove(&key);
            let fits = |a: &Attempt| {
                now() < a.began + PATIENCE
                    && a.proven.is_none()
                    && a.provider == id
                    && a.service == service
                    // Hashes, so that the time tells nothing.
                    && a.state == hash(&state.0)
            };
            let Some(made) = made.filter(fits) else { return Err(Failure::AccessDenied) };
            let (stored, client) = open_door(&p.store.state, id, service)?;
            (made, stored, client, p.system.hostname().to_ascii_lowercase())
        };
        let failed = |why: &str| {
            panelkeel_log::warn!("a sign-in with {id} failed: {why}");
            Failure::Rejected(format!("{} did not confirm who you are. Try again.", stored.name))
        };
        let about = self.about(id, &stored.issuer, false).map_err(|t| failed(t.text()))?;
        // RFC 9207. It shows a mix-up of providers, before the code goes anywhere.
        if issuer.is_some_and(|i| i != about.issuer) {
            return Err(failed("the answer is from another provider"));
        }
        let said = self.redeem(&about, &client, code, &made.verifier, returns(&here, service, id));
        let said = said.map_err(|t| failed(t.text()))?;
        let wanted = Wanted { issuer: &about.issuer, client: &client.id, nonce: &made.nonce, now: now() };
        let keys = self.keys(id, &about, false).map_err(|t| failed(t.text()))?;
        let mut found = token::check(&said.0, &keys, &wanted);
        if found == Err(Problem::UnknownKey) {
            let keys = self.keys(id, &about, true).map_err(|t| failed(t.text()))?;
            found = token::check(&said.0, &keys, &wanted);
        }
        let identity = found.map_err(|p| match p {
            Problem::UnknownKey => failed("its token has a key that the provider does not publish"),
            Problem::Wrong(why) => failed(&format!("its token is not accepted: {why}")),
        })?;
        let mut p = self.lock();
        // It may have been removed meanwhile, and its ID given to another one.
        if open_door(&p.store.state, id, service)?.0.issuer != stored.issuer {
            return Err(Failure::AccessDenied);
        }
        let logins = p.logins(id, &identity.subject, service, ip);
        let (name, connect) = (identity.name.clone(), made.connect);
        let made = Attempt { proven: Some((identity, now())), ..made };
        p.live.external.attempts.insert(key, made);
        Ok(Reply::Finished { logins, connect, provider: stored.name.clone(), name })
    }

    /// Changes the code for the provider's statement. Only here does the client's secret leave the server.
    fn redeem(
        &self,
        about: &About,
        client: &Client,
        code: Secret,
        verifier: &Secret,
        returns: String,
    ) -> Result<Secret, Trouble> {
        #[derive(Deserialize)]
        struct Given {
            id_token: Secret,
        }
        #[derive(Deserialize)]
        struct Refused {
            error: String,
        }
        let mut form = vec![
            ("grant_type".to_owned(), Secret("authorization_code".into())),
            ("code".into(), code),
            ("redirect_uri".into(), Secret(returns)),
            ("code_verifier".into(), verifier.clone()),
        ];
        let mut basic = None;
        if about.secret_in_form {
            form.push(("client_id".into(), Secret(client.id.clone())));
            form.push(("client_secret".into(), client.secret.clone()));
        } else {
            basic = Some((client.id.clone(), client.secret.clone()));
        }
        let (status, text) =
            self.ask_provider(Web { url: about.token.clone(), form: Some(form), basic, only: None })?;
        if status != 200 {
            let why = serde_json::from_str::<Refused>(&text.0).map(|r| token::plain(&r.error));
            // Only the standard's short word: the rest could repeat what was sent.
            let why = why.ok().filter(|w| w.len() <= 40 && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            let why = why.map(|w| format!(" ({w})")).unwrap_or_default();
            return Err(Trouble::Silent(format!("it answered {status} to the code{why}")));
        }
        let given: Option<Given> = serde_json::from_str(&text.0).ok();
        given.map(|g| g.id_token).ok_or_else(|| Trouble::Silent("it sent no token".into()))
    }

    /// Documented: turns off what cannot work. Undocumented: a provider that does not answer at the moment
    /// stays on, because nobody would turn it on again.
    fn check_providers(&self) -> Result<Reply, Failure> {
        let used: Vec<(String, Stored)> = {
            let state = &self.lock().store.state.external;
            let all = state.providers.iter().filter(|(_, p)| p.doors.values().any(|d| d.enabled));
            all.map(|(id, p)| (id.clone(), p.clone())).collect()
        };
        let mut out = vec![];
        for (id, stored) in used {
            let on = |d: &StoredDoor| d.enabled;
            let on: Vec<Service> =
                SERVICES.into_iter().filter(|s| stored.doors.get(service_name(*s)).is_some_and(on)).collect();
            let about = self.about(&id, &stored.issuer, true);
            let trouble = match about.and_then(|a| self.keys(&id, &a, false)) {
                Ok(_) => continue,
                Err(trouble) => trouble,
            };
            let mut checked = Checked {
                id: id.clone(),
                name: stored.name.clone(),
                problem: trouble.text().into(),
                disabled: vec![],
                left_on: vec![],
            };
            match trouble {
                Trouble::Silent(_) => {
                    let why = "The provider does not answer, which can pass, so it stays on.";
                    checked.left_on = on.into_iter().map(|s| (s, why.to_owned())).collect();
                }
                Trouble::Unusable(_) => {
                    let mut p = self.lock();
                    // Somebody may have repaired it meanwhile.
                    if p.store.state.external.providers.get(&id).is_some_and(|now| now.issuer == stored.issuer) {
                        p.save(|s| {
                            let doors = s.external.providers.get_mut(&id).map(|p| p.doors.values_mut());
                            doors.into_iter().flatten().for_each(|d| d.enabled = false);
                        })?;
                        checked.disabled = on;
                    }
                }
            }
            out.push(checked);
        }
        Ok(Reply::Checked(out))
    }
}

/// A provider that is on for this service, and what it knows us as.
fn open_door(state: &store::State, id: &str, service: Service) -> Result<(Stored, Client), Failure> {
    let stored = state.external.provider(id);
    let client = stored.as_ref().and_then(|s| {
        let door = s.doors.get(service_name(service)).filter(|d| d.enabled)?;
        door.client.clone()
    });
    // One answer, so that strangers do not learn what is set up but off.
    stored.zip(client).ok_or_else(|| Failure::Rejected("There is no such way to sign in here.".into()))
}

impl<S: system::System> Inner<S> {
    /// The account that has this login now.
    fn owner_of(&self, login: &str, mailbox: bool) -> Option<String> {
        match (login, mailbox) {
            ("root", _) => Some(login.into()),
            (_, true) => self.mailbox_owner(login),
            _ if login.contains('@') => people::account_of(&self.store.state, login).map(str::to_owned),
            _ => self.store.state.accounts.contains_key(login).then(|| login.into()),
        }
    }

    /// Whether this link opens the service now. Everything that stops a password stops it too.
    fn opens(&self, link: &StoredLink, service: Service, ip: Option<IpAddr>) -> bool {
        let fits = match service {
            Service::Customer => !link.mailbox,
            Service::Admin => !link.mailbox && !link.login.contains('@'),
            // The main mailbox has the account's name and password.
            Service::Mail => link.mailbox || !link.login.contains('@'),
        };
        let far =
            link.login == "root" && ip.is_none_or(|ip| !self.store.state.protection.hardening.root_may_come_from(ip));
        fits && !far
            && self.owner_of(&link.login, link.mailbox).as_ref() == Some(&link.account)
            // A locked password begins with one of these, and matches no password.
            && self.sign_in_field(&link.login, service).is_some_and(|f| !f.is_empty() && !f.starts_with(['!', '*']))
    }

    fn logins(&self, provider: &str, subject: &str, service: Service, ip: Option<IpAddr>) -> Vec<String> {
        let links = self.store.state.external.links.iter().filter(|l| l.is(provider, subject));
        let mut all: Vec<_> = links.filter(|l| self.opens(l, service, ip)).map(|l| l.login.clone()).collect();
        all.sort();
        all.dedup();
        all
    }

    fn add_link(&mut self, link: StoredLink) -> Result<(), Failure> {
        let mine = |l: &&StoredLink| l.login == link.login && l.mailbox == link.mailbox;
        let others = self.store.state.external.links.iter().filter(mine);
        if others.filter(|l| !l.is(&link.provider, &link.subject)).count() >= MOST_LINKS {
            return reject(format!("A user can have at most {MOST_LINKS} sign-ins with other providers."));
        }
        panelkeel_log::info!("{} can now sign in with {}", link.login, link.provider);
        let (login, provider, name) = (link.login.clone(), link.provider.clone(), link.name.clone());
        self.save(|s| {
            let same = |l: &StoredLink| {
                l.login == link.login && l.mailbox == link.mailbox && l.is(&link.provider, &link.subject)
            };
            s.external.links.retain(|l| !same(l));
            s.external.links.push(link);
        })?;
        if self.store.state.accounts.contains_key(&login) {
            let provider = self.store.state.external.provider(&provider).map_or(provider, |p| p.name);
            self.external_link_added(&login, &provider, &name);
        }
        Ok(())
    }
}

/// The second half of a sign-in: the browser that the provider confirmed chooses a login that is linked.
/// Used up by this, whatever happens next.
pub(crate) fn prove<S: system::System>(inner: &mut Inner<S>, p: &Proven) -> Result<(), Failure> {
    let made = inner.live.external.attempts.remove(&hash(&p.attempt.0));
    let fits = |a: &Attempt| now() < a.began + PATIENCE && a.service == p.service && !a.connect;
    let Some(made) = made.filter(fits) else { return Err(Failure::AccessDenied) };
    let Some((identity, _)) = made.proven else { return Err(Failure::AccessDenied) };
    open_door(&inner.store.state, &made.provider, p.service)?;
    if !inner.logins(&made.provider, &identity.subject, p.service, Some(p.ip)).contains(&p.login) {
        return Err(Failure::AccessDenied);
    }
    if guard::is_refused(inner, &p.login, p.ip) {
        panelkeel_log::warn!("{} may not sign in from {} at the moment", p.login, p.ip);
        return Err(Failure::AccessDenied);
    }
    Ok(())
}

/// For whom somebody asks. A team user is always about themselves.
fn own_login(caller: &Caller, user: &str) -> Result<String, Failure> {
    caller.may_use(user)?;
    Ok(caller.member.as_ref().map_or_else(|| user.to_owned(), |m| m.login.clone()))
}

/// Whether the caller may decide who gets in as this login.
fn may_decide<S>(p: &Inner<S>, caller: &Caller, account: &str) -> Result<(), Failure> {
    caller.need("manage-oidc")?;
    // Whoever gets in there has more privileges than this one.
    if account == "root" {
        return caller.need("all");
    }
    let higher = caller.user != account && resellers::is_reseller(&p.store.state, account);
    if caller.is_administrator() || caller.reaches(account) && !higher {
        return Ok(());
    }
    // One text, so that it does not tell which names exist.
    reject("The account does not exist, or is of a reseller, which needs the “all” privilege.")
}

fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let host = p.system.hostname().to_ascii_lowercase();
    let state = &p.store.state.external;
    match op {
        Op::Buttons { service } => {
            let all = state.providers.iter().filter(|(id, _)| open_door(&p.store.state, id, service).is_ok());
            Ok(Reply::Buttons(all.map(|(id, stored)| button(&host, id, stored, service)).collect()))
        }
        Op::Connect { attempt } => connect(p, caller, &attempt),
        Op::Own { user } => {
            let login = own_login(caller, &user)?;
            let mine = state.links.iter().filter(|l| !l.mailbox && l.login == login);
            Ok(Reply::Links(mine.map(StoredLink::shown).collect()))
        }
        Op::RemoveOwn { user, provider, subject } => {
            let login = own_login(caller, &user)?;
            remove_link(p, |l| !l.mailbox && l.login == login && l.is(&provider, &subject))
        }
        Op::Links => {
            caller.need("manage-oidc")?;
            let mine = state.links.iter().filter(|l| may_decide(p, caller, &l.account).is_ok());
            Ok(Reply::Links(mine.map(StoredLink::shown).collect()))
        }
        Op::Link { login, provider, subject, name } => {
            may_decide(p, caller, &login)?;
            if login != "root" {
                // Documented for accounts. A mailbox and a team user can have the same name.
                p.account(&login)?;
            }
            if state.provider(&provider).is_none() {
                return no_provider(&provider);
            }
            if !token::is_subject(&subject) {
                return reject("The “subject_unique_identifier” must have 1 to 255 characters of plain text.");
            }
            let name = Some(token::plain(&name)).filter(|n| !n.is_empty()).unwrap_or_else(|| subject.clone());
            let (account, at) = (login.clone(), now());
            p.add_link(StoredLink { login, account, mailbox: false, provider, subject, name, at })?;
            Ok(Reply::Done)
        }
        Op::Unlink { login, provider, subject } => {
            let same = |l: &StoredLink| l.login == login && l.is(&provider, &subject);
            for l in state.links.iter().filter(|l| same(l)) {
                may_decide(p, caller, &l.account)?;
            }
            caller.need("manage-oidc")?;
            remove_link(p, same)
        }
        op => {
            caller.need("all")?;
            configure(p, &host, op)
        }
    }
}

fn no_provider<T>(id: &str) -> Result<T, Failure> {
    reject(format!("There is no provider “{}”.", id.escape_debug()))
}

fn remove_link<S: system::System>(p: &mut Inner<S>, gone: impl Fn(&StoredLink) -> bool) -> Result<Reply, Failure> {
    if !p.store.state.external.links.iter().any(&gone) {
        return reject("There is no such link.");
    }
    // Open sessions stay, like those of others who know the password. The screen for sessions ends them.
    p.save(|s| s.external.links.retain(|l| !gone(l)))?;
    Ok(Reply::Done)
}

/// Whoever is here gave the password after the provider confirmed them, so both belong to one person.
fn connect<S: system::System>(p: &mut Inner<S>, caller: &Caller, attempt: &Secret) -> Result<Reply, Failure> {
    let (How::Session(key) | How::Mailbox(key)) = &caller.how else { return Err(Failure::AccessDenied) };
    let made = p.live.external.attempts.remove(&hash(&attempt.0));
    let made = made.filter(|a| now() < a.began + PATIENCE);
    let Some((provider, service, Some((identity, proven)))) = made.map(|a| (a.provider, a.service, a.proven)) else {
        return reject("This took too long. Begin again.");
    };
    let Some((opened, login)) = p.live.by_own_password(key, service) else { return Err(Failure::AccessDenied) };
    if opened < proven {
        return Err(Failure::AccessDenied);
    }
    open_door(&p.store.state, &provider, service)?;
    let mailbox = service == Service::Mail && login.contains('@');
    let Some(account) = p.owner_of(&login, mailbox) else { return Err(Failure::AccessDenied) };
    let Identity { subject, name } = identity;
    let link = StoredLink { login: login.clone(), account, mailbox, provider, subject, name, at: now() };
    p.add_link(link)?;
    Ok(Reply::Connected(login))
}

fn change<S: system::System>(
    p: &mut Inner<S>,
    id: &str,
    service: Service,
    with: impl FnOnce(&mut StoredDoor) -> Result<(), Failure>,
) -> Result<Reply, Failure> {
    let Some(mut stored) = p.store.state.external.provider(id) else { return no_provider(id) };
    with(stored.doors.entry(service_name(service).into()).or_default())?;
    p.save(|s| _ = s.external.providers.insert(id.into(), stored))?;
    Ok(Reply::Done)
}

fn configure<S: system::System>(p: &mut Inner<S>, host: &str, op: Op) -> Result<Reply, Failure> {
    let state = &p.store.state.external;
    match op {
        Op::Providers => {
            let one = |id: String| {
                let stored = state.provider(&id)?;
                let door = |service: Service| {
                    let door = stored.doors.get(service_name(service)).cloned().unwrap_or_default();
                    let button = button(host, &id, &stored, service);
                    Door { service, enabled: door.enabled, client: door.client, button }
                };
                Some(Provider {
                    doors: SERVICES.map(door).into(),
                    returns: SERVICES.map(|s| returns(host, s, &id)).into(),
                    built_in: BUILT_IN.iter().any(|(own, ..)| *own == id),
                    name: stored.name,
                    issuer: stored.issuer,
                    id,
                })
            };
            Ok(Reply::Providers(state.ids().into_iter().filter_map(one).collect()))
        }
        Op::Add { id, name, issuer } => {
            if !is_id(&id) {
                return reject("The ID may have small letters, digits, “-”, “.” and “_” only.");
            }
            if state.provider(&id).is_some() {
                return reject("There is a provider with this ID already.");
            }
            if state.providers.len() >= MOST_PROVIDERS {
                return reject("There are too many providers on this server.");
            }
            validate::line("name", &name, 100).map_err(Failure::Rejected)?;
            // People often copy the whole address.
            let issuer = issuer.trim().trim_end_matches("/.well-known/openid-configuration").to_owned();
            if name.trim().is_empty() || !is_address(&issuer) || issuer.contains('?') {
                return reject("Give the provider a name and its address, which begins with https://.");
            }
            p.save(|s| _ = s.external.providers.insert(id, Stored { name, issuer, doors: BTreeMap::new() }))?;
            Ok(Reply::Done)
        }
        Op::Remove { id } => {
            if state.provider(&id).is_none() {
                return no_provider(&id);
            }
            // Documented: the links go too. Or they would open accounts for the next provider with this ID.
            p.save(|s| {
                s.external.providers.remove(&id);
                s.external.links.retain(|l| l.provider != id);
            })?;
            p.live.external.known.remove(&id);
            p.live.external.attempts.retain(|_, a| a.provider != id);
            Ok(Reply::Done)
        }
        Op::SetClient { provider, service, client } => {
            let good = |t: &str| (1..=1000).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
            if !good(&client.id) || !good(&client.secret.0) {
                return reject("The client needs an ID and a secret, both of plain text.");
            }
            change(p, &provider, service, |d| {
                d.client = Some(client);
                Ok(())
            })
        }
        Op::SetDisplay { provider, service, display } => change(p, &provider, service, |d| {
            d.display = changed(&d.display, display)?;
            Ok(())
        }),
        Op::Enable { provider, service, on } => change(p, &provider, service, |d| {
            if on && d.client.is_none() {
                return reject("Set the client ID and the client secret for this service first.");
            }
            d.enabled = on;
            Ok(())
        }),
        _ => Err(Failure::AccessDenied),
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    if p.store.state.external.has_links_of(user) {
        p.store.update(|s| s.external.links.retain(|l| l.account != user))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
