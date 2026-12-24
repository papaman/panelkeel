//! Links in a customer's menu to other programs, such as a billing system, that
//! sign the customer in there. And what applications that connect to this
//! server keep here.

use crate::plugins::{GROUPS, is_id};
use crate::session::How;
use crate::{Caller, Inner, Panel, reject, ssl, store, system, validate};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use panelkeel_proto::integration::{Group, LONGEST_WAIT, Link, MOST_TRIES, Op, PAGE, Reply};
use panelkeel_proto::watch::Web;
use panelkeel_proto::{Failure, Secret, plugins::Entry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

const MOST_LINKS: usize = 100;
const MOST_APPLICATIONS: usize = 100;
const LONGEST_PICTURE: usize = 64 * 1024;
const LONGEST_DATA: usize = 64 * 1024;
const MOST_AT_ONCE: usize = 4;
/// Undocumented: where a link is without a group. The documentation says the menu of the user, which is this here.
const USUAL_GROUP: &str = "preferences";

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    accounts: BTreeMap<String, Mine>,
    /// By the administrator or reseller who saved them, then by name.
    applications: BTreeMap<String, BTreeMap<String, Secret>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Mine {
    links: BTreeMap<String, Link>,
    groups: BTreeMap<String, Group>,
}

/// The documented short name, and the group that the menu has.
fn known_group(id: &str) -> Option<&'static str> {
    let id = if id == "pref" { "preferences" } else { id };
    GROUPS.into_iter().find(|g| *g == id)
}

/// The entries of the account's menu. Only for its owner: the other program knows nobody else.
pub(crate) fn entries(state: &store::State, theme: &str, caller: &Caller) -> Vec<Entry> {
    let Some(mine) = state.integration.accounts.get(&caller.user).filter(|_| caller.member.is_none()) else {
        return vec![];
    };
    let place = |l: &Link| {
        let own = l.group.as_ref().and_then(|g| mine.groups.get_key_value(g));
        let known = l.group.as_deref().and_then(known_group).unwrap_or(USUAL_GROUP);
        match own {
            Some((id, g)) => (id.clone(), Some(g.label.clone()), GROUPS.len() as i64, g.order),
            None => (known.into(), None, GROUPS.iter().position(|g| *g == known).unwrap_or(0) as i64, 0),
        }
    };
    let mut all: Vec<_> = mine.links.iter().filter(|(_, l)| !l.hidden).map(|(app, l)| (place(l), app, l)).collect();
    all.sort_by(|(a, app_a, x), (b, app_b, y)| (a.2, a.3, &a.0, x.order, app_a).cmp(&(b.2, b.3, &b.0, y.order, app_b)));
    let entry = |((group, group_name, ..), app, l): ((String, Option<String>, i64, i64), &String, &Link)| Entry {
        group,
        group_name,
        name: l.label.clone(),
        about: String::new(),
        words: format!("{} {}", l.implements, app.replace(['_', '-'], " ")),
        address: format!("frontend/{theme}/{PAGE}?app={app}"),
        icon: l.picture.as_ref().map(|_| format!("integration-icon/{app}")),
        target: Some("_blank".into()),
    };
    all.into_iter().map(entry).collect()
}

fn is_address(url: &str) -> bool {
    let rest = ["https://", "http://"].iter().find_map(|s| url.strip_prefix(s));
    let good = |b: u8| b.is_ascii_graphic() && !b"\"\\<>".contains(&b);
    let host = rest.and_then(|r| r.split(['/', '?', '#']).next()).unwrap_or_default();
    url.len() <= 2000 && !host.is_empty() && !host.contains('@') && url.bytes().all(good)
}

fn check(link: &Link, groups: &BTreeMap<String, Group>) -> Result<(), Failure> {
    for (what, text, most) in [
        ("implements", &link.implements, 100),
        ("label", &link.label, 100),
        ("subscriber_unique_id", &link.subscriber, 1000),
        ("token", &link.token.0, 4000),
    ] {
        validate::line(what, text, most).map_err(Failure::Rejected)?;
        if text.trim().is_empty() {
            return reject(format!("The “{what}” cannot be empty."));
        }
    }
    if link.url.is_none() && link.sign_in_url.is_none() {
        return reject("Give “url”, “autologin_token_url”, or both.");
    }
    if ![&link.url, &link.sign_in_url].into_iter().flatten().all(|u| is_address(u)) {
        return reject("An address must begin with https:// or http:// and have no spaces.");
    }
    if let Some(group) = &link.group
        && known_group(group).is_none()
        && !groups.contains_key(group)
    {
        return reject(format!("The menu of this account has no group “{}”.", group.escape_debug()));
    }
    let png = |text: &String| {
        let content = STANDARD.decode(text).unwrap_or_default();
        content.len() <= LONGEST_PICTURE && content.starts_with(b"\x89PNG\r\n\x1a\n")
    };
    if !link.picture.as_ref().is_none_or(png) {
        return reject("The picture must be a PNG of at most 64 KiB in base64.");
    }
    Ok(())
}

fn is_app(app: &str) -> bool {
    (1..=64).contains(&app.len()) && app.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn no_link<T>() -> Result<T, Failure> {
    reject("The account has no link for this application.")
}

impl<S: system::System> Panel<S> {
    /// Beside the lock, because a link asks the other program. `session::gate` and `access::check` came first.
    pub(crate) fn integration(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        // A program or a token has no browser to send anywhere.
        let of_owner = caller.member.is_none() && matches!(caller.how, How::Session(_));
        if matches!(op, Op::Open { .. } | Op::Icon { .. }) && !of_owner {
            return Err(Failure::AccessDenied);
        }
        let Op::Open { app, context, attempt } = op else { return run(&mut self.lock(), caller, op) };
        if context.as_ref().is_some_and(|c| c.len() > 1000 || c.contains(char::is_control)) {
            return reject("The context is not valid.");
        }
        let (link, own) = {
            let p = self.lock();
            let mine = p.store.state.integration.accounts.get(&caller.user);
            let Some(link) = mine.and_then(|m| m.links.get(&app)).cloned() else { return no_link() };
            (link, ssl::dcv::own(&p.store.state, &*p.system.machine()))
        };
        if let Some(url) = &link.sign_in_url {
            let mut form = vec![
                ("app".to_owned(), Secret(app.clone())),
                ("token".into(), link.token.clone()),
                ("user".into(), Secret(caller.user.clone())),
                ("subscriber_unique_id".into(), Secret(link.subscriber.clone())),
            ];
            form.extend(context.iter().map(|c| ("context".to_owned(), Secret(c.clone()))));
            let web = Web { url: url.clone(), form: Some(form), basic: None, only: Some(own) };
            let said = self.outside(web, |live| &mut live.integration, MOST_AT_ONCE);
            match said.map_err(|t| t.text().to_owned()).and_then(|(status, text)| read(status, &text.0)) {
                Ok(Said::Go(to)) => return Ok(Reply::Go(to)),
                Ok(Said::Again(seconds)) if attempt < MOST_TRIES => return Ok(Reply::Wait(seconds)),
                Ok(Said::Again(_)) => panelkeel_log::warn!("{app} asked too often for another try"),
                Err(why) => panelkeel_log::warn!("{app} did not sign {} in: {why}", caller.user),
            }
        }
        match link.url {
            // Documented: the page without a sign-in, if there is one.
            Some(url) => Ok(Reply::Go(match context {
                Some(c) => format!("{url}{}context={}", if url.contains('?') { '&' } else { '?' }, encoded(&c)),
                None => url,
            })),
            None => reject(format!("{} does not answer at the moment. Try again in a few minutes.", link.label)),
        }
    }
}

fn encoded(text: &str) -> String {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    text.bytes().map(|b| if safe(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

#[derive(Debug, PartialEq)]
enum Said {
    Go(String),
    Again(u32),
}

/// The answer of the other program. It may hold a secret address, so errors do not repeat it.
fn read(status: u16, text: &str) -> Result<Said, String> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        redirect_url: Option<String>,
        #[serde(default)]
        retry: Option<f64>,
    }
    if status != 200 {
        return Err(format!("it answered {status}"));
    }
    let answer: Answer = serde_json::from_str(text).map_err(|_| "its answer is not the documented JSON")?;
    match (answer.redirect_url, answer.retry) {
        (Some(url), _) if is_address(&url) => Ok(Said::Go(url)),
        (Some(_), _) => Err("it gave an address that is not of a web page".into()),
        (None, Some(seconds)) => Ok(Said::Again((seconds.max(1.0) as u32).min(LONGEST_WAIT))),
        (None, None) => Err("its answer has neither an address nor a time".into()),
    }
}

fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let state = &p.store.state.integration;
    let mine = |user: &str| state.accounts.get(user).cloned().unwrap_or_default();
    match op {
        Op::SetLink { user, app, link } => {
            let mut mine = owned(p, caller, &user)?;
            if !is_app(&app) {
                return reject("The name of the application may have letters, digits and “_” only.");
            }
            check(&link, &mine.groups)?;
            mine.links.insert(app, *link);
            if mine.links.len() > MOST_LINKS {
                return reject(format!("An account can have at most {MOST_LINKS} links."));
            }
            save(p, user, mine)
        }
        Op::SetToken { user, app, token } => {
            let mut mine = owned(p, caller, &user)?;
            let Some(link) = mine.links.get_mut(&app) else { return no_link() };
            link.token = token;
            check(link, &mine.groups.clone())?;
            save(p, user, mine)
        }
        Op::Link { user, app } => {
            let mine = owned(p, caller, &user)?;
            let Some(link) = mine.links.get(&app) else { return no_link() };
            Ok(Reply::Link(Box::new(Link { token: Secret(String::new()), ..link.clone() })))
        }
        Op::Links { user } => Ok(Reply::Names(owned(p, caller, &user)?.links.into_keys().collect())),
        Op::RemoveLink { user, app } => {
            let mut mine = owned(p, caller, &user)?;
            if mine.links.remove(&app).is_none() {
                return no_link();
            }
            save(p, user, mine)
        }
        Op::SetGroup { user, id, group } => {
            let mut mine = owned(p, caller, &user)?;
            if !is_id(&id) {
                return reject("The ID of the group may have letters, digits, “-” and “_” only.");
            }
            if known_group(&id).is_some() {
                return reject(format!("The group “{id}” belongs to the panel."));
            }
            validate::line("label", &group.label, 100).map_err(Failure::Rejected)?;
            if group.label.trim().is_empty() {
                return reject("The group needs a label.");
            }
            mine.groups.insert(id, group);
            if mine.groups.len() > MOST_LINKS {
                return reject(format!("An account can have at most {MOST_LINKS} groups."));
            }
            save(p, user, mine)
        }
        Op::Groups { user } => Ok(Reply::Names(owned(p, caller, &user)?.groups.into_keys().collect())),
        Op::RemoveGroup { user, id } => {
            // Links of the group stay, and are in the usual one until the group is back.
            let mut mine = owned(p, caller, &user)?;
            if mine.groups.remove(&id).is_none() {
                return reject("The account has no such group.");
            }
            save(p, user, mine)
        }
        Op::Icon { app } => match mine(&caller.user).links.remove(&app).and_then(|l| l.picture) {
            Some(picture) => Ok(Reply::Icon(picture)),
            _ => no_link(),
        },
        op => applications(p, caller, op),
    }
}

/// The links of an account that the caller looks after.
fn owned<S: system::System>(p: &Inner<S>, caller: &Caller, user: &str) -> Result<Mine, Failure> {
    caller.need("cpanel-integration")?;
    p.account(user)?;
    Ok(p.store.state.integration.accounts.get(user).cloned().unwrap_or_default())
}

fn save<S: system::System>(p: &mut Inner<S>, user: String, mine: Mine) -> Result<Reply, Failure> {
    p.save(|s| {
        if mine.links.is_empty() && mine.groups.is_empty() {
            s.integration.accounts.remove(&user);
        } else {
            s.integration.accounts.insert(user, mine);
        }
    })?;
    Ok(Reply::Done)
}

fn applications<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    caller.need("connected-applications")?;
    let me = caller.user.clone();
    let mine = p.store.state.integration.applications.get(&me).cloned().unwrap_or_default();
    let missing = || Failure::Rejected("There is no connected application with this name.".into());
    match op {
        Op::SaveApplication { name, data } => {
            validate::line("name", &name, 100).map_err(Failure::Rejected)?;
            if name.trim().is_empty() {
                return reject("The application needs a name.");
            }
            let object = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&data.0).is_ok();
            if !object || data.0.len() > LONGEST_DATA {
                return reject("The “data” must be a JSON object of at most 64 KiB.");
            }
            if !mine.contains_key(&name) && mine.len() >= MOST_APPLICATIONS {
                return reject(format!("There can be at most {MOST_APPLICATIONS} connected applications."));
            }
            p.save(|s| _ = s.integration.applications.entry(me).or_default().insert(name, data))?;
            Ok(Reply::Done)
        }
        Op::Application { name } => mine.get(&name).cloned().map(Reply::Application).ok_or_else(missing),
        Op::Applications => Ok(Reply::Applications(mine.into_iter().collect())),
        Op::RemoveApplication { name } => {
            if !mine.contains_key(&name) {
                return Err(missing());
            }
            p.save(|s| {
                let all = &mut s.integration.applications;
                _ = all.get_mut(&me).and_then(|mine| mine.remove(&name));
                all.retain(|_, mine| !mine.is_empty());
            })?;
            Ok(Reply::Done)
        }
        _ => Err(Failure::AccessDenied),
    }
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> io::Result<()> {
    let state = &p.store.state.integration;
    if state.accounts.contains_key(user) || state.applications.contains_key(user) {
        p.store.update(|s| {
            s.integration.accounts.remove(user);
            s.integration.applications.remove(user);
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
