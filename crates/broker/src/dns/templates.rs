//! The administrator's zone templates.

use super::State;
use crate::zone::{Zone, template};
use crate::{Inner, reject, system};
use panelkeel_proto::{Failure, dns::*};

const MOST: usize = 50;

fn built_in(name: &str) -> Option<&'static str> {
    template::BUILT_IN.iter().find(|(n, _)| *n == name).map(|(_, text)| *text)
}

/// The text that new zones are made from.
pub(super) fn text(state: &State, template: &Template) -> Result<String, Failure> {
    let name = template.name();
    let text = state.templates.get(name).map(String::as_str).or_else(|| built_in(name));
    text.map(str::to_owned)
        .ok_or_else(|| Failure::Rejected(format!("There is no zone template “{}”.", name.escape_debug())))
}

pub(super) fn list<S: system::System>(p: &Inner<S>) -> Vec<TemplateText> {
    let dns = &p.store.state.dns;
    let own = dns.templates.keys().map(String::as_str).filter(|n| built_in(n).is_none());
    let names = template::BUILT_IN.iter().map(|(n, _)| *n).chain(own);
    let one = |name: &str| TemplateText {
        name: name.into(),
        text: text(dns, &Template::named(name)).unwrap_or_default(),
        built_in: built_in(name).is_some(),
        changed: dns.templates.contains_key(name),
        zones: dns.zones.values().filter(|z| z.template.name() == name).count(),
    };
    names.map(one).collect()
}

pub(super) fn set<S: system::System>(p: &mut Inner<S>, name: &str, text: Option<String>) -> Result<Reply, Failure> {
    let fine = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    if name.is_empty() || name.len() > 32 || !name.bytes().all(fine) {
        return reject("The name of a template has up to 32 lower case letters, digits, “-” and “_”.");
    }
    let dns = &p.store.state.dns;
    match text {
        Some(text) => {
            let text = text.replace("\r\n", "\n");
            if !dns.templates.contains_key(name) && dns.templates.len() >= MOST {
                return reject(format!("There can be {MOST} templates."));
            }
            // An error here would otherwise stop every new account.
            let zones: [(&str, Zone); 2] = template::check(&text).map_err(Failure::Rejected)?;
            for (zone, made) in &zones {
                p.system.check_zone(zone, made.text()).map_err(|e| {
                    panelkeel_log::warn!("zone template refused: {e}");
                    Failure::Rejected("The name server does not accept a zone that this template makes.".into())
                })?;
            }
            p.save(|s| {
                s.dns.templates.insert(name.into(), text);
            })?;
        }
        None if !dns.templates.contains_key(name) => return reject("There is no such template of your own."),
        None if built_in(name).is_none() => {
            let used = dns.zones.values().filter(|z| z.template.name() == name).count();
            if used > 0 {
                return reject(format!("The template cannot be removed, because it is that of {used} zones."));
            }
            p.save(|s| {
                s.dns.templates.remove(name);
            })?;
        }
        None => {
            p.save(|s| {
                s.dns.templates.remove(name);
            })?;
        }
    }
    Ok(Reply::Done)
}
