//! Names beside the website's own: those for mail programs, and wildcards,
//! which an authority checks with a text record in the domain's zone.

use super::*;
use crate::{Panel, dns};
use panelkeel_proto::watch::{Answer, Question, Text};

/// Fixed by the protocol (RFC 8555, section 8.4).
const RECORD: &str = "_acme-challenge";
/// A copy of the zone on another server can take longer than one question waits.
const QUESTIONS: usize = 4;

/// The names under which mail programs reach the domains of a website.
pub(super) fn below_mail(w: &Website) -> impl Iterator<Item = String> {
    let own = std::iter::once(&w.name).chain(&w.aliases).filter(|n| !n.starts_with("*."));
    own.map(|n| format!("mail.{n}"))
}

/// Everything that a certificate of the website can be asked for.
pub(super) fn may_exclude(w: &Website) -> Vec<String> {
    w.names().into_iter().chain(below_mail(w)).collect()
}

impl<S: system::System> Inner<S> {
    /// The names for mail programs that are in use, as far as this server can tell.
    pub(super) fn mail_names(&self, user: &str, w: &Website) -> Vec<String> {
        if self.system.mail_host().is_none() {
            return vec![];
        }
        let own = domains::names(&self.store.state, user);
        let used = |name: &String| {
            let base = &name["mail.".len()..];
            // Somebody's website of that name has its own certificate.
            domains::owner_of(self, name).is_none()
                // Without a zone here only the DNS knows. Subdomains rarely have a name for mail.
                && dns::leads(self, user, name).unwrap_or_else(|| !own.iter().any(|d| domains::below(base, d)))
        };
        below_mail(w).filter(used).collect()
    }

    /// Before the domains get other names. A try that is under way fails, and comes again.
    pub(crate) fn remove_records(&mut self, user: &str) -> Result<(), Failure> {
        let sites: Vec<String> = self.storage(user).sites.into_keys().collect();
        sites.iter().try_for_each(|site| self.remove_record(user, site))
    }

    /// Takes back the record of a try. The customer's own records at that name stay.
    pub(super) fn remove_record(&mut self, user: &str, site: &str) -> Result<(), Failure> {
        let Some((name, value)) = self.storage(user).check(site).record else { return Ok(()) };
        let domain = name.trim_start_matches("*.");
        // The zone can be gone meanwhile, and the record with it.
        if dns::zone_of(self, user, domain).is_some()
            && let Err(e) = dns::set_texts(self, user, domain, &[(RECORD, &value, None)])
        {
            panelkeel_log::error!("the record {RECORD}.{domain} was not deleted: {e:?}");
            return Ok(());
        }
        self.change_check(user, site, |c| c.record = None)
    }

    fn add_record(&mut self, user: &str, site: &str, name: String, value: String) -> Result<Text, Failure> {
        let granted = self.storage(user).check(site).granted;
        let Some(domain) = name.strip_prefix("*.").filter(|_| granted.contains(&name)) else {
            return reject("The website needs no record for this name.");
        };
        // A SHA-256 digest in base64url, and nothing else.
        if value.len() != 43 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return reject("The record is not valid.");
        }
        let Some(zone) = dns::zone_of(self, user, domain).filter(|_| self.replaceable(user, site)) else {
            return reject("The website no longer needs a certificate.");
        };
        self.remove_record(user, site)?;
        let text = Text { zone, name: format!("{RECORD}.{domain}"), wanted: value.clone(), everywhere: true };
        // Remembered first, so that a crash leaves nothing behind.
        self.change_check(user, site, |c| c.record = Some((name.clone(), value.clone())))?;
        dns::set_texts(self, user, domain, &[(RECORD, &value, Some(value.clone()))])?;
        Ok(text)
    }
}

impl<S: system::System> Panel<S> {
    /// Waits without the lock until the name servers have the record.
    /// Authorities limit failures, so they are not asked before.
    pub(super) fn publish_record(&self, user: &str, site: &str, name: String, value: String) -> Result<(), Failure> {
        let (text, own, machine) = {
            let mut inner = self.lock();
            let text = inner.add_record(user, site, name, value)?;
            let machine = inner.system.machine();
            (text, dcv::own(&inner.store.state, &*machine), machine)
        };
        let mut problem = String::new();
        for _ in 0..QUESTIONS {
            match machine.ask(&Question::Texts { texts: vec![text.clone()], own: own.clone() }) {
                Ok(Answer::Texts(all)) => match all.into_iter().next() {
                    Some((_, None)) => return Ok(()),
                    Some((_, Some(why))) => problem = why,
                    None => {}
                },
                other => {
                    panelkeel_log::error!("the record {} could not be looked up: {:?}", text.name, other.err());
                    problem = "The server could not check the record in the DNS. Its log has the details.".into();
                    break;
                }
            }
        }
        reject(problem)
    }
}
