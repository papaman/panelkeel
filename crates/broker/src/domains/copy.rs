//! The domains of one account, for its backups.

use super::{Alias, Subdomain, all, bare, own};
use crate::backup::{Move, Notes};
use crate::session::How;
use crate::{Caller, Inner, internal, system};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::domains::{Op, Redirect};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MODULE: &str = "Domains";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    main_docroot: String,
    subdomains: BTreeMap<String, Subdomain>,
    aliases: BTreeMap<String, Alias>,
    redirects: Vec<Redirect>,
}

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let d = own(p, user).into_owned();
    Copy { main_docroot: d.main_docroot, subdomains: d.subdomains, aliases: d.aliases, redirects: d.redirects }
}

/// Every domain goes through the rules for new ones, so an archive cannot take one from another account.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, caller: &Caller, to: &Move, copy: Copy, notes: &mut Notes) {
    let account = &to.user;
    if !copy.main_docroot.is_empty() && copy.main_docroot != "public_html" {
        // Only an administrator can move it, and the folder comes with the home directory.
        let op = Op::SetMainDocroot { account: account.clone(), docroot: copy.main_docroot };
        notes.failure(MODULE, "The main document root", super::run(p, &Caller::root(How::Local), op));
    }
    let mut pending: Vec<Op> = Vec::new();
    for (domain, a) in &copy.aliases {
        pending.push(Op::AddAlias { account: account.clone(), domain: domain.clone(), on: a.on.clone() });
    }
    if to.options.subdomains {
        for (name, s) in &copy.subdomains {
            pending.push(Op::AddSubdomain {
                account: Some(account.clone()),
                name: name.clone(),
                parent: Some(s.parent.clone()),
                docroot: Some(s.docroot.clone()),
                canonical: s.canonical,
            });
        }
    } else if !copy.subdomains.is_empty() {
        notes.add(MODULE, Outcome::Skipped, "Subdomains are left out, as asked. So are the addon domains on them.");
        pending.retain(|op| !matches!(op, Op::AddAlias { on: Some(_), .. }));
    }
    // A subdomain of an addon domain needs that one first, which needs its own subdomain.
    loop {
        let before = pending.len();
        for op in std::mem::take(&mut pending) {
            let (name, needs) = match &op {
                Op::AddAlias { domain, on, .. } => (domain.clone(), on.clone()),
                Op::AddSubdomain { name, parent, .. } => (name.clone(), parent.clone()),
                _ => continue,
            };
            let mine = all(p).any(|(u, n)| u == account && bare(n) == bare(&name));
            let ready = needs.as_ref().is_none_or(|n| all(p).any(|(u, d)| u == account && d == n));
            if mine {
                existing(p, caller, op, &name, notes);
            } else if ready {
                if let Some(panelkeel_proto::domains::Reply::Changed(c)) =
                    notes.failure(MODULE, &name, super::run(p, caller, op))
                {
                    notes.add(MODULE, Outcome::Restored, format!("{name} was added."));
                    c.notes.into_iter().for_each(|n| notes.add(MODULE, Outcome::Altered, format!("{name}: {n}")));
                }
            } else {
                pending.push(op);
            }
        }
        if pending.len() == before || pending.is_empty() {
            break;
        }
    }
    for op in pending {
        if let Op::AddAlias { domain: name, .. } | Op::AddSubdomain { name, .. } = op {
            notes.add(MODULE, Outcome::Failed, format!("{name} needs another domain that is missing."));
        }
    }
    for redirect in copy.redirects {
        let there = own(p, account).redirects.contains(&redirect);
        if !there {
            let name = format!("The redirect of {}{}", redirect.domain, redirect.path);
            notes.failure(
                "Redirects",
                &name,
                super::run(p, caller, Op::AddRedirect { account: account.clone(), redirect }),
            );
        }
    }
}

/// A domain that the account has already keeps its place, and gets its document root back.
fn existing<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op, name: &str, notes: &mut Notes) {
    let Op::AddSubdomain { account: Some(account), docroot: Some(docroot), .. } = op else { return };
    let now = own(p, &account).subdomains.get(name).map(|s| s.docroot.clone());
    if now.is_some_and(|d| d != docroot) {
        let op = Op::SetDocroot { account, domain: name.into(), docroot };
        notes.failure(MODULE, &format!("The document root of {name}"), super::run(p, caller, op));
    }
}

/// After files were put back: the web server must be able to read them again.
pub(crate) fn publish<S: system::System>(p: &mut Inner<S>, user: &str) -> Result<(), panelkeel_proto::Failure> {
    let suspended = p.account(user)?.suspension.is_some();
    let site = p.site(user, suspended)?;
    p.system.publish_site(&site).map(|_| ()).map_err(internal("update the website"))
}

/// An addon domain with its own website.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Addon {
    pub domain: String,
    pub account: String,
    /// The subdomain that carries the website.
    pub carrier: String,
    /// Relative to the home directory.
    pub docroot: String,
    pub subdomains: Vec<String>,
    canonical: bool,
    redirects: Vec<Redirect>,
}

pub(crate) fn addons<S: system::System>(p: &Inner<S>) -> Vec<Addon> {
    let mut out = vec![];
    for (account, d) in &p.store.state.domains.accounts {
        for (domain, alias) in &d.aliases {
            let Some((carrier, s)) = alias.on.as_ref().and_then(|c| d.subdomains.get_key_value(c)) else { continue };
            let below = d.subdomains.iter().filter(|(_, s)| s.parent == *domain).map(|(n, _)| n.clone());
            out.push(Addon {
                domain: domain.clone(),
                account: account.clone(),
                carrier: carrier.clone(),
                docroot: s.docroot.clone(),
                subdomains: below.collect(),
                canonical: s.canonical,
                redirects: d.redirects.iter().filter(|r| r.domain == *domain).cloned().collect(),
            });
        }
    }
    out
}

/// Removes the domain, and its subdomain if no other domain uses that. Returns what the owner should know.
pub(crate) fn take_out<S: system::System>(
    p: &mut Inner<S>,
    a: &Addon,
) -> Result<Vec<String>, panelkeel_proto::Failure> {
    let op = Op::Remove {
        account: Some(a.account.clone()),
        domain: a.domain.clone(),
        kind: Some(panelkeel_proto::domains::Kind::Addon),
        subdomain: Some(a.carrier.clone()),
    };
    match super::run(p, &Caller::root(How::Local), op)? {
        panelkeel_proto::domains::Reply::Changed(c) => Ok(c.notes),
        _ => Ok(vec![]),
    }
}

pub(crate) fn put_back<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    a: &Addon,
) -> Result<(), panelkeel_proto::Failure> {
    let account = a.account.clone();
    if !addons(p).iter().any(|b| b.domain == a.domain && b.account == a.account) {
        let (domain, subdomain, docroot) = (a.domain.clone(), a.carrier.clone(), Some(a.docroot.clone()));
        super::run(p, caller, Op::AddAddon { account: account.clone(), domain, subdomain, docroot })?;
    }
    p.save(|s| {
        let d = s.domains.accounts.entry(account).or_default();
        d.redirects.extend(a.redirects.iter().filter(|r| !d.redirects.contains(r)).cloned().collect::<Vec<_>>());
        if let Some(s) = d.subdomains.get_mut(&a.carrier) {
            s.canonical = a.canonical;
        }
    })?;
    publish(p, &a.account)
}

/// The redirects of an addon domain, for the account that has it now.
pub(crate) fn redirects<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    a: &Addon,
    account: &str,
    notes: &mut Notes,
) {
    let copy = Copy { redirects: a.redirects.clone(), ..Copy::default() };
    import(p, caller, &Move { user: account.into(), ..Move::default() }, copy, notes);
}

#[cfg(test)]
impl Addon {
    pub(crate) fn for_test(domain: &str, account: &str, carrier: &str, docroot: &str) -> Self {
        let (domain, account, carrier, docroot) = (domain.into(), account.into(), carrier.into(), docroot.into());
        Self { domain, account, carrier, docroot, subdomains: vec![], canonical: false, redirects: vec![] }
    }
}
