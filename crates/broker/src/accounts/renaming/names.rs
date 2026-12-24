//! Where the panel's state holds the user name and the domains of an account.
//!
//! Every place is in one table, so that a new part has one place to look at.
//! A test compares the fields of the state with it.

use super::Change;
use crate::store::{Account, State};
use serde_json::Value;
use std::collections::BTreeMap;

/// Tables with the account's name as key. `@` is the account.
const KEYS: &[&str] = &[
    "accounts",
    "tokens",
    "ssl.accounts",
    "db.hosts",
    "db.login_passwords",
    "db.elsewhere.*.hosts",
    "db.elsewhere.*.login_passwords",
    "session.tokens",
    "mail.accounts",
    "mail.accounts.@.boxes",
    "mail.accounts.@.forwarders",
    "mail.accounts.@.responders",
    "mail.accounts.@.box_filters",
    "mail.accounts.@.owners",
    "ftp.accounts",
    "domains.accounts",
    "security.two_factor.users",
    "security.two_factor.issuer",
    "security.waf.off",
    "security.blocked",
    "features.accounts",
    "web.accounts",
    "stats.forgiven",
    "stats.archives",
    "stats.uncounted",
    "stats.leech",
    "apps.accounts",
    "account_part.assigned",
    "account_part.saved",
    "personal.accounts",
    "people.accounts",
    "webdisk.accounts",
    "webdisk.own",
    "calendars.accounts",
    "ipv6.accounts",
    "integration.accounts",
    "protection.greylist.off",
    "protection.viruses.own",
    "protection.viruses.scans",
];

/// Values that are the account's name. `*` is every entry of a table or list.
const VALUES: &[&str] = &[
    "accounts.*.owner",
    "dns.zones.*.owner",
    "db.databases.*.owner",
    "db.users.*",
    "db.logins.*",
    "db.elsewhere.*.databases.*.owner",
    "db.elsewhere.*.users.*",
    "db.elsewhere.*.logins.*",
    "pg.databases.*.owner",
    "pg.users.*",
    "pg.logins.*",
    "mail.accounts.@.forwarders.*.*",
    "mail.accounts.@.defaults.*",
    "security.full_shells.*",
    "stats.over_limit.*",
    "ftp.visitors.*",
    "backup.off.*",
    "backup.jobs.*.job.user",
    "account_part.must_change.*",
    "account_part.demos.*",
    "account_part.former.*",
    "mail.accounts.@.waiting.*",
    "calendars.accounts.@.shares.*.from",
    "calendars.accounts.@.shares.*.to",
    "protection.hardening.compiler_users.*",
    // Their domains change with the zone, in `dns::rename_zones`.
    "dns.dynamic.*.account",
    "external.links.*.account",
    "external.links.*.login",
];

/// What belongs to the account and can name its domains anywhere inside.
const DOMAINS: &[&str] = &[
    "accounts.@.domain",
    "accounts.@.contact_email",
    "mail.accounts.@",
    "ftp.accounts.@",
    "domains.accounts.@",
    "web.accounts.@",
    "security.waf.off.@",
    "stats.archives.@",
    "stats.uncounted.@",
    "personal.accounts.@",
    "apps.accounts.@",
    "people.accounts.@",
    "webdisk.accounts.@",
    "calendars.accounts.@",
    "protection.greylist.off.@",
    "protection.viruses.scans.@",
    "session.tokens.@.*.member",
    "external.links.*.login",
];

/// Fields that hold a folder. A folder can have the name of a domain, and stays where it is.
const FOLDERS: &[&str] = &["dir", "docroot", "main_docroot", "folder", "path"];

/// Tables with every domain of the server, or logins on them, as key.
const DOMAIN_KEYS: &[&str] = &["mail.dkim", "mail.redirects", "security.two_factor.users"];

/// The fields of the state whose places above are complete, and those that hold neither names nor domains of
/// accounts, or keep the old ones on purpose.
#[cfg(test)]
pub(super) const KNOWN: &[&str] = &[
    // Numbers, settings of the server, and what belongs to resellers, who keep their name.
    "format",
    "version",
    "shared_ip",
    "last_uid",
    "creating",
    "renaming",
    "verify_secret",
    "packages",
    "settings",
    "server",
    "software",
    "webserver",
    "setup",
    "hooks",
    "plugins",
    "resellers",
    "account_part.enhancements",
    "account_part.enhancement_limits",
    "account_part.brands",
    "account_part.contacts",
    "account_part.news",
    "account_part.notices",
    "account_part.free_uids",
    // `Inner::adopt` changes these: what the logs say about a name from before is not this account's business.
    "account_part.named",
    "mail.domains_since",
    "features.lists",
    "db.settings",
    // About the database servers, not about accounts.
    "db.common_hosts",
    "db.profiles",
    "db.active",
    "db.away_from",
    "db.last_change",
    "db.last_upgrade",
    "mail.default_dmarc",
    // Settings of the server, and domains elsewhere.
    "apps.web",
    "ipv6.ranges",
    "nodes.links",
    "nodes.members",
    // An account with its mail on another server keeps its names, and so does one of another server here.
    "nodes.away",
    "nodes.gone",
    "nodes.kept",
    "profile",
    "ipv6.bound",
    "mailserver.options",
    "mailserver.relay_password",
    "mailserver.countries",
    "mailserver.domains",
    "mailserver.spam",
    "protection.greylist",
    "protection.viruses.mail",
    "protection.viruses.areas",
    "protection.hardening",
    "ssl.options",
    // A list on the old domain stops the change.
    "mail.lists_left",
    "session.root_password",
    "external.providers",
    // Of resellers.
    "integration.applications",
    "web.default",
    "web.pool",
    "web.index",
    "apps.last",
    "security.guard",
    "security.strength",
    "security.two_factor.off",
    "security.waf.settings",
    "security.waf.inactive",
    "security.waf.providers",
    "security.waf.vendor_off",
    "security.waf.used",
    "security.waf.waiting",
    // `dns::rename_zones` changes these, because a zone is published before it is saved.
    "dns.nameservers",
    "dns.templates",
    "dns.keys_made",
    "dns.partners",
    "dns.copies",
    "dns.catalog_serial",
    // Archives keep the name that the account had when they were made. No job runs during the change.
    "backup.settings",
    "backup.destinations",
    "backup.transfers",
    "backup.sent",
    "backup.good",
    "backup.last_run",
    "backup.loading",
    "backup.restoring",
    "backup.moves",
    "backup.conversions",
];

#[cfg(test)]
pub(super) fn places() -> impl Iterator<Item = &'static str> {
    KEYS.iter().chain(VALUES).chain(DOMAINS).chain(DOMAIN_KEYS).chain(KNOWN).copied()
}

fn at(v: &mut Value, path: &str, user: &str, change: &mut impl FnMut(&mut Value)) {
    let Some((first, rest)) = path.split_once('.').or((!path.is_empty()).then_some((path, ""))) else {
        return change(v);
    };
    match (first, v) {
        ("*", Value::Array(all)) => all.iter_mut().for_each(|v| at(v, rest, user, change)),
        ("*", Value::Object(all)) => all.values_mut().for_each(|v| at(v, rest, user, change)),
        (key, Value::Object(all)) => {
            if let Some(v) = all.get_mut(if key == "@" { user } else { key }) {
                at(v, rest, user, change);
            }
        }
        _ => {}
    }
}

fn change_keys(v: &mut Value, new: impl Fn(&str) -> Option<String>) {
    if let Value::Object(all) = v {
        *all = std::mem::take(all).into_iter().map(|(k, v)| (new(&k).unwrap_or(k), v)).collect();
    }
}

/// The new form of a domain, an address, or an address of a web page. Nothing if it has none of the domains.
fn domain(text: &str, domains: &BTreeMap<String, String>) -> Option<String> {
    if let Some(new) = domains.get(text) {
        return Some(new.clone());
    }
    if let Some((local, name)) = text.rsplit_once('@') {
        return domains.get(name).map(|new| format!("{local}@{new}"));
    }
    let start = ["http://", "https://"].into_iter().find(|s| text.starts_with(s))?;
    let rest = &text[start.len()..];
    let (host, path) = rest.split_at(rest.find(['/', ':', '?', '#']).unwrap_or(rest.len()));
    let (www, name) = host.strip_prefix("www.").map_or(("", host), |name| ("www.", name));
    domains.get(name).map(|new| format!("{start}{www}{new}{path}"))
}

/// A folder for mail has the name of the domain.
fn mail_folder(text: &str, domains: &BTreeMap<String, String>) -> Option<String> {
    let (before, rest) = text.split_once("mail/").filter(|(b, _)| b.is_empty() || b.ends_with('/'))?;
    let (name, rest) = rest.split_once('/')?;
    domains.get(name).map(|new| format!("{before}mail/{new}/{rest}"))
}

fn change_domains(v: &mut Value, domains: &BTreeMap<String, String>) {
    match v {
        Value::String(s) => {
            if let Some(new) = domain(s, domains).or_else(|| mail_folder(s, domains)) {
                *s = new;
            }
        }
        Value::Array(all) => all.iter_mut().for_each(|v| change_domains(v, domains)),
        Value::Object(all) => {
            for (_, v) in all.iter_mut().filter(|(k, v)| !v.is_string() || !FOLDERS.contains(&k.as_str())) {
                change_domains(v, domains);
            }
            change_keys(v, |k| domain(k, domains));
        }
        _ => {}
    }
}

/// Everything that the panel keeps, with the new names.
pub(super) fn renamed(state: &State, c: &Change) -> serde_json::Result<State> {
    let (from, to) = (&c.from.user, &c.to.user);
    let journal = state.renaming.clone();
    let state = crate::accounts::moving::relocate(state, from, &c.from.home, &c.to.home)?;
    let mut all = serde_json::to_value(state)?;
    for path in KEYS {
        at(&mut all, path, to, &mut |v| change_keys(v, |k| (k == from).then(|| to.clone())));
    }
    for path in VALUES {
        at(&mut all, path, to, &mut |v| {
            if v.as_str() == Some(from) {
                *v = Value::String(to.clone());
            }
        });
    }
    for path in DOMAINS {
        at(&mut all, path, to, &mut |v| change_domains(v, &c.domains));
    }
    for path in DOMAIN_KEYS {
        at(&mut all, path, to, &mut |v| change_keys(v, |k| domain(k, &c.domains)));
    }
    let mut state: State = serde_json::from_value(all)?;
    // It has both sides, and must keep them.
    state.renaming = journal;
    state.ssl.rename_websites(to, &c.domains);
    debug_assert!(state.accounts.get(to).is_some_and(|a: &Account| a.home == c.to.home));
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_domains_change() {
        let map = BTreeMap::from([("bob.example".to_owned(), "new.example".to_owned())]);
        let new = |t: &str| domain(t, &map).or_else(|| mail_folder(t, &map)).unwrap_or_else(|| t.to_owned());
        for (old, wanted) in [
            ("bob.example", "new.example"),
            ("info@bob.example", "info@new.example"),
            ("https://bob.example", "https://new.example"),
            ("http://www.bob.example:8080/a?b", "http://www.new.example:8080/a?b"),
            ("mail/bob.example/info/.Work", "mail/new.example/info/.Work"),
            ("$home/mail/bob.example/info", "$home/mail/new.example/info"),
        ] {
            assert_eq!(new(old), wanted);
        }
        for same in
            ["bob.example.com", "x@notbob.example", "https://a.bob.example/", "text bob.example", "xmail/bob.example/a"]
        {
            assert_eq!(new(same), same);
        }
    }
}
