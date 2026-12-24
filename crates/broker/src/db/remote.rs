//! Access to an account's databases from other computers.

use super::{Fault, State, failed};
use crate::{Inner, Panel, internal, reject, system, validate};
use panelkeel_proto::{Failure, db::Reply};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Each host is one more entry on the server for every database user.
const MOST_HOSTS: usize = 50;

/// The forms that the documentation lists: an address, a pattern with `%`, a
/// range such as 192.168.0.0/16, and a host name. Returns it as it is stored.
fn host(text: &str) -> Result<String, Failure> {
    let text = text.trim().to_ascii_lowercase();
    let bad = || reject(format!("“{}” is not a host name, an address or a range of addresses.", text.escape_debug()));
    if text.len() > 253 {
        return bad();
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        if ip.to_canonical().is_loopback() || ip.is_unspecified() {
            return reject("Programs on this server can connect already.");
        }
        return Ok(ip.to_canonical().to_string());
    }
    if let Some((_, size)) = text.split_once('/') {
        let Ok(net) = text.parse::<ipnet::Ipv4Net>() else { return bad() };
        // The leading zero of “/08” would be read, but not written again.
        if net.trunc() != net || size.starts_with('0') {
            return reject("The range must begin with its first address, for example 192.168.0.0/16.");
        }
        return Ok(net.to_string());
    }
    if text.contains('%') {
        // An underscore would be a wildcard too, so it is not among these.
        let allowed = |c: u8| c.is_ascii_alphanumeric() || b".-:%".contains(&c);
        return if text.bytes().all(allowed) && !text.contains("%%") { Ok(text) } else { bad() };
    }
    if text == "localhost" {
        return reject("Programs on this server can connect already.");
    }
    validate::domain(&text).map_err(Failure::Rejected)
}

/// The same host as the server writes it: ranges have a mask there.
fn on_server(host: &str) -> String {
    let net = host.parse::<ipnet::Ipv4Net>();
    net.map_or_else(|_| host.to_owned(), |n| format!("{}/{}", n.network(), n.netmask()))
}

impl State {
    pub(super) fn server_hosts(&self, account: &str) -> Vec<String> {
        let own = self.hosts.get(account).into_iter().flat_map(|h| h.keys());
        self.with_common(own.map(|h| on_server(h)))
    }

    /// Adds the hosts for all accounts. This machine has an entry of its own on another server.
    fn with_common(&self, own: impl Iterator<Item = String>) -> Vec<String> {
        let all: BTreeSet<String> = own.chain(self.common_hosts.iter().map(|h| on_server(h))).collect();
        all.into_iter().filter(|h| self.seen_as() != Some(h)).collect()
    }
}

impl<S: system::System> Inner<S> {
    pub(super) fn add_host(&mut self, account: &str, text: &str) -> Result<Reply, Failure> {
        let host = host(text)?;
        if self.db().seen_as() == Some(&host) {
            return reject("Programs on this server can connect already.");
        }
        let mine = self.db().hosts.get(account);
        if mine.is_some_and(|h| h.contains_key(&host)) {
            return reject("This host is on the list already.");
        }
        if mine.is_some_and(|h| h.len() >= MOST_HOSTS) {
            return reject(format!("An account can have up to {MOST_HOSTS} hosts."));
        }
        let open = self.system.db_open_to_network().map_err(failed("ask the database server"))?;
        let before = self.db().server_hosts(account);
        let after = self.db().with_common(before.iter().cloned().chain([on_server(&host)]));
        self.change_hosts(account, before, after, |hosts| {
            hosts.insert(host, String::new());
        })?;
        Ok(Reply::HostAdded { open })
    }

    pub(super) fn remove_host(&mut self, account: &str, text: &str) -> Result<Reply, Failure> {
        let host = self.known_host(account, text)?;
        let gone = on_server(&host);
        let databases: Vec<&str> = self.db().databases_of(account).map(|(n, _)| n.as_str()).collect();
        let broken = self.system.db_code_from(&databases, &gone).map_err(failed("look for code of this host"))?;
        let before = self.db().server_hosts(account);
        let after = self.db().with_common(before.iter().filter(|h| **h != gone).cloned());
        // It can still be one of the hosts for all accounts.
        let broken = if after.contains(&gone) { 0 } else { broken };
        self.change_hosts(account, before, after, |hosts| {
            hosts.remove(&host);
        })?;
        Ok(Reply::HostRemoved { broken })
    }

    pub(super) fn set_host_note(&mut self, account: &str, text: &str, note: String) -> Result<Reply, Failure> {
        // Documented: up to 255 characters. Not only ASCII, because nothing here needs that.
        validate::line("note", &note, 255).map_err(Failure::Rejected)?;
        let host = self.known_host(account, text)?;
        self.save_db(|s| {
            s.hosts.entry(account.into()).or_default().insert(host, note);
        })
        .map_err(internal("save the note"))?;
        Ok(Reply::Done)
    }

    fn known_host(&self, account: &str, text: &str) -> Result<String, Failure> {
        let host = host(text)?;
        let known = self.db().hosts.get(account).is_some_and(|h| h.contains_key(&host));
        if known { Ok(host) } else { reject("This host is not on the account's list.") }
    }

    fn change_hosts(
        &mut self,
        account: &str,
        before: Vec<String>,
        after: Vec<String>,
        change: impl FnOnce(&mut std::collections::BTreeMap<String, String>),
    ) -> Result<(), Failure> {
        let users: Vec<String> = self.db().users_of(account).cloned().collect();
        let users: Vec<&str> = users.iter().map(String::as_str).collect();
        let done = self.system.db_user_hosts(&users, &after).and_then(|()| {
            Ok(self.save_db(|s| {
                let hosts = s.hosts.entry(account.into()).or_default();
                change(hosts);
                if hosts.is_empty() {
                    s.hosts.remove(account);
                }
            })?)
        });
        if let Err(e) = done {
            super::undo("the change of hosts", self.system.db_user_hosts(&users, &before));
            return Err(failed("change the hosts")(e));
        }
        Ok(())
    }
}

impl<S: system::System> Panel<S> {
    /// One account after the other, so that the panel goes on working meanwhile.
    pub(super) fn set_common_hosts(&self, texts: &[String]) -> Result<Reply, Failure> {
        let hosts = texts.iter().map(|t| host(t)).collect::<Result<BTreeSet<String>, _>>()?;
        if hosts.len() > MOST_HOSTS {
            return reject(format!("There can be up to {MOST_HOSTS} hosts for all accounts."));
        }
        let accounts: Vec<String> = {
            let mut p = self.lock();
            // First the record: new users have the hosts from now on, and an interrupted change can be repeated.
            p.save_db(|s| s.common_hosts = hosts).map_err(internal("save the hosts"))?;
            p.store.state.accounts.keys().cloned().collect()
        };
        let mut failed = Vec::new();
        for account in accounts {
            let done = self.lock().at_all_servers(&account, |p| {
                let users: Vec<String> = p.db().users_of(&account).cloned().collect();
                let users: Vec<&str> = users.iter().map(String::as_str).collect();
                let hosts = p.db().server_hosts(&account);
                if users.is_empty() { Ok(()) } else { p.system.db_user_hosts(&users, &hosts).map_err(Fault::into_io) }
            });
            if let Err(e) = done {
                panelkeel_log::error!("the hosts for all accounts could not be set for {account}: {e}");
                failed.push(account);
            }
        }
        if failed.is_empty() {
            return Ok(Reply::Done);
        }
        let some = failed.iter().take(20).map(String::as_str).collect::<Vec<_>>().join(", ");
        reject(format!(
            "The list was saved, but not used yet for {} accounts: {some}. Save it again to repeat this. \
             The panel's log has the reasons.",
            failed.len()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_have_one_of_the_documented_forms() {
        for (given, kept, server) in [
            ("192.0.2.6", "192.0.2.6", "192.0.2.6"),
            (" 192.168.%.% ", "192.168.%.%", "192.168.%.%"),
            ("192.68.0%", "192.68.0%", "192.68.0%"),
            ("192.168.0.0/16", "192.168.0.0/16", "192.168.0.0/255.255.0.0"),
            ("2001:DB8::1", "2001:db8::1", "2001:db8::1"),
            ("::ffff:192.0.2.6", "192.0.2.6", "192.0.2.6"),
            ("Shop.Example.com", "shop.example.com", "shop.example.com"),
            ("%.example.com", "%.example.com", "%.example.com"),
        ] {
            let read = host(given).unwrap();
            assert_eq!((read.as_str(), on_server(&read).as_str()), (kept, server));
        }
        let bad = [
            "",
            "localhost",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "a_b.example",
            "1.2.3.4/33",
            "10.1.2.3/8",
            "10.0.0.0/08",
            "x'; DROP USER a; --",
            "a b",
            "x\\",
            "'%'",
            "%%",
            "2001:db8::/32",
            "%_",
            "host",
            "a.example\n.b",
        ];
        for text in bad {
            assert!(host(text).is_err(), "{text:?}");
        }
    }
}
