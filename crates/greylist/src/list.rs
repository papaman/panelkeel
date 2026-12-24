//! The triplets: mail server, sender and recipient.

use ipnet::IpNet;
use panelkeel_proto::greylist::{Entries, Entry, Settings};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// About 60 MB of memory. A flood of new ones must not fill the server.
const MOST: usize = 200_000;
const LONGEST_ADDRESS: usize = 320;

pub fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

#[derive(Default)]
pub struct List {
    pub settings: Settings,
    all: HashMap<(IpNet, String, String), Entry>,
    last_id: u64,
    changed: bool,
    full: bool,
}

/// Large senders try again from a neighbour of the first server, so
/// neighbours count as one. Undocumented.
fn neighbours(ip: IpAddr) -> IpNet {
    let length = if ip.is_ipv4() { 24 } else { 64 };
    IpNet::new(ip, length).map_or(ip.into(), |n| n.trunc())
}

/// Who came back in time stays known until the entry expires. Who did not is new again.
fn alive(e: &Entry, now: i64) -> bool {
    now < e.expires && (e.accepted > 0 || now <= e.retry_until)
}

impl List {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = match fs::read(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            text => text?,
        };
        let entries: Vec<Entry> = serde_json::from_slice(&text)?;
        let last_id = entries.iter().map(|e| e.id).max().unwrap_or(0);
        let key = |e: &Entry| Some((neighbours(e.ip.parse().ok()?), e.from.clone(), e.to.clone()));
        let all = entries.into_iter().filter_map(|e| Some((key(&e)?, e))).collect();
        Ok(Self { all, last_id, ..Self::default() })
    }

    /// The answer for a server that never waits or has written before, if this is one.
    pub fn known(&mut self, ip: IpAddr, from: &str, to: &str, now: i64) -> Option<bool> {
        let key = (neighbours(ip.to_canonical()), from.to_lowercase(), to.to_lowercase());
        let trusted = ip.to_canonical().is_loopback() || self.trusts(ip);
        (trusted || self.all.get(&key).is_some_and(|e| alive(e, now))).then(|| self.check(ip, from, to, now))
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.settings.trusted.iter().any(|n| n.contains(&ip.to_canonical()))
    }

    /// Whether the mail may come in now.
    pub fn check(&mut self, ip: IpAddr, from: &str, to: &str, now: i64) -> bool {
        let ip = ip.to_canonical();
        if ip.is_loopback() || self.trusts(ip) {
            return true;
        }
        if from.len() > LONGEST_ADDRESS || to.len() > LONGEST_ADDRESS {
            return true;
        }
        let times = &self.settings.times;
        let minutes = |n: u32| i64::from(n) * 60;
        let (initial, must_try, remember) =
            (minutes(times.initial), minutes(times.must_try.max(times.initial)), minutes(times.remember));
        let key = (neighbours(ip), from.to_lowercase(), to.to_lowercase());
        let known = self.all.get_mut(&key).filter(|e| alive(e, now));
        if let Some(entry) = known {
            self.changed = true;
            if now < entry.blocked_until {
                entry.deferred += 1;
                return false;
            }
            entry.accepted += 1;
            // Undocumented: the time begins again with each message, so that regular senders never wait.
            entry.expires = now + remember;
            return true;
        }
        if self.all.len() >= MOST && !self.all.contains_key(&key) {
            self.purge(now);
            if self.all.len() >= MOST {
                if !std::mem::replace(&mut self.full, true) {
                    panelkeel_log::warn!("the list of mail servers is full, so new ones do not have to wait");
                }
                return true;
            }
        }
        self.full = false;
        self.changed = true;
        self.last_id += 1;
        let entry = Entry {
            id: self.last_id,
            ip: ip.to_string(),
            from: key.1.clone(),
            to: key.2.clone(),
            created: now,
            blocked_until: now + initial,
            retry_until: now + must_try,
            expires: now + remember.max(must_try),
            deferred: 1,
            accepted: 0,
        };
        self.all.insert(key, entry);
        false
    }

    pub fn purge(&mut self, now: i64) {
        let before = self.all.len();
        self.all.retain(|_, e| alive(e, now));
        self.changed |= self.all.len() != before;
    }

    pub fn entries(&self, most: usize) -> Entries {
        let mut entries: Vec<&Entry> = self.all.values().collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.id));
        Entries { total: entries.len(), entries: entries.into_iter().take(most).cloned().collect() }
    }

    /// The text to save, if anything is new.
    pub fn changed(&mut self) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.changed) {
            return None;
        }
        let all: Vec<&Entry> = self.all.values().collect();
        serde_json::to_vec(&all).inspect_err(|e| panelkeel_log::error!("the list has no text form: {e}")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 1_000_000;

    fn check(list: &mut List, ip: &str, minute: i64) -> bool {
        list.check(ip.parse().unwrap(), "Ann@out.example", "bob@here.example", START + minute * 60)
    }

    #[test]
    fn who_comes_back_in_time_is_known() {
        let mut list = List::default();
        assert!(!check(&mut list, "192.0.2.1", 0));
        assert!(!check(&mut list, "192.0.2.1", 4), "too early");
        assert!(check(&mut list, "192.0.2.77", 5), "a neighbour counts as the same");
        assert!(check(&mut list, "192.0.2.1", 5 + 4319), "remembered for three days from the last message");
        assert!(!check(&mut list, "192.0.2.1", 5 + 4319 + 4320), "then new again");
        assert!(!check(&mut list, "192.0.3.1", 10), "somebody else");
        let one = &list.entries(10).entries;
        assert_eq!((one.len(), one[0].to.as_str(), one[0].from.as_str()), (2, "bob@here.example", "ann@out.example"));
    }

    #[test]
    fn who_comes_back_too_late_is_new() {
        let mut list = List::default();
        assert!(!check(&mut list, "192.0.2.1", 0));
        assert!(!check(&mut list, "192.0.2.1", 241));
        assert_eq!(list.entries(9).entries[0].created, START + 241 * 60);
        list.purge(START + (241 + 239) * 60);
        assert_eq!(list.entries(9).total, 1);
        list.purge(START + (241 + 241) * 60);
        assert_eq!(list.entries(9).total, 0);
    }

    #[test]
    fn trusted_servers_do_not_wait() {
        let mut list = List::default();
        list.settings.trusted = vec!["198.51.100.0/24".parse().unwrap(), "2001:db8::/32".parse().unwrap()];
        for ip in ["198.51.100.9", "::ffff:198.51.100.9", "2001:db8::1", "127.0.0.1"] {
            assert!(check(&mut list, ip, 0), "{ip}");
        }
        assert_eq!(list.entries(9).total, 0);
    }

    #[test]
    fn the_list_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entries.json");
        assert!(List::load(&path).unwrap().changed().is_none());
        let mut list = List::default();
        check(&mut list, "192.0.2.1", 0);
        fs::write(&path, list.changed().unwrap()).unwrap();
        assert!(list.changed().is_none());
        let mut again = List::load(&path).unwrap();
        assert!(check(&mut again, "192.0.2.1", 6));
        assert!(!check(&mut again, "203.0.113.1", 6));
        assert_eq!(again.entries(9).entries[0].id, 2);
    }
}
