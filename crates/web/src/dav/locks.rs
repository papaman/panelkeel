//! Locks of the web disk, and the conditions that clients send with them (RFC 4918).
//!
//! They are in memory only: a restart forgets them, and clients ask for new
//! ones. They hold off other clients of the same login. Whoever uses another
//! login, FTP or the file manager does not see them.

use super::xml::escape;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Clients renew theirs. One that crashed holds nobody off for longer.
pub const LONGEST: u64 = 3600;
const MOST_LOCKS: usize = 1000;

#[derive(Debug, Clone)]
pub struct Lock {
    pub token: String,
    /// Without slashes around it. Empty for the whole disk.
    pub path: String,
    /// Also for what is in the folder.
    pub deep: bool,
    pub shared: bool,
    /// XML that the client wants back.
    pub owner: String,
    pub until: Instant,
}

impl Lock {
    fn covers(&self, path: &str) -> bool {
        self.path == path || self.deep && is_below(path, &self.path)
    }

    pub fn xml(&self, address: &str) -> String {
        let scope = if self.shared { "shared" } else { "exclusive" };
        let depth = if self.deep { "infinity" } else { "0" };
        let left = self.until.saturating_duration_since(Instant::now()).as_secs();
        format!(
            "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:{scope}/></D:lockscope>\
             <D:depth>{depth}</D:depth><D:owner>{}</D:owner><D:timeout>Second-{left}</D:timeout>\
             <D:locktoken><D:href>{}</D:href></D:locktoken><D:lockroot><D:href>{}</D:href></D:lockroot></D:activelock>",
            self.owner,
            self.token,
            escape(address)
        )
    }
}

fn is_below(path: &str, folder: &str) -> bool {
    folder.is_empty() && !path.is_empty() || path.strip_prefix(folder).is_some_and(|r| r.starts_with('/'))
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

#[derive(Default)]
pub struct Locks(Mutex<HashMap<String, Vec<Lock>>>);

/// What a request is about to change.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub path: &'a str,
    /// Also everything in it.
    pub deep: bool,
    /// Something comes or goes, so the folder around it changes too.
    pub member: bool,
}

impl Locks {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Vec<Lock>>> {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        all.retain(|_, locks| {
            locks.retain(|l| l.until > now);
            !locks.is_empty()
        });
        all
    }

    pub fn on(&self, login: &str, path: &str) -> Vec<Lock> {
        self.all().get(login).into_iter().flatten().filter(|l| l.covers(path)).cloned().collect()
    }

    /// Whether the client may make the change: it must name every lock that is in the way.
    pub fn allow(&self, login: &str, change: Change<'_>, tokens: &HashSet<String>) -> bool {
        let all = self.all();
        let in_the_way = |l: &&Lock| {
            l.covers(change.path)
                || change.deep && is_below(&l.path, change.path)
                || change.member && l.covers(parent(change.path))
        };
        let locks: Vec<_> = all.get(login).into_iter().flatten().filter(in_the_way).collect();
        let named = |l: &&&Lock| tokens.contains(&l.token);
        let (shared, exclusive): (Vec<_>, Vec<_>) = locks.iter().partition(|l| l.shared);
        exclusive.iter().all(|l| named(&l)) && (shared.is_empty() || shared.iter().any(|l| named(&l)))
    }

    /// Nothing if another lock is in the way, or if there are too many.
    pub fn add(&self, login: &str, lock: Lock) -> bool {
        let mut all = self.all();
        let mine = all.entry(login.to_owned()).or_default();
        let meets = |l: &Lock| l.covers(&lock.path) || lock.deep && is_below(&l.path, &lock.path);
        if mine.len() >= MOST_LOCKS || mine.iter().any(|l| meets(l) && !(l.shared && lock.shared)) {
            return false;
        }
        mine.push(lock);
        true
    }

    pub fn renew(&self, login: &str, path: &str, tokens: &HashSet<String>, time: Duration) -> Option<Lock> {
        let mut all = self.all();
        let lock = all.get_mut(login)?.iter_mut().find(|l| l.covers(path) && tokens.contains(&l.token))?;
        lock.until = Instant::now() + time;
        Some(lock.clone())
    }

    pub fn remove(&self, login: &str, path: &str, token: &str) -> bool {
        let mut all = self.all();
        let Some(mine) = all.get_mut(login) else { return false };
        let before = mine.len();
        mine.retain(|l| !(l.token == token && l.covers(path)));
        mine.len() < before
    }

    /// Something is gone, and its locks with it.
    pub fn gone(&self, login: &str, path: &str) {
        if let Some(mine) = self.all().get_mut(login) {
            mine.retain(|l| l.path != path && !is_below(&l.path, path));
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Condition {
    Token(String),
    Version(String),
}

/// One list of the `If` header: what it is about, and its conditions with whether each must be true.
#[derive(Debug, PartialEq)]
pub struct List {
    /// An address, or nothing for that of the request.
    pub about: Option<String>,
    pub all: Vec<(bool, Condition)>,
}

/// Nothing if it cannot be read.
pub fn conditions(text: &str) -> Option<Vec<List>> {
    let mut lists = vec![];
    let mut about = None;
    let mut rest = text.trim();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('<') {
            let (address, r) = r.split_once('>')?;
            about = Some(address.to_owned());
            rest = r.trim_start();
            continue;
        }
        rest = rest.strip_prefix('(')?.trim_start();
        let mut all = vec![];
        while !rest.starts_with(')') {
            let wanted = match rest.get(..3) {
                Some(not) if not.eq_ignore_ascii_case("not") => {
                    rest = rest[3..].trim_start();
                    false
                }
                _ => true,
            };
            let (condition, r) = if let Some(r) = rest.strip_prefix('<') {
                let (token, r) = r.split_once('>')?;
                (Condition::Token(token.to_owned()), r)
            } else {
                let (version, r) = rest.strip_prefix('[')?.split_once(']')?;
                (Condition::Version(version.to_owned()), r)
            };
            all.push((wanted, condition));
            rest = r.trim_start();
        }
        if all.is_empty() {
            return None;
        }
        lists.push(List { about: about.clone(), all });
        rest = rest[1..].trim_start();
    }
    Some(lists).filter(|l| !l.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(token: &str, path: &str, deep: bool, shared: bool) -> Lock {
        let until = Instant::now() + Duration::from_secs(60);
        Lock { token: token.into(), path: path.into(), deep, shared, owner: String::new(), until }
    }

    #[test]
    fn a_lock_holds_off_who_does_not_name_it() {
        let locks = Locks::default();
        assert!(locks.add("a", lock("1", "x", true, false)));
        assert!(!locks.add("a", lock("2", "x/y", false, false)), "below a deep one");
        assert!(!locks.add("a", lock("2", "", true, false)), "around one");
        assert!(locks.add("a", lock("2", "", false, false)));
        assert!(locks.add("b", lock("3", "x", false, false)), "another login");
        let tokens = |t: &[&str]| t.iter().map(|t| (*t).to_owned()).collect::<HashSet<_>>();
        let change = |path, deep, member| Change { path, deep, member };
        assert!(!locks.allow("a", change("x/y", false, false), &tokens(&[])));
        assert!(locks.allow("a", change("x/y", false, true), &tokens(&["1"])));
        assert!(locks.allow("a", change("xy", false, false), &tokens(&[])));
        assert!(!locks.allow("a", change("xy", false, true), &tokens(&["1"])), "a new thing in a locked folder");
        assert!(locks.allow("a", change("xy", false, true), &tokens(&["2"])));
        assert!(!locks.remove("a", "z", "1") && locks.remove("a", "x/y", "1"));
        assert!(locks.allow("a", change("x/y", false, false), &tokens(&[])));
        locks.gone("a", "");
        assert!(locks.on("a", "").is_empty() && locks.on("b", "x").len() == 1);
        assert!(locks.add("a", lock("4", "s", true, true)) && locks.add("a", lock("5", "s", true, true)));
        assert!(locks.allow("a", change("s", true, false), &tokens(&["5"])));
        assert!(!locks.add("a", lock("6", "s/t", true, false)));
    }

    #[test]
    fn conditions_are_read() {
        let all = conditions("<http://a/b> (<t:1> [\"v\"]) (Not <DAV:no-lock>)").unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].all[1], (true, Condition::Version("\"v\"".into())));
        assert_eq!((all[1].about.as_deref(), all[1].all[0].0), (Some("http://a/b"), false));
        for bad in ["", "x", "(", "()", "(<a)", "<a>", "(x)", "(<a>", "(é)"] {
            assert_eq!(conditions(bad), None, "{bad}");
        }
    }
}
