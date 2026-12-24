//! Tries what an authority does before it gives a certificate: a file on the
//! website, or a text record in the DNS.
//!
//! The broker has no network, so `panelkeel-watch` asks. It takes seconds, so
//! none of it holds the lock.

use super::*;
use crate::server::{self, machine::Machine};
use crate::{Panel, access, dns, files, session};
use panelkeel_proto::Op as AnyOp;
use panelkeel_proto::files::{Content, Work};
use panelkeel_proto::ssl::{DnsCheck, HttpCheck, TestFile};
use panelkeel_proto::watch::{Answer, MOST_AT_ONCE, Own, Page, Question, Text};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// Checks at the same time, of all accounts together.
const MOST_RUNNING: usize = 6;
const MOST_DOMAINS: usize = 50;
/// The name of the record is documented by its example.
const RECORD: &str = "_dcv-test-record";
const SECRET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The accounts for which a check runs now.
#[derive(Default)]
pub(crate) struct Running(Mutex<BTreeSet<String>>);

struct Turn<'a>(&'a Running, String);

impl Running {
    /// One for each account: two would take away each other's record.
    fn enter(&self, user: &str) -> Result<Turn<'_>, Failure> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MOST_RUNNING || !all.insert(user.into()) {
            return reject("Domains are already being checked. Try again in a moment.");
        }
        Ok(Turn(self, user.into()))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

fn secret() -> Result<String, Failure> {
    crate::random_text(48, SECRET).map_err(internal("make a random text"))
}

/// Refuses what could name another file than a new one below the website.
fn check(file: &TestFile) -> Result<(), Failure> {
    let good = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if file.characters.is_empty() || !file.characters.chars().all(good) {
        return reject("The name of the test file can have letters, digits, “-” and “_”.");
    }
    if !(1..=200).contains(&file.count) {
        return reject("The name of the test file can have 1 to 200 characters.");
    }
    if file.extension.len() > 20 || !file.extension.chars().all(good) {
        return reject("The extension of the test file is not valid.");
    }
    let part = |p: &str| !p.is_empty() && p != "." && p != ".." && p.chars().all(|c| good(c) || c == '.');
    let path = file.path.trim_matches('/');
    if path.len() > 200 || !(path.is_empty() || path.split('/').all(part)) {
        return reject("The path of the test file is not valid.");
    }
    if file.agent.len() > 200 || !file.agent.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
        return reject("The user agent is not valid.");
    }
    Ok(())
}

/// How this server is reached from here at each of its addresses, which may be behind a router.
pub(crate) fn own(state: &crate::store::State, m: &dyn Machine) -> Vec<Own> {
    let mut all: Vec<Own> = match server::own_addresses(state, m) {
        Ok(all) => all.into_iter().map(|(public, local)| Own { public, local }).collect(),
        Err(e) => {
            panelkeel_log::error!("the addresses of this server are unknown: {e}");
            vec![]
        }
    };
    if let Ok(shared) = state.shared_ip.parse::<IpAddr>()
        && (shared.is_loopback() || !all.iter().any(|o| o.public == shared))
    {
        // First, because a server that only knows itself (in tests) has no other.
        all.insert(0, Own { public: shared, local: shared });
    }
    all
}

impl<S: system::System> Panel<S> {
    pub(crate) fn check_domains(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let any = AnyOp::Ssl(op);
        {
            let inner = self.lock();
            session::gate(caller, &any)?;
            access::check(&inner, caller, &any)?;
        }
        let (AnyOp::Ssl(Op::CheckHttp { account, domains, .. }) | AnyOp::Ssl(Op::CheckDns { account, domains })) = &any
        else {
            return Err(Failure::AccessDenied);
        };
        caller.may_use(account)?;
        if domains.is_empty() || domains.len() > MOST_DOMAINS {
            return reject(format!("Give 1 to {MOST_DOMAINS} domains."));
        }
        let _turn = self.checks.enter(account)?;
        match &any {
            AnyOp::Ssl(Op::CheckHttp { account, domains, file }) => self.over_http(account, domains, file),
            AnyOp::Ssl(Op::CheckDns { account, domains }) => self.over_dns(account, domains),
            _ => Err(Failure::AccessDenied),
        }
    }

    fn over_http(&self, account: &str, domains: &[String], file: &TestFile) -> Result<Reply, Failure> {
        check(file)?;
        let (worker, who, folders, machine, own) = {
            let inner = self.lock();
            let (worker, who) = files::who(&inner, account)?;
            let websites = domains::websites(&inner, account);
            let mut folders = vec![];
            for d in domains {
                let name = domains::name(d)?;
                if name.starts_with("*.") {
                    return reject("A wildcard domain can only be checked over DNS.");
                }
                let Some(w) = websites.iter().find(|w| w.names().contains(&name)) else {
                    return reject(format!("The account has no website for “{name}”."));
                };
                let below = w.docroot.strip_prefix(&who.home).unwrap_or(&w.docroot).trim_matches('/');
                folders.push((name, format!("{below}/{}", file.path.trim_matches('/'))));
            }
            let machine = inner.system.machine();
            let own = own(&inner.store.state, &*machine);
            (worker, who, folders, machine, own)
        };
        // The files are made as the account. Root writes nothing in a home directory.
        let work = |w: Work| match worker.run(&who, w) {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(m)) => Err(m),
            Err(e) => {
                panelkeel_log::error!("a test file of {account} could not be made or deleted: {e}");
                Err("the server could not work on the files".to_owned())
            }
        };
        let mut checks: Vec<HttpCheck> = vec![];
        let mut pages: Vec<(usize, Page)> = vec![];
        let mut made = vec![];
        for (at, (name, folder)) in folders.into_iter().enumerate() {
            let random = crate::random_text(file.count, file.characters.as_bytes());
            let mut test = random.map_err(internal("make a random name"))?;
            if !file.extension.is_empty() {
                test += &format!(".{}", file.extension);
            }
            let wanted = secret()?;
            let path = match file.path.trim_matches('/') {
                "" => format!("/{test}"),
                p => format!("/{p}/{test}"),
            };
            let content = Content(wanted.clone().into_bytes());
            let done = work(Work::Prepare { dir: folder.clone(), count: false }).and_then(|()| {
                work(Work::MakeFile { dir: folder.clone(), name: test.clone(), mode: Some(0o644), content })
            });
            let problem = match done {
                Ok(()) => {
                    made.push(format!("{folder}/{test}"));
                    pages.push((at, Page { url: format!("http://{name}{path}"), wanted }));
                    None
                }
                Err(e) => Some(format!("The test file could not be made: {e}")),
            };
            checks.push(HttpCheck { domain: name, problem, steps: vec![] });
        }
        for some in pages.chunks(MOST_AT_ONCE) {
            let question = Question::Fetch {
                pages: some.iter().map(|(_, p)| p.clone()).collect(),
                agent: file.agent.clone(),
                redirects: file.redirects,
                own: own.clone(),
            };
            let answers = match machine.ask(&question) {
                Ok(Answer::Fetched(all)) if all.len() == some.len() => Ok(all),
                Ok(_) => Err("an unexpected answer".to_owned()),
                Err(e) => Err(e.to_string()),
            };
            match answers {
                Ok(all) => {
                    for ((at, _), found) in some.iter().zip(all) {
                        checks[*at].problem = found.problem;
                        checks[*at].steps = found.steps;
                    }
                }
                Err(e) => {
                    panelkeel_log::error!("the test files could not be fetched: {e}");
                    let text = "The server could not check this domain. Its log has the details.";
                    some.iter().for_each(|(at, _)| checks[*at].problem = Some(text.into()));
                }
            }
        }
        for path in made {
            if let Err(e) = work(Work::Delete { path }) {
                panelkeel_log::error!("a test file of {account} stays: {e}");
            }
        }
        Ok(Reply::HttpChecks(checks))
    }

    fn over_dns(&self, account: &str, domains: &[String]) -> Result<Reply, Failure> {
        let mut checks: Vec<DnsCheck> = vec![];
        let mut zones: BTreeMap<String, String> = BTreeMap::new();
        let (machine, own) = {
            let mut inner = self.lock();
            if inner.account(account)?.suspension.is_some() {
                return reject("The account is suspended.");
            }
            let mine = domains::websites(&inner, account);
            for d in domains {
                let name = domains::name(d)?;
                if !mine.iter().any(|w| w.names().contains(&name)) {
                    return reject(format!("The account has no domain “{name}”."));
                }
                let (zone, expected) = match dns::zone_of(&inner, account, &name) {
                    Some(zone) => {
                        if !zones.contains_key(&zone) {
                            zones.insert(zone.clone(), format!("{RECORD}={}", secret()?));
                        }
                        (zone.clone(), zones[&zone].clone())
                    }
                    None => (String::new(), String::new()),
                };
                checks.push(DnsCheck { domain: name, zone, expected, found: vec![], problem: None });
            }
            for (zone, text) in &zones {
                let start = format!("{RECORD}=");
                if let Err(e) = dns::set_texts(&mut inner, account, zone, &[(RECORD, &start, Some(text.clone()))]) {
                    let Failure::Rejected(e) = e else { return Err(e) };
                    checks.iter_mut().filter(|c| c.zone == *zone).for_each(|c| {
                        c.problem = Some(format!("The test record could not be written: {e}"));
                    });
                }
            }
            let machine = inner.system.machine();
            let own = own(&inner.store.state, &*machine);
            (machine, own)
        };
        for c in checks.iter_mut().filter(|c| c.zone.is_empty()) {
            c.problem = Some("This server has no DNS zone for this domain, so it cannot add the test record.".into());
        }
        let waiting = |zone: &String| checks.iter().any(|c| c.zone == *zone && c.problem.is_none());
        let texts: Vec<Text> = zones
            .iter()
            .filter(|(zone, _)| waiting(zone))
            .map(|(zone, text)| Text {
                zone: zone.clone(),
                name: format!("{RECORD}.{zone}"),
                wanted: text.clone(),
                everywhere: false,
            })
            .collect();
        for some in texts.chunks(MOST_AT_ONCE) {
            let answers = match machine.ask(&Question::Texts { texts: some.to_vec(), own: own.clone() }) {
                Ok(Answer::Texts(all)) if all.len() == some.len() => all,
                other => {
                    panelkeel_log::error!("the test records could not be looked up: {:?}", other.err());
                    let text = "The server could not check this domain. Its log has the details.";
                    some.iter().map(|_| (vec![], Some(text.to_owned()))).collect()
                }
            };
            for (text, (found, problem)) in some.iter().zip(answers) {
                for c in checks.iter_mut().filter(|c| c.zone == text.zone) {
                    (c.found, c.problem) = (found.clone(), problem.clone());
                }
            }
        }
        let mut inner = self.lock();
        for zone in zones.keys() {
            // The zone can be gone meanwhile, and the record with it.
            if let Err(e) = dns::set_texts(&mut inner, account, zone, &[(RECORD, &format!("{RECORD}="), None)]) {
                panelkeel_log::error!("the test record of {zone} was not deleted: {e:?}");
            }
        }
        Ok(Reply::DnsChecks(checks))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FakeSystem;
    use crate::store::Store;
    use panelkeel_proto::{Auth, Reply as AnyReply, Request};
    use std::sync::Arc;

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        for (user, domain) in [("alice", "alice.example"), ("bob", "bob.example")] {
            let (user, domain, package) = (user.into(), domain.into(), "default".into());
            let op = AnyOp::CreateAccount { user, domain, password: None, contact_email: String::new(), package };
            p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
        }
        (p, dir)
    }

    fn ask(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
        match p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Ssl(op) }, true) {
            Ok(AnyReply::Ssl(r)) => Ok(r),
            Err(Failure::Rejected(m)) => Err(m),
            other => panic!("{other:?}"),
        }
    }

    fn http(
        p: &Panel<FakeSystem>,
        domains: &[&str],
        change: impl FnOnce(&mut TestFile),
    ) -> Result<Vec<HttpCheck>, String> {
        let mut file = TestFile::default();
        change(&mut file);
        let domains = domains.iter().map(|d| d.to_string()).collect();
        match ask(p, Op::CheckHttp { account: "alice".into(), domains, file })? {
            Reply::HttpChecks(all) => Ok(all),
            other => panic!("{other:?}"),
        }
    }

    fn records(p: &Panel<FakeSystem>) -> String {
        p.lock().system.dns.zones["alice.example"].clone()
    }

    #[test]
    fn the_test_file_is_there_for_the_question_only() {
        let (p, _dir) = panel();
        let files: Arc<Mutex<Vec<String>>> = Arc::default();
        let folder = p.lock().system.files.0.home("alice", "/home/alice").root.join("public_html/a/b");
        p.lock().system.server.now.lock().unwrap().unreachable = vec!["www.alice.example".into()];
        let (seen, looking) = (files.clone(), folder.clone());
        p.lock().system.server.now.lock().unwrap().asked = Some(Box::new(move || {
            let all = std::fs::read_dir(&looking).unwrap();
            seen.lock().unwrap().extend(all.map(|f| f.unwrap().file_name().into_string().unwrap()));
        }));
        let all = http(&p, &["alice.example", "WWW.alice.example"], |f| {
            (f.path, f.extension, f.count) = ("/a/b/".into(), "txt".into(), 12);
        });
        let all = all.unwrap();
        assert_eq!((all[0].domain.as_str(), &all[0].problem), ("alice.example", &None));
        assert!(all[1].problem.is_some());
        let seen = files.lock().unwrap();
        assert!(seen.len() == 2 && seen.iter().all(|n| n.len() == 16 && n.ends_with(".txt")), "{seen:?}");
        assert_eq!(std::fs::read_dir(folder).unwrap().count(), 0, "both are deleted");
    }

    #[test]
    fn only_new_files_of_own_websites() {
        let (p, _dir) = panel();
        assert!(http(&p, &["bob.example"], |_| ()).unwrap_err().contains("no website"));
        assert!(http(&p, &[], |_| ()).is_err());
        assert!(http(&p, &["alice.example"], |f| f.path = "a/../../..".into()).is_err());
        assert!(http(&p, &["alice.example"], |f| f.characters = "a/".into()).is_err());
        assert!(http(&p, &["alice.example"], |f| f.count = 0).is_err());
        assert!(http(&p, &["alice.example"], |f| f.extension = "a/b".into()).is_err());
        assert!(http(&p, &["alice.example"], |f| f.agent = "a\r\nHost: b".into()).is_err());
        let _turn = p.checks.enter("alice").unwrap();
        assert!(http(&p, &["alice.example"], |_| ()).unwrap_err().contains("already"));
    }

    #[test]
    fn the_test_record_goes_again() {
        let (p, _dir) = panel();
        let before = records(&p).lines().count();
        let check = |domains: &[&str]| -> Result<Vec<DnsCheck>, String> {
            let domains = domains.iter().map(|d| d.to_string()).collect();
            match ask(&p, Op::CheckDns { account: "alice".into(), domains })? {
                Reply::DnsChecks(all) => Ok(all),
                other => panic!("{other:?}"),
            }
        };
        let all = check(&["alice.example", "www.alice.example"]).unwrap();
        for c in &all {
            assert_eq!((c.zone.as_str(), &c.problem), ("alice.example", &None));
            assert!(c.expected.starts_with("_dcv-test-record=") && c.found == [c.expected.clone()], "{c:?}");
        }
        assert!(!records(&p).contains(RECORD));
        assert_eq!(records(&p).lines().count(), before);
        assert!(check(&["bob.example"]).unwrap_err().contains("no domain"));

        p.lock().system.server.now.lock().unwrap().unreachable = vec!["alice.example".into()];
        let c = check(&["alice.example"]).unwrap().remove(0);
        assert!(c.problem.is_some() && c.found.is_empty());
        assert!(!records(&p).contains(RECORD));

        p.lock().system.dns.fail = true;
        assert!(check(&["alice.example"]).unwrap()[0].problem.as_ref().unwrap().contains("could not be written"));
    }
}
