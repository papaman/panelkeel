//! Protection of sign-ins, second factors, rules for passwords, blocked
//! visitors, the shell of accounts and the web application firewall.

pub(crate) mod addresses;
pub(crate) mod copy;
pub(crate) mod guard;
pub(crate) mod jail;
pub(crate) mod strength;
pub mod twofactor;
pub(crate) mod waf;
pub use waf::SETTINGS;

use crate::{Caller, FakeSystem, Inner, Panel, internal, reject, sites, system};
use ipnet::IpNet;
use panelkeel_proto::Failure;
use panelkeel_proto::security::{Change, Op, Reply};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// Networks that one account can block. Each request compares all of them.
const MOST_BLOCKED: usize = 1000;

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub(crate) guard: guard::State,
    pub(crate) two_factor: twofactor::State,
    pub(crate) strength: strength::State,
    pub(crate) waf: waf::State,
    /// Accounts whose shell sees the whole server.
    full_shells: BTreeSet<String>,
    /// Visitors that an account keeps away.
    blocked: BTreeMap<String, BTreeSet<IpNet>>,
}

/// What the advice about security looks at.
pub(crate) struct Facts {
    pub guard: bool,
    pub root_two_factor: bool,
    pub minimum_strength: u8,
    /// The web application firewall has rules, and uses them.
    pub rules: bool,
    pub full_shells: usize,
}

impl State {
    pub(crate) fn facts(&self) -> Facts {
        Facts {
            guard: self.guard.is_on(),
            root_two_factor: self.two_factor.is_on("root"),
            minimum_strength: self.strength.lowest(),
            rules: self.waf.has_rules(),
            full_shells: self.full_shells.len(),
        }
    }
}

/// What this part does to the operating system.
pub trait System {
    /// Every address of this server.
    fn own_addresses(&self) -> Vec<IpAddr>;
    fn firewall_works(&self) -> bool;
    /// Replaces the panel's own table. `None` removes it.
    fn firewall(&mut self, rules: Option<&str>) -> io::Result<()>;
    /// Drops connections from this network for some time.
    fn firewall_add(&mut self, from: IpNet, seconds: i64) -> io::Result<()>;
    fn waf_ready(&self) -> bool;
    /// The files of the set of rules that the setup installed.
    fn waf_files(&self) -> io::Result<Vec<String>>;
    /// The text of one of these files, or of one that [`Self::waf_keep`] wrote. Takes its full path.
    fn waf_file(&self, path: &str) -> io::Result<String>;
    /// Writes rules of another provider into this new folder. Takes paths inside it, and texts.
    fn waf_keep(&mut self, folder: &str, files: &[(String, String)]) -> io::Result<()>;
    /// Removes the folders of other providers that are not in this list.
    fn waf_clean(&mut self, used: &[String]) -> io::Result<()>;
    /// Puts this configuration into use, or leaves the old one if Apache refuses it.
    fn waf_apply(&mut self, text: &str) -> io::Result<()>;
    /// What Apache says against these rules, if anything.
    fn waf_check(&self, text: &str) -> io::Result<Option<String>>;
    /// The newest part of the firewall's log.
    fn waf_log(&self) -> io::Result<String>;
}

/// The network of the server itself. The broker has one of its own without any connection.
const NETWORK: &str = "/proc/1/ns/net";

pub(crate) fn nft(rules: &str) -> io::Result<()> {
    // Containers may hide the first process, so tests name another one.
    let network = std::env::var("PANELKEEL_NETWORK").unwrap_or_else(|_| NETWORK.into());
    system::run("nsenter", [&format!("--net={network}"), "nft", "-f", "-"], Some(rules))
}

impl System for system::Linux {
    fn own_addresses(&self) -> Vec<IpAddr> {
        // The kernel's lists for the server, not for the broker's own network.
        let v4 = fs::read_to_string("/proc/1/net/fib_trie").unwrap_or_default();
        let mut found: Vec<IpAddr> = Vec::new();
        let mut last = "";
        for line in v4.lines() {
            if line.contains("/32 host LOCAL") {
                found.extend(last.trim_start_matches([' ', '|', '-']).parse::<IpAddr>());
            }
            last = line;
        }
        let v6 = fs::read_to_string("/proc/1/net/if_inet6").unwrap_or_default();
        let addresses = v6.lines().filter_map(|l| u128::from_str_radix(l.split(' ').next()?, 16).ok());
        found.extend(addresses.map(|a| IpAddr::V6(a.into())));
        found
    }

    fn firewall_works(&self) -> bool {
        ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"].iter().any(|p| Path::new(p).exists())
    }

    fn firewall(&mut self, rules: Option<&str>) -> io::Result<()> {
        if !self.firewall_works() {
            return Ok(());
        }
        // Adding it first makes the removal work in every case.
        let table = guard::TABLE;
        nft(&format!("add table inet {table}\ndelete table inet {table}\n{}", rules.unwrap_or_default()))
    }

    fn firewall_add(&mut self, from: IpNet, seconds: i64) -> io::Result<()> {
        if !self.firewall_works() {
            return Err(io::Error::other("nftables is not installed"));
        }
        let set = if from.addr().is_ipv4() { "blocked4" } else { "blocked6" };
        nft(&format!("add element inet {} {set} {{ {from} timeout {seconds}s }}\n", guard::TABLE))
    }

    fn waf_ready(&self) -> bool {
        sites::module_is_on("security2") && Path::new(waf::BASE).exists()
    }

    fn waf_files(&self) -> io::Result<Vec<String>> {
        waf::files()
    }

    fn waf_file(&self, path: &str) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn waf_keep(&mut self, folder: &str, files: &[(String, String)]) -> io::Result<()> {
        waf::providers::keep(Path::new(folder), files)
    }

    fn waf_clean(&mut self, used: &[String]) -> io::Result<()> {
        waf::providers::clean(Path::new(panelkeel_proto::protection::RULE_SETS), used)
    }

    fn waf_apply(&mut self, text: &str) -> io::Result<()> {
        sites::apply_file(Path::new(waf::PANEL), text)
    }

    fn waf_check(&self, text: &str) -> io::Result<Option<String>> {
        waf::check(text)
    }

    fn waf_log(&self) -> io::Result<String> {
        waf::log()
    }
}

/// What the tests' system remembers for this part.
pub struct Fake {
    pub firewall: Option<String>,
    pub blocked: Vec<IpNet>,
    pub fail_firewall: bool,
    pub waf: Option<String>,
    pub fail_waf: bool,
    pub waf_log: String,
    pub waf_kept: BTreeMap<String, String>,
}

impl Default for Fake {
    fn default() -> Self {
        let (firewall, waf) = (None, None);
        // As if it had just happened: old entries are not shown.
        let today = chrono::Local::now().format("%d/%b/%Y").to_string();
        let waf_log = include_str!("../../tests/waf.log").replace("23/Dec/2026", &today);
        Self {
            firewall,
            blocked: Vec::new(),
            fail_firewall: false,
            waf,
            fail_waf: false,
            waf_log,
            waf_kept: BTreeMap::new(),
        }
    }
}

fn told_to_fail(fail: bool) -> io::Result<()> {
    if fail { Err(io::Error::other("told to fail")) } else { Ok(()) }
}

impl System for FakeSystem {
    fn own_addresses(&self) -> Vec<IpAddr> {
        vec!["192.0.2.2".parse().unwrap_or([0, 0, 0, 0].into())]
    }
    fn firewall_works(&self) -> bool {
        true
    }
    fn firewall(&mut self, rules: Option<&str>) -> io::Result<()> {
        told_to_fail(self.security.fail_firewall)?;
        self.security.firewall = rules.map(Into::into);
        Ok(())
    }
    fn firewall_add(&mut self, from: IpNet, _: i64) -> io::Result<()> {
        self.security.blocked.push(from);
        Ok(())
    }
    fn waf_ready(&self) -> bool {
        true
    }
    fn waf_files(&self) -> io::Result<Vec<String>> {
        Ok(vec!["REQUEST-901-INITIALIZATION.conf".into(), "REQUEST-913-SCANNER-DETECTION.conf".into()])
    }
    fn waf_keep(&mut self, folder: &str, files: &[(String, String)]) -> io::Result<()> {
        self.security.waf_kept.extend(files.iter().map(|(name, text)| (format!("{folder}/{name}"), text.clone())));
        Ok(())
    }
    fn waf_clean(&mut self, used: &[String]) -> io::Result<()> {
        self.security.waf_kept.retain(|path, _| used.iter().any(|u| path.starts_with(&format!("{u}/"))));
        Ok(())
    }
    fn waf_file(&self, path: &str) -> io::Result<String> {
        if path.starts_with(panelkeel_proto::protection::RULE_SETS) {
            return self.security.waf_kept.get(path).cloned().ok_or_else(|| io::ErrorKind::NotFound.into());
        }
        Ok("# About this file\n\n# About the rule\nSecRule REQUEST_URI \"@contains x\" \\\n    \"id:913100,phase:2,block,msg:'Found a scanner'\"\nSecMarker \"END\"\n".into())
    }
    fn waf_apply(&mut self, text: &str) -> io::Result<()> {
        told_to_fail(self.security.fail_waf)?;
        self.security.waf = Some(text.into());
        Ok(())
    }
    fn waf_check(&self, text: &str) -> io::Result<Option<String>> {
        Ok(text.contains("@nonsense").then(|| "Unknown operator".into()))
    }
    fn waf_log(&self) -> io::Result<String> {
        Ok(self.security.waf_log.clone())
    }
}

/// What this part adds to a website.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Site {
    pub blocked: Vec<IpNet>,
    pub waf_off: bool,
}

impl Site {
    pub(crate) fn of<S>(inner: &Inner<S>, user: &str, website: &str) -> Self {
        let s = &inner.store.state.security;
        let blocked = s.blocked.get(user).into_iter().flatten().copied().collect();
        Self { blocked, waf_off: s.waf.is_off(user, website) }
    }

    /// For the beginning of the website's section.
    pub(crate) fn directives(&self) -> String {
        let mut text = String::new();
        if self.waf_off {
            text += "    <IfModule security2_module>\n        SecRuleEngine Off\n    </IfModule>\n";
        }
        if !self.blocked.is_empty() {
            // "And": whatever the customer's own files say must hold as well.
            text += "    <Location \"/\">\n        AuthMerging And\n        <RequireAll>\n            Require all granted\n";
            for net in &self.blocked {
                text += &format!("            Require not ip {net}\n");
            }
            text += "        </RequireAll>\n    </Location>\n";
        }
        text
    }
}

pub(crate) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Guard(op) => guard::run(inner, caller, op),
        Op::TwoFactor(op) => twofactor::run(inner, caller, op),
        Op::Strength(op) => strength::run(inner, caller, op),
        Op::Waf(op) => waf::run(inner, caller, op),
        Op::Block { user, change } => {
            caller.may_use(&user)?;
            inner.account(&user)?;
            block(inner, &user, change)
        }
        Op::Shell { user, set } => jail::run(inner, caller, &user, set),
    }
}

/// After a start: what the firewall and Apache do must match the state again.
impl<S: system::System> Panel<S> {
    pub fn refresh_security(&self) {
        if let Err(e) = guard::renew(&mut self.lock()) {
            panelkeel_log::error!("the firewall was not changed: {e}");
        }
        waf::refresh(&mut self.lock());
        crate::protection::hardening::refresh(&mut self.lock());
    }
}

fn block<S: system::System>(
    inner: &mut Inner<S>,
    user: &str,
    change: Option<(Change, String)>,
) -> Result<Reply, Failure> {
    let texts = |nets: &mut dyn Iterator<Item = &IpNet>| nets.map(ToString::to_string).collect::<Vec<_>>();
    let before = inner.store.state.security.blocked.get(user).cloned().unwrap_or_default();
    let Some((change, text)) = change else {
        return Ok(Reply::Blocked { all: texts(&mut before.iter()), changed: vec![] });
    };
    let name = |t: &str| t.contains(char::is_alphabetic) && !t.contains(':');
    if name(&text) {
        // The broker has no network, and a name can lead elsewhere tomorrow.
        return reject("Only IP addresses can be blocked, not names. Look up the address of the name first.");
    }
    let nets = addresses::parse(&text).map_err(Failure::Rejected)?.nets();
    let mut after = before.clone();
    match change {
        Change::Add => after.extend(nets.iter().copied()),
        Change::Remove => {
            if !nets.iter().all(|n| before.contains(n)) {
                return reject("This address or range is not blocked.");
            }
            after.retain(|n| !nets.contains(n));
        }
    }
    if after.len() > MOST_BLOCKED {
        return reject(format!("An account can block at most {MOST_BLOCKED} networks. Use larger ranges."));
    }
    let set = |inner: &mut Inner<S>, all: BTreeSet<IpNet>| {
        let user = user.to_owned();
        inner.save(|s| {
            if all.is_empty() {
                s.security.blocked.remove(&user);
            } else {
                s.security.blocked.insert(user, all);
            }
        })
    };
    let all = texts(&mut after.iter());
    set(inner, after)?;
    if let Err(e) = publish(inner, user) {
        set(inner, before)?;
        return Err(e);
    }
    Ok(Reply::Blocked { all, changed: texts(&mut nets.iter()) })
}

fn publish<S: system::System>(inner: &mut Inner<S>, user: &str) -> Result<(), Failure> {
    let suspended = inner.account(user)?.suspension.is_some();
    let site = inner.site(user, suspended)?;
    inner.system.publish_site(&site).map(|_| ()).map_err(internal("change the website"))
}

/// Runs before the system user goes. Must accept an account that this part knows nothing about.
pub(crate) fn account_removed<S: system::System>(inner: &mut Inner<S>, user: &str) -> io::Result<()> {
    inner.live.guard.forget_user(user);
    inner.live.two_factor.forget_user(user);
    inner.store.update(|s| {
        let s = &mut s.security;
        s.two_factor.forget_user(user);
        s.waf.forget(user);
        s.full_shells.remove(user);
        s.blocked.remove(user);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use panelkeel_proto::security::{Shell, StrengthOp, Use, WafOp};
    use panelkeel_proto::{Auth, Op as AnyOp, Outcome, Reply as AnyReply, Request, Secret};

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        root(&p, create("alice", "alice-password")).unwrap();
        (p, dir)
    }

    fn create(user: &str, password: &str) -> AnyOp {
        AnyOp::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret(password.into())),
            contact_email: String::new(),
            package: "default".into(),
        }
    }

    fn root(p: &Panel<FakeSystem>, op: AnyOp) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn ask(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, String> {
        match root(p, AnyOp::Security(op)) {
            Ok(AnyReply::Security(r)) => Ok(r),
            Err(Failure::Rejected(why)) => Err(why),
            other => panic!("{other:?}"),
        }
    }

    fn site(p: &Panel<FakeSystem>) -> Site {
        p.lock().system.sites["alice"].websites[0].security.clone()
    }

    #[test]
    fn an_account_blocks_visitors() {
        let (p, _dir) = panel();
        let block =
            |change, text: &str| ask(&p, Op::Block { user: "alice".into(), change: Some((change, text.into())) });
        let changed = |r| match r {
            Ok(Reply::Blocked { changed, .. }) => changed,
            other => panic!("{other:?}"),
        };
        assert_eq!(changed(block(Change::Add, "203.0.113.96-203.0.113.128")), ["203.0.113.96/27", "203.0.113.128/32"]);
        changed(block(Change::Add, "2001:db8::/64"));
        let text = site(&p).directives();
        assert_eq!(text.matches("Require not ip").count(), 3);
        assert!(text.contains("AuthMerging And") && text.contains("Require not ip 203.0.113.96/27\n"));
        assert!(block(Change::Add, "bad.example").unwrap_err().contains("not names"));
        assert!(block(Change::Remove, "10.0.0.1").is_err());
        assert!(block(Change::Add, "10.0.0.1\nRequire all granted").is_err());
        // A failure leaves nothing behind.
        p.with_system(|s| s.fail_sites = true);
        assert!(block(Change::Add, "10.0.0.1").is_err());
        p.with_system(|s| s.fail_sites = false);
        assert_eq!(p.lock().store.state.security.blocked["alice"].len(), 3);
        changed(block(Change::Remove, "203.0.113.128"));
        assert_eq!(site(&p).blocked.len(), 2);
        root(&p, AnyOp::RemoveAccount { user: "alice".into(), keep_dns: false }).unwrap();
        assert!(p.lock().store.state.security.blocked.is_empty());
    }

    #[test]
    fn a_shell_is_restricted_unless_the_administrator_says_more() {
        let (p, _dir) = panel();
        let shell = |set| ask(&p, Op::Shell { user: "alice".into(), set });
        let has = || p.lock().system.users["alice"].1.clone();
        assert!(matches!(shell(None), Ok(Reply::Shell(Shell::None))));
        shell(Some(Shell::Restricted)).unwrap();
        assert_eq!(has(), jail::RESTRICTED);
        shell(Some(Shell::Full)).unwrap();
        assert_eq!(has(), "/bin/bash");
        // A suspension keeps it, also when it changes in between.
        root(&p, AnyOp::SuspendAccount { user: "alice".into(), reason: "x".into(), lock: false, leave_ftp: false })
            .unwrap();
        shell(Some(Shell::Restricted)).unwrap();
        assert_eq!(has(), "/bin/bash", "the user is locked, so nothing is touched");
        root(&p, AnyOp::UnsuspendAccount { user: "alice".into() }).unwrap();
        assert_eq!(has(), jail::RESTRICTED);
        assert!(ask(&p, Op::Shell { user: "nobody".into(), set: Some(Shell::Full) }).is_err());
    }

    #[test]
    fn weak_passwords_are_refused_everywhere() {
        let (p, _dir) = panel();
        let set = |values| ask(&p, Op::Strength(StrengthOp::Set(values)));
        set(vec![(None, Some(61))]).unwrap();
        let Ok(Reply::Strengths { everything, uses }) = ask(&p, Op::Strength(StrengthOp::Read)) else { panic!() };
        assert_eq!((everything, uses["mysql"]), (65, 65), "rounded up");
        let easy = |outcome: Outcome| matches!(outcome, Err(Failure::Rejected(m)) if m.contains("too easy"));
        let secret = || Secret("Password2024!".into());
        assert!(easy(root(&p, create("bob", &secret().0))));
        assert!(easy(root(&p, AnyOp::SetPassword { user: "alice".into(), password: secret() })));
        use panelkeel_proto::{db, mail};
        let account = || "alice".to_owned();
        assert!(easy(root(
            &p,
            AnyOp::Db(db::Op::CreateUser {
                account: account(),
                name: "alice_x".into(),
                password: secret(),
                prefix_size: 16
            })
        )));
        let pg = |password| {
            AnyOp::Pg(panelkeel_proto::pg::Op::CreateUser { account: account(), name: "alice_x".into(), password })
        };
        assert!(easy(root(&p, pg(secret()))));
        let strong = panelkeel_proto::pg::Op::SetPassword {
            account: Some(account()),
            name: "alice_y".into(),
            password: Secret("kT9#vQ2!mZ-x".into()),
        };
        assert!(!easy(root(&p, AnyOp::Pg(strong))));
        let mailbox = |password| {
            AnyOp::Mail(mail::Op::AddMailbox {
                account: account(),
                address: "info@alice.example".into(),
                password: mail::NewPassword::Plain(password),
                quota: mail::Quota::Default,
                welcome: false,
            })
        };
        assert!(easy(root(&p, mailbox(secret()))));
        set(vec![(Some(Use::Virtual), Some(0))]).unwrap();
        root(&p, mailbox(secret())).unwrap();
        root(&p, create("bob", "kT9#vQ2!mZ-x")).unwrap();
        assert!(set(vec![(None, Some(101))]).is_err());
        set(vec![(Some(Use::Virtual), None)]).unwrap();
        assert!(easy(root(&p, AnyOp::SetPassword { user: "alice".into(), password: secret() })));
    }

    const RULE: &str = "SecRule ARGS \"@contains bad\" \"id:10,phase:2,deny,msg:'Bad'\"";
    const OWN: &str = "modsec2.user.conf";

    #[test]
    fn rules_wait_until_they_are_deployed() {
        let (p, _dir) = panel();
        let waf = |op| ask(&p, Op::Waf(op));
        let used = || p.lock().system.security.waf.clone().unwrap_or_default();
        let own = || OWN.to_owned();
        let Ok(Reply::Rules(new)) = waf(WafOp::AddRule { file: own(), rule: RULE.into() }) else { panic!() };
        assert_eq!((new[0].id, new[0].message.as_str(), new[0].waiting), (Some(10), "Bad", true));
        assert!(!used().contains("@contains bad"));
        assert!(waf(WafOp::AddRule { file: own(), rule: RULE.into() }).is_err(), "the id is taken");
        waf(WafOp::Deploy(own())).unwrap();
        assert!(used().contains("@contains bad"));
        assert!(waf(WafOp::Deploy(own())).is_err(), "nothing is waiting");
        // A rule of others can be turned off or copied, but not changed.
        let vendor = || "modsec_vendor_configs/OWASP/REQUEST-913-SCANNER-DETECTION.conf".to_owned();
        assert!(waf(WafOp::EditRule { file: vendor(), id: 913100, rule: None }).is_err());
        waf(WafOp::SwitchRule { file: vendor(), id: 913100, on: false }).unwrap();
        waf(WafOp::Deploy(vendor())).unwrap();
        assert!(used().ends_with("SecRuleRemoveById 913100\n"));
        let Ok(Reply::Rules(copy)) = waf(WafOp::CloneRule { file: vendor(), id: 913100 }) else { panic!() };
        assert!(copy[0].id == Some(1) && copy[0].text.contains("\"id:1,phase:2"));
        waf(WafOp::Discard(own())).unwrap();
        // Apache refuses: the rules in use stay, and the change keeps waiting.
        waf(WafOp::EditRule { file: own(), id: 10, rule: Some(RULE.replace("bad", "worse")) }).unwrap();
        p.with_system(|s| s.security.fail_waf = true);
        assert!(waf(WafOp::Deploy(own())).unwrap_err().contains("nothing was changed"));
        p.with_system(|s| s.security.fail_waf = false);
        assert!(used().contains("@contains bad"));
        waf(WafOp::Deploy(own())).unwrap();
        assert!(used().contains("@contains worse") && !used().contains("@contains bad"));
        // Files and paths that are not in the list do not exist.
        for file in ["/etc/shadow", "modsec_vendor_configs/OWASP/../../../../etc/shadow", ""] {
            assert!(waf(WafOp::Text(file.into())).is_err(), "{file}");
            assert!(waf(WafOp::Activate { files: vec![file.into()], on: false }).is_err());
        }
        waf(WafOp::Activate { files: vec![vendor()], on: false }).unwrap();
        assert!(!used().contains("REQUEST-913") && used().contains("REQUEST-901"));
        waf(WafOp::ActivateVendor { vendor: "OWASP".into(), on: false }).unwrap();
        assert!(!used().contains("Include"));
    }

    #[test]
    fn settings_accept_only_what_they_mean() {
        let (p, _dir) = panel();
        let set = |id, value: &str| ask(&p, Op::Waf(WafOp::Set(vec![(id, value.into())])));
        set(2, "DetectionOnly").unwrap();
        assert!(p.lock().system.security.waf.as_ref().unwrap().contains("SecRuleEngine DetectionOnly\n"));
        for (id, value) in [
            (2, "Maybe"),
            (2, "Off\nInclude /etc/shadow"),
            (4, "relative"),
            (4, "/x y"),
            (6, "|/bin/sh"),
            (7, "short"),
            (8, "1"),
            (99, "On"),
        ] {
            assert!(set(id, value).is_err(), "{id} {value}");
        }
        set(2, "").unwrap();
        assert!(!p.lock().system.security.waf.as_ref().unwrap().contains("SecRuleEngine"));
    }

    #[test]
    fn an_account_turns_the_firewall_off_for_its_own_websites() {
        let (p, _dir) = panel();
        let set = |domains: Option<&str>, on| {
            let domains = domains.map(|d| vec![d.to_owned()]);
            ask(&p, Op::Waf(WafOp::SetDomains { user: "alice".into(), domains, on }))
        };
        set(Some("alice.example"), false).unwrap();
        assert!(site(&p).waf_off && site(&p).directives().contains("SecRuleEngine Off"));
        assert!(set(Some("bob.example"), false).is_err());
        set(None, true).unwrap();
        assert_eq!(site(&p).directives(), "");
    }
}
