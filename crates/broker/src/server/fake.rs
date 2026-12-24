use super::machine::{self, Added, AllAddresses, Machine, NoChange, Unit};
use super::{System, health, locked};
use crate::FakeSystem;
use panelkeel_proto::Secret;
use panelkeel_proto::protection::RuleSetAbout;
use panelkeel_proto::server::{Disk, Health, NeedsReboot};
use panelkeel_proto::watch::{Answer, Fetched, Found, Hop, Looked, Page, Question, Records, RuleSet, Step, Text};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

/// A machine that only remembers what it was told, for tests.
#[derive(Clone, Default)]
pub struct Fake {
    pub now: Arc<Mutex<FakeMachine>>,
}

pub type WebAnswer = Box<dyn Fn(&panelkeel_proto::watch::Web) -> Result<(u16, Secret), String> + Send>;

pub struct FakeMachine {
    pub units: Vec<Unit>,
    /// Units that a restart does not bring back.
    pub broken: Vec<String>,
    pub bad_configuration: bool,
    pub restarted: Vec<String>,
    pub addresses: Vec<Found>,
    pub refuse_addresses: bool,
    pub gateways: Vec<Ipv6Addr>,
    pub panel_over_ipv6: bool,
    /// Service, and what is wrong with its answer.
    pub probes: BTreeMap<String, String>,
    pub resolvers: Vec<String>,
    pub bad_resolvers: bool,
    /// Hosts and zones that nobody finds.
    pub unreachable: Vec<String>,
    /// Runs when the network is asked for a page.
    pub asked: Option<Box<dyn Fn() + Send>>,
    /// Plays the programs that the panel asks one thing.
    pub web: Option<WebAnswer>,
    /// Each download of the rules of a provider brings a new version.
    pub rule_versions: u32,
    /// What the network-seeing helper reports for a name. A name that is absent
    /// falls back to `records_default`.
    pub records: BTreeMap<String, Option<Records>>,
    /// The answer for a name with no entry of its own. By default it points at
    /// the server (192.0.2.1, the shared IP the test panels use as their own),
    /// so that the many tests which add a customer domain but do not care about
    /// ownership pass the proof, while the structural checks still run. Insert
    /// `None` for a name to make the helper give no answer (proof fails closed).
    pub records_default: Option<Option<Records>>,
    /// The answer to a lookup by name. The other names get none.
    pub looked: BTreeMap<String, Looked>,
    /// No IPv6, no answers over UDP.
    pub obstacles: (bool, bool),
    pub disks: Vec<Disk>,
    pub out_of_memory: u64,
    pub needs_reboot: NeedsReboot,
    pub reboots: Vec<bool>,
    pub hostname: String,
    pub fail_hostname: bool,
    pub zone: String,
    pub messages: Vec<(String, String)>,
    pub log: Vec<Map<String, Value>>,
    pub debug: bool,
    pub changing: bool,
}

impl Fake {
    #[cfg(test)]
    pub fn name(&self, name: &str) {
        locked(&self.now).hostname = name.into();
    }

    pub fn hostname(&self) -> String {
        locked(&self.now).hostname.clone()
    }
}

impl Default for FakeMachine {
    fn default() -> Self {
        let unit = |id: &str| Unit { id: format!("{id}.service"), state: "active".into(), enabled: true };
        let found = |address: &str, prefix, interface: &str, outward| Found {
            address: address.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            prefix,
            interface: interface.into(),
            up: true,
            outward,
        };
        let disk = Disk {
            device: "/dev/vda1".into(),
            mount: "/".into(),
            kind: "ext4".into(),
            total: 1_000_000,
            used: 200_000,
            available: 750_000,
            inodes: 60_000,
            inodes_used: 900,
        };
        Self {
            units: ["apache2", "cron", "dovecot", "exim4", "mariadb", "panelkeel-web", "php8.3-fpm", "ssh"]
                .map(unit)
                .into(),
            broken: vec![],
            bad_configuration: false,
            restarted: vec![],
            addresses: vec![
                found("127.0.0.1", 8, "lo", false),
                found("192.0.2.1", 24, "eth0", true),
                found("2001:db8::5", 64, "eth0", true),
            ],
            refuse_addresses: false,
            gateways: vec![],
            panel_over_ipv6: false,
            probes: BTreeMap::new(),
            resolvers: vec!["192.0.2.53".into()],
            bad_resolvers: false,
            unreachable: vec![],
            asked: None,
            web: None,
            rule_versions: 0,
            records: BTreeMap::new(),
            looked: BTreeMap::new(),
            obstacles: (false, false),
            records_default: Some(Some(Records {
                addresses: vec!["192.0.2.1".parse().unwrap()],
                ..Default::default()
            })),
            disks: vec![disk],
            out_of_memory: 0,
            needs_reboot: Default::default(),
            reboots: vec![],
            hostname: "server.example.com".into(),
            fail_hostname: false,
            zone: "UTC".into(),
            messages: vec![],
            log: vec![],
            debug: false,
            changing: false,
        }
    }
}

impl System for FakeSystem {
    fn machine(&self) -> Arc<dyn Machine> {
        Arc::new(self.server.clone())
    }
}

impl Machine for Fake {
    fn units(&self, names: &[&str]) -> io::Result<Vec<Unit>> {
        let fits = |id: &str, name: &str| match name.split_once('*') {
            Some((start, end)) => id.starts_with(start) && id.ends_with(end),
            None => id == name,
        };
        Ok(locked(&self.now).units.iter().filter(|u| names.iter().any(|n| fits(&u.id, n))).cloned().collect())
    }
    fn test_configuration(&self, command: &[&str]) -> io::Result<()> {
        if locked(&self.now).bad_configuration && !command.is_empty() {
            return Err(io::Error::other("Syntax error on line 1"));
        }
        Ok(())
    }
    fn restart_units(&self, units: &[String]) -> io::Result<()> {
        let mut now = locked(&self.now);
        now.restarted.extend(units.iter().cloned());
        if units.iter().any(|u| now.broken.contains(u)) {
            return Err(io::Error::other("told to fail"));
        }
        now.units.iter_mut().filter(|u| units.contains(&u.id)).for_each(|u| u.state = "active".into());
        now.probes.clear();
        Ok(())
    }
    fn switch_units(&self, units: &[String], on: bool) -> io::Result<()> {
        for u in locked(&self.now).units.iter_mut().filter(|u| units.contains(&u.id)) {
            (u.enabled, u.state) = (on, if on { "active" } else { "inactive" }.into());
        }
        Ok(())
    }
    fn is_changing(&self) -> bool {
        locked(&self.now).changing
    }
    fn ask(&self, question: &Question) -> io::Result<Answer> {
        let mut now = locked(&self.now);
        Ok(match question {
            Question::Addresses => Answer::Addresses(now.addresses.clone()),
            Question::Gateways => Answer::Gateways(now.gateways.clone()),
            Question::Services(names) => {
                let answer = |n: &String| (n.clone(), now.probes.get(n).cloned().unwrap_or_default());
                Answer::Services(names.iter().map(answer).collect())
            }
            Question::Senders(domains) => {
                let net = |d: &String| match d.contains("google") {
                    true => {
                        Ok(vec![ipnet::IpNet::from(IpAddr::from([198, 51, 100, 0])).supernet().unwrap_or_default()])
                    }
                    false => Err("it has no such record".into()),
                };
                Answer::Senders(domains.iter().map(|d| (d.clone(), net(d))).collect())
            }
            Question::RuleSet { url, rules } if url.ends_with("/meta_Acme.yaml") => {
                now.rule_versions += u32::from(*rules);
                let version = now.rule_versions;
                let about = RuleSetAbout {
                    id: "Acme".into(),
                    name: "Acme rules".into(),
                    homepage: "https://rules.example/".into(),
                    report_url: "https://rules.example/report".into(),
                    url: url.clone(),
                    archive: "https://rules.example/Acme.zip".into(),
                    version: format!("Acme-{version}"),
                    md5: format!("{version:032x}"),
                    supported: vec!["2.9.7".into()],
                    ..RuleSetAbout::default()
                };
                let text = "SecRule ARGS \"@pmFromFile bad.data\" \"id:4000001,phase:2,deny,msg:'Bad'\"\n";
                let mut files = vec![("bad.data".into(), "bad\n".into()), ("one.conf".into(), text.into())];
                files.push((format!("v{version}.conf"), "SecMarker A\n".into()));
                files.truncate(if *rules { 3 } else { 0 });
                Answer::RuleSet(Ok(Box::new(RuleSet { about, files })))
            }
            Question::RuleSet { .. } => Answer::RuleSet(Err("There is no such address.".into())),
            Question::Report { report, .. } => {
                let refused = report["type"] == "refuse";
                Answer::Report(if refused { Err("It refused the report.".into()) } else { Ok(()) })
            }
            Question::Resolvers => {
                let why = if now.bad_resolvers { "it does not answer" } else { "" };
                Answer::Resolvers(now.resolvers.iter().map(|r| (r.clone(), why.into())).collect())
            }
            Question::Fetch { pages, .. } => {
                if let Some(asked) = &now.asked {
                    asked();
                }
                let gone = |url: &str| now.unreachable.iter().any(|h| url.starts_with(&format!("http://{h}/")));
                let one = |p: &Page| {
                    let missing = gone(&p.url);
                    let step = Step {
                        url: p.url.clone(),
                        protocol: "HTTP/1.1".into(),
                        status: if missing { 404 } else { 200 },
                        reason: if missing { "Not Found" } else { "OK" }.into(),
                        headers: vec![("content-type".into(), "text/plain".into())],
                        content: if missing { String::new() } else { p.wanted.clone() },
                    };
                    Fetched { steps: vec![step], problem: missing.then(|| "The web server does not have it.".into()) }
                };
                Answer::Fetched(pages.iter().map(one).collect())
            }
            Question::Texts { texts, .. } => {
                let one = |t: &Text| match now.unreachable.contains(&t.zone) {
                    true => (vec![], Some("The name servers do not have it.".into())),
                    false => (vec![t.wanted.clone()], None),
                };
                Answer::Texts(texts.iter().map(one).collect())
            }
            Question::Records { name, .. } => {
                Answer::Records(now.records.get(name).cloned().or_else(|| now.records_default.clone()).flatten())
            }
            Question::Lookup { names, .. } => {
                Answer::Lookup(names.iter().map(|w| now.looked.get(&w.name).cloned()).collect())
            }
            Question::Web(web) => Answer::Web(match &now.web {
                Some(answer) => answer(web),
                None => Err("nothing answers there".into()),
            }),
            Question::Route(to) => {
                let hop = |address, milliseconds| Hop { address, milliseconds };
                Answer::Route(vec![hop(None, 0.0), hop(Some(*to), 12.5)], true)
            }
            Question::Obstacles => Answer::Obstacles { ipv6: now.obstacles.0, udp: now.obstacles.1 },
        })
    }
    fn health(&self, load: [f64; 3]) -> Health {
        health::health(load)
    }
    fn disks(&self) -> io::Result<Vec<Disk>> {
        Ok(locked(&self.now).disks.clone())
    }
    fn out_of_memory(&self) -> u64 {
        locked(&self.now).out_of_memory
    }
    fn needs_reboot(&self) -> NeedsReboot {
        locked(&self.now).needs_reboot.clone()
    }
    fn reboot(&self, force: bool) -> io::Result<()> {
        locked(&self.now).reboots.push(force);
        Ok(())
    }
    fn set_hostname(&self, name: &str) -> io::Result<()> {
        let mut now = locked(&self.now);
        if std::mem::take(&mut now.fail_hostname) {
            return Err(io::Error::other("told to fail"));
        }
        now.hostname = name.into();
        Ok(())
    }
    fn time_zone(&self) -> String {
        locked(&self.now).zone.clone()
    }
    fn time_zones(&self) -> Vec<String> {
        vec!["Europe/Athens".into(), "UTC".into()]
    }
    fn set_time_zone(&self, zone: &str) -> io::Result<()> {
        locked(&self.now).zone = zone.into();
        Ok(())
    }
    fn time_synchronised(&self) -> Option<bool> {
        Some(true)
    }
    fn resolvers(&self) -> Vec<String> {
        locked(&self.now).resolvers.clone()
    }
    fn set_resolvers(&self, servers: &[IpAddr]) -> Result<machine::Undo, NoChange> {
        let new = servers.iter().map(ToString::to_string).collect();
        let old = std::mem::replace(&mut locked(&self.now).resolvers, new);
        let now = self.now.clone();
        Ok(Box::new(move || {
            locked(&now).resolvers = old;
            Ok(())
        }))
    }
    fn answer_over_ipv6(&self, on: bool) -> io::Result<()> {
        locked(&self.now).panel_over_ipv6 = on;
        Ok(())
    }
    fn set_addresses(&self, all: &AllAddresses, gone: &[(IpAddr, Added)]) -> io::Result<()> {
        let mut now = locked(&self.now);
        if now.refuse_addresses {
            return Ok(());
        }
        now.addresses.retain(|f| !gone.iter().any(|(a, _)| f.address == *a) && !all.contains_key(&f.address));
        now.addresses.extend(all.iter().map(|(a, added)| Found {
            address: *a,
            prefix: added.prefix,
            // The kernel has labels for IPv4 only.
            interface: if a.is_ipv4() { format!("{}:pk", added.interface) } else { added.interface.clone() },
            up: true,
            outward: true,
        }));
        Ok(())
    }
    fn has_mail(&self) -> bool {
        true
    }
    fn send_message(&self, to: &str, text: &str) -> io::Result<()> {
        locked(&self.now).messages.push((to.into(), text.into()));
        Ok(())
    }
    fn log(&self, text: Option<String>, _: bool, _: u64, last: usize) -> io::Result<machine::LogPart> {
        let now = locked(&self.now);
        let fits = |e: &&Map<_, _>| text.as_ref().is_none_or(|t| Value::Object((*e).clone()).to_string().contains(t));
        let entries: Vec<_> = now.log.iter().filter(fits).cloned().collect();
        let more = entries.len().saturating_sub(last);
        Ok(machine::LogPart { entries: entries[more..].into(), left_out: vec![], more, debug: now.debug })
    }
    fn set_debug_log(&self, on: bool) -> io::Result<()> {
        locked(&self.now).debug = on;
        Ok(())
    }
}
