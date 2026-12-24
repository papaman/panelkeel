//! Around automatic certificates: what each try did, who hears about it, and the administrator's choices.

use super::*;
use panelkeel_proto::server::Importance;

/// The documented names with their documented defaults. For one of them no default is documented;
/// it follows the others.
const OPTIONS: [(&str, bool); 13] = [
    (CLOBBER, false),
    ("notify_autossl_expiry", true),
    ("notify_autossl_expiry_coverage", true),
    ("notify_autossl_expiry_coverage_user", true),
    ("notify_autossl_expiry_user", true),
    ("notify_autossl_renewal", true),
    ("notify_autossl_renewal_coverage", true),
    ("notify_autossl_renewal_coverage_reduced", true),
    ("notify_autossl_renewal_coverage_reduced_user", true),
    ("notify_autossl_renewal_coverage_user", true),
    ("notify_autossl_renewal_uncovered_domains", true),
    ("notify_autossl_renewal_uncovered_domains_user", true),
    ("notify_autossl_renewal_user", true),
];
pub(super) const CLOBBER: &str = "clobber_externally_signed";
/// Older ones are deleted.
const MOST_LOGS: usize = 1000;
const TIME: &str = "%Y-%m-%dT%H:%M:%S%.3fZ";

/// One try to get a certificate for one website, as it is on disk.
#[derive(Debug, Serialize, Deserialize)]
struct Log {
    user: String,
    provider: String,
    pid: u32,
    finished: bool,
    lines: Vec<LogLine>,
}

/// A message about an automatic certificate, for the administrator and for the account's owner.
pub(crate) struct Mail {
    pub to: Option<String>,
    pub subject: String,
    pub text: String,
}

/// The documented name of an authority.
pub(super) fn provider_name(directory: &str) -> &'static str {
    if directory.contains(".api.letsencrypt.org/") { "LetsEncrypt" } else { "ACME" }
}

fn stamp() -> String {
    chrono::Utc::now().format(TIME).to_string()
}

impl State {
    fn option(&self, name: &str) -> bool {
        let default = OPTIONS.iter().any(|(n, default)| *n == name && *default);
        self.options.get(name).copied().unwrap_or(default)
    }

    /// Whether customers get this kind of message, if they want it.
    pub(crate) fn tells_customers(&self, name: &str) -> bool {
        self.option(&format!("{name}_user"))
    }

    /// Whether certificates that customers bought may be replaced shortly before they end.
    pub(super) fn may_replace_bought(&self) -> bool {
        self.option(CLOBBER)
    }

    fn options(&self) -> BTreeMap<String, bool> {
        OPTIONS.iter().map(|(name, _)| (name.to_string(), self.option(name))).collect()
    }
}

/// What an installed certificate was before a try, to say afterwards what changed.
pub(super) struct Before(Option<CertificateInfo>);

impl<S: system::System> Inner<S> {
    fn write_log(&mut self, start: &str, log: &Log) -> io::Result<()> {
        let text = serde_json::to_string(log).map_err(io::Error::other)?;
        self.system.keep(disk::LOGS, start, Some(&text))
    }

    /// Begins the log of a try. A log that cannot be written stops no certificate.
    pub(super) fn begin_log(&mut self, work: &Work) -> String {
        let start = stamp();
        let (pid, provider) = self.agent().map_or((0, "ACME"), |a| (a.pid, provider_name(&a.provider.directory)));
        let line = |text: String, indent| LogLine { at: start.clone(), text, indent, tone: Tone::Out, pid };
        let mut lines = vec![line(format!("The website {} of {} needs a certificate.", work.site, work.user), 0)];
        lines.extend(work.names.iter().map(|n| line(n.clone(), 1)));
        let log = Log { user: work.user.clone(), provider: provider.into(), pid, finished: false, lines };
        let done = self.write_log(&start, &log).and_then(|()| {
            let old = self.system.kept(disk::LOGS)?;
            for file in old.iter().take(old.len().saturating_sub(MOST_LOGS)) {
                self.system.keep(disk::LOGS, &file.name, None)?;
            }
            Ok(())
        });
        if let Err(e) = done {
            panelkeel_log::error!("the log of an automatic certificate could not be written: {e}");
        }
        start
    }

    pub(super) fn end_log(&mut self, start: &str, problems: &[DatedProblem], installed: bool) {
        let file = self.system.kept(disk::LOGS).ok().and_then(|all| all.into_iter().find(|f| f.name == start));
        let Some(mut log) = file.and_then(|f| serde_json::from_str::<Log>(&f.text).ok()) else { return };
        let (at, pid) = (stamp(), log.pid);
        let line = |text: String, indent, tone| LogLine { at: at.clone(), text, indent, tone, pid };
        log.lines.extend(problems.iter().map(|p| line(format!("{}: {}", p.domain, p.text), 1, Tone::Warn)));
        log.lines.push(match installed {
            true => line("The new certificate is installed.".into(), 0, Tone::Success),
            false => line("There is no new certificate. The next try waits longer.".into(), 0, Tone::Failure),
        });
        log.finished = true;
        if let Err(e) = self.write_log(start, &log) {
            panelkeel_log::error!("the log of an automatic certificate could not be written: {e}");
        }
    }

    pub(super) fn before_try(&self, user: &str, site: &str) -> Before {
        let info = self.storage(user).installed(site).and_then(|(_, c)| c.info(user, true));
        Before(info.filter(|c| c.automatic))
    }

    /// What the administrator and the owner should hear about the end of a try.
    pub(super) fn certificate_notices(
        &mut self,
        user: &str,
        site: &str,
        Before(old): Before,
        installed: bool,
    ) -> Vec<Mail> {
        let Some(old) = old else { return vec![] };
        let storage = self.storage(user);
        let new = storage.installed(site).and_then(|(_, c)| c.info(user, true));
        let check = storage.check(site);
        let covered = |c: &CertificateInfo, n: &String| c.domains.iter().any(|d| covers(d, n));
        let website = domains::websites(self, user).into_iter().find(|w| w.name == site);
        // Domains that left the website are no loss.
        let names = website.as_ref().map(|w| w.names()).unwrap_or_default();
        // Not every domain has mail here, so these only count once they had a certificate.
        let mail = website.as_ref().map(|w| self.mail_names(user, w)).unwrap_or_default();
        let secured: Vec<&String> = names.iter().chain(&mail).filter(|n| covered(&old, n)).collect();
        let until = |c: &CertificateInfo| {
            chrono::DateTime::from_timestamp(c.not_after, 0)
                .unwrap_or_default()
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        };
        let list = |all: &[&String]| all.iter().map(|n| format!("  {n}\n")).collect::<String>();
        let mut told: Vec<(&str, String, String)> = vec![];
        if let (true, Some(new)) = (installed, &new) {
            let end = until(new);
            told.push((
                "notify_autossl_renewal",
                format!("The certificate of {site} was renewed"),
                format!("The website {site} has a new certificate. It is valid until {end}."),
            ));
            let lost: Vec<&String> = secured.iter().copied().filter(|n| !covered(new, n)).collect();
            if !lost.is_empty() {
                told.push((
                    "notify_autossl_renewal_coverage_reduced",
                    format!("The new certificate of {site} lacks names"),
                    format!(
                        "These names were in the previous certificate and are not in the new one:\n\n{}",
                        list(&lost)
                    ),
                ));
            }
            let missing: Vec<&String> = names.iter().filter(|n| !covered(new, n) && !lost.contains(n)).collect();
            if !missing.is_empty() {
                told.push((
                    "notify_autossl_renewal_uncovered_domains",
                    format!("The certificate of {site} does not cover every name"),
                    format!("Browsers warn visitors who open the website under these names:\n\n{}", list(&missing)),
                ));
            }
        } else {
            let why: String = check.problems.iter().map(|p| format!("  {}: {}\n", p.domain, p.text)).collect();
            let failing: Vec<&String> =
                secured.iter().copied().filter(|n| check.problems.iter().any(|p| p.domain == **n)).collect();
            let left = old.not_after - now();
            if left <= 0 {
                told.push((
                    "notify_autossl_expiry",
                    format!("The certificate of {site} has expired"),
                    format!(
                        "It ended on {}, and there is no new one. Browsers warn visitors now.\n\n{why}",
                        until(&old)
                    ),
                ));
            } else if !failing.is_empty() {
                let due = left < (old.not_after - old.not_before) / 3;
                let (name, end) = if due {
                    ("notify_autossl_expiry_coverage", format!("The certificate ends on {}.", until(&old)))
                } else {
                    ("notify_autossl_renewal_coverage", "The certificate is not due for renewal yet.".to_owned())
                };
                told.push((
                    name,
                    format!("Names of {site} will lose their certificate"),
                    format!("These names have a certificate now, but could not be validated again:\n\n{why}\n{end}"),
                ));
            }
        }
        // A failure repeats every day, but its message does not.
        let kind = if installed { None } else { told.first().map(|(name, ..)| name.to_string()) };
        let repeated = kind.is_some() && check.told == kind;
        if check.told != kind && self.change_check(user, site, |c| c.told = kind).is_err() {
            return vec![];
        }
        if repeated {
            return vec![];
        }
        let contacts = self.contacts(user).unwrap_or_default();
        let options = &self.store.state.ssl;
        let mut all = vec![];
        let of_end = self.store.state.settings.flag(&super::stored::TELL_OF_END);
        for (name, subject, text) in told {
            if !of_end && name.starts_with("notify_autossl_expiry") {
                continue;
            }
            if options.option(name) {
                let text = format!("Account: {user}\n\n{text}");
                all.push(Mail { to: None, subject: subject.clone(), text });
            }
            // Both must want it: the administrator for all customers, and this customer.
            if options.tells_customers(name) && self.wants(user, name) {
                let mail = |to: &String| Mail { to: Some(to.clone()), subject: subject.clone(), text: text.clone() };
                all.extend(contacts.iter().map(mail));
            }
        }
        all
    }
}

impl<S: system::System> Panel<S> {
    /// Runs without the lock, because sending can take a while.
    pub(super) fn send_notices(&self, all: Vec<Mail>) {
        for m in all {
            self.send_notice(m.to, Importance::Medium, &m.subject, &m.text);
        }
    }
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    if let Op::AutoProgress { user } = &op {
        caller.may_use(user)?;
        inner.account(user)?;
        let running = inner.agent().is_ok();
        // Undocumented: a check that was asked for and has not begun counts too, so
        // that somebody who waits for the end does not see one before the beginning.
        let busy = |c: &Check| running && (c.requested || !c.granted.is_empty() && c.next > now());
        return Ok(Reply::Flag(inner.storage(user).sites.values().any(|s| busy(&s.check))));
    }
    // The public privilege chart does not list these functions, so only full administrators may use them.
    caller.need("all")?;
    match op {
        Op::AutoSchedule => {
            inner.agent()?;
            Ok(Reply::Next((now() / 60 + 1) * 60))
        }
        Op::AutoLogs => {
            let all = inner.system.kept(disk::LOGS).map_err(internal("read the logs"))?;
            let heads = all.into_iter().rev().filter_map(|f| {
                let log: Log = serde_json::from_str(&f.text).ok()?;
                // A try whose program stopped never gets an end.
                let in_progress = !log.finished && now() - f.changed < LEASE;
                Some(LogHead { start: f.name, user: log.user, in_progress, provider: log.provider })
            });
            Ok(Reply::Logs(heads.collect()))
        }
        Op::AutoLog { start } => {
            let all = inner.system.kept(disk::LOGS).map_err(internal("read the log"))?;
            let file = all.into_iter().find(|f| f.name == start);
            let log = file.and_then(|f| serde_json::from_str::<Log>(&f.text).ok());
            log.map_or_else(|| reject("There is no log with this start time."), |l| Ok(Reply::Log(l.lines)))
        }
        Op::AutoOptions => Ok(Reply::Options(inner.store.state.ssl.options())),
        Op::SetAutoOptions { values, reset } => {
            if let Some(other) = values.keys().find(|k| !OPTIONS.iter().any(|(n, _)| n == k)) {
                return reject(format!("There is no option “{}”.", other.escape_debug()));
            }
            let save = inner.store.update(|s| {
                if reset {
                    s.ssl.options.clear();
                }
                s.ssl.options.extend(values);
            });
            save.map_err(internal("save the change"))?;
            Ok(Reply::Options(inner.store.state.ssl.options()))
        }
        Op::AutoRegister { provider } => {
            let name = provider_name(&inner.agent()?.provider.directory);
            if name != provider {
                return reject(format!("The provider in use is {name}, not “{}”.", provider.escape_debug()));
            }
            if let Some(agent) = &mut inner.autossl {
                agent.register = true;
            }
            Ok(Reply::Done)
        }
        _ => Err(Failure::AccessDenied),
    }
}
