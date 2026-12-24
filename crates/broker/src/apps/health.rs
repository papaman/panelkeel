//! Looks after web applications: asks them in turns whether they answer,
//! remembers what was wrong, and starts one again if the administrator or the
//! customer allows it.

use super::web::StoredWebApp;
use super::*;
use crate::server::CONTACT;
use panelkeel_proto::webapps::{
    self, Action, Cause, Diagnosis, Flapping, Health, HealthChange, HealthSettings, Probe, State,
};

const DAY: i64 = 86400;
/// Of each application. The oldest go first.
const KEPT: usize = 100;
/// Past this many in a day, only more memory helps, which is a person's decision.
const MEMORY_IS_TOO_SMALL: usize = 3;
/// When this many are ill at once, and they are most, the reason is likely the server itself.
const MANY: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Record {
    last: Option<Health>,
    healthy_at: Option<i64>,
    incidents: Vec<Incident>,
    /// When it was started again from here.
    acted: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Incident {
    at: i64,
    cause: Cause,
    /// Whether a new start was the right answer.
    restart: bool,
}

impl Record {
    /// After a deploy. The incidents stay, for the administrator's list.
    pub(super) fn forget_last(&mut self) {
        self.last = None;
        self.healthy_at = None;
    }

    pub(super) fn shown(&self) -> Option<Health> {
        let day = |i: &&Incident| i.at > now() - DAY;
        let mut health = self.last.clone()?;
        health.incidents = self.incidents.iter().filter(day).count();
        health.memory_incidents = self.incidents.iter().filter(day).filter(|i| i.cause == Cause::OutOfMemory).count();
        Some(health)
    }
}

/// What is known about one application at the time of a check.
#[derive(Debug, Default)]
struct Facts {
    deployed: bool,
    deploying: bool,
    stopped: bool,
    /// Whether the account still has its domain.
    has_domain: bool,
    has_program: bool,
    /// Whether it was healthy since its last deploy.
    was_healthy: bool,
    memory_incidents: usize,
    report: Option<Report>,
    probe: Option<Probe>,
}

fn judge(f: &Facts) -> (Cause, State, Action) {
    use self::{Action as A, Cause as C, State as S};
    if f.deploying {
        return (C::Deploying, S::Pending, A::None);
    }
    if !f.deployed {
        return (C::NeverDeployed, S::Pending, A::None);
    }
    if f.stopped {
        return (C::StoppedByUser, S::Stopped, A::None);
    }
    if !f.has_domain {
        return (C::MissingInclude, S::NeedsAttention, A::Notify);
    }
    if f.has_program {
        let Some(r) = &f.report else { return (C::Unknown, S::Unknown, A::None) };
        match &r.status {
            AppStatus::Running => {}
            AppStatus::Failed(_) => {
                return if r.signal == Some(9) && r.out_of_memory.is_some_and(|n| n > 0) {
                    if f.memory_incidents >= MEMORY_IS_TOO_SMALL {
                        (C::OutOfMemory, S::NeedsAttention, A::Notify)
                    } else {
                        (C::OutOfMemory, S::Recovering, A::Restart)
                    }
                } else if !f.was_healthy && !r.answered {
                    // Another start would end in the same way.
                    (C::CrashOnBoot, S::NeedsAttention, A::Notify)
                } else {
                    (C::Dead, S::Recovering, A::Restart)
                };
            }
            // On its way.
            _ => return (C::Unknown, S::Unknown, A::None),
        }
        match f.probe.as_ref().and_then(|p| p.listening) {
            Some(true) => {}
            Some(false) => return (C::Wedged, S::Recovering, A::Restart),
            None => return (C::Unknown, S::Unknown, A::None),
        }
    }
    match &f.probe {
        None => (C::Unknown, S::Unknown, A::None),
        Some(Probe { status: Some(s), .. }) if *s < 500 => (C::Healthy, S::Healthy, A::None),
        Some(Probe { status: Some(_), .. }) => (C::AppError, S::NeedsAttention, A::Notify),
        Some(_) => (C::PublicUnreachable, S::Unreachable, A::Notify),
    }
}

impl<S: system::System> Inner<S> {
    fn facts(&self, user: &str, a: &StoredWebApp, probe: Option<Probe>) -> Facts {
        let live = a.live.as_ref();
        let has = |d: &String| crate::domains::websites(self, user).iter().any(|w| w.names().contains(d));
        Facts {
            deployed: live.is_some(),
            deploying: a.pending.is_some() || self.deploying(user, a.id).is_some(),
            stopped: a.stopped,
            has_domain: live.is_some_and(|l| has(&l.domain)),
            has_program: a.is_live_program(),
            was_healthy: a.health.healthy_at.is_some_and(|at| live.is_some_and(|l| at >= l.at)),
            memory_incidents: a.health.shown().map_or(0, |h| h.memory_incidents),
            report: self.report(a).cloned(),
            probe,
        }
    }

    /// The health of an application, with its record changed to match.
    fn check(&self, user: &str, a: &StoredWebApp, probe: Option<Probe>, count: bool) -> (Record, Health) {
        let facts = self.facts(user, a, probe);
        let (cause, state, action) = judge(&facts);
        let mut record = a.health.clone();
        let at = now();
        if state == State::Healthy {
            record.healthy_at = Some(at);
        }
        if count && [State::Recovering, State::NeedsAttention, State::Unreachable].contains(&state) {
            record.incidents.push(Incident { at, cause, restart: action == Action::Restart });
            let much = record.incidents.len().saturating_sub(KEPT);
            record.incidents.drain(..much);
        }
        record.last = Some(Health {
            state,
            cause,
            action,
            checked_at: at,
            healthy_at: record.healthy_at,
            restarts: facts.report.map(|r| r.restarts),
            incidents: 0,
            memory_incidents: 0,
        });
        let health = record.shown().unwrap_or_else(|| unreachable!("it was set above"));
        (record, health)
    }

    /// What a check has to ask: the address, and the socket of a program that says it runs.
    fn question_for(&self, user: &str, a: &StoredWebApp, home: &str) -> Option<(String, Option<String>)> {
        let facts = self.facts(user, a, None);
        let live = a.live.as_ref().filter(|_| facts.has_domain && !facts.stopped && !facts.deploying)?;
        let runs = facts.report.is_some_and(|r| r.status == AppStatus::Running);
        if facts.has_program && !runs {
            return None;
        }
        let scheme = if self.is_secure(user, &live.domain) { "https" } else { "http" };
        Some((format!("{scheme}://{}/", live.domain), facts.has_program.then(|| a.own_socket(home))))
    }

    pub(super) fn set_web_health(&mut self, c: HealthChange) -> Result<HealthSettings, Failure> {
        if serde_json::to_value(&c)
            .is_ok_and(|v| v == serde_json::to_value(HealthChange::default()).unwrap_or_default())
        {
            return reject("Say which setting to change.");
        }
        let within = |name: &str, value: Option<u32>, range: std::ops::RangeInclusive<u32>| match value {
            Some(v) if !range.contains(&v) => {
                reject(format!("“{name}” must be from {} to {}.", range.start(), range.end()))
            }
            _ => Ok(()),
        };
        within("cooldown", c.cooldown, 60..=86400)?;
        within("daily_cap", c.daily_cap, 1..=1000)?;
        within("sweep_interval", c.sweep_interval, 300..=86400)?;
        if let Some(t) = c.notify_target.as_deref().filter(|t| !t.is_empty() && *t != "root")
            && self.account(t).is_err()
        {
            validate::email(t)
                .map_err(|_| Failure::Rejected("“notify_target” must be an account or an email address.".into()))?;
        }
        let mut new = self.store.state.apps.web.health.clone();
        new.auto_recovery = c.auto_recovery.unwrap_or(new.auto_recovery);
        new.cooldown = c.cooldown.unwrap_or(new.cooldown);
        new.daily_cap = c.daily_cap.unwrap_or(new.daily_cap);
        new.notify_admin = c.notify_admin.unwrap_or(new.notify_admin);
        new.notify_target = c.notify_target.unwrap_or(new.notify_target);
        new.sweep_interval = c.sweep_interval.unwrap_or(new.sweep_interval);
        let saved = new.clone();
        self.store.update(|s| s.apps.web.health = saved).map_err(internal("save the settings"))?;
        Ok(new)
    }

    pub(super) fn flapping(&self, days: u32, limit: usize) -> Result<Vec<Flapping>, Failure> {
        if !(1..=90).contains(&days) || !(1..=500).contains(&limit) {
            return reject("“days” must be from 1 to 90, and “limit” from 1 to 500.");
        }
        let since = now() - i64::from(days) * DAY;
        let mut all = Vec::new();
        for (user, mine) in &self.store.state.apps.accounts {
            for a in mine.web.values() {
                let found: Vec<&Incident> = a.health.incidents.iter().filter(|i| i.at >= since).collect();
                let Some(last) = found.last() else { continue };
                let mut causes = BTreeMap::new();
                found.iter().for_each(|i| *causes.entry(i.cause).or_insert(0) += 1);
                all.push(Flapping {
                    account: user.clone(),
                    app: a.name.clone(),
                    domain: a.live.as_ref().map_or(&a.domain, |l| &l.domain).clone(),
                    incidents: found.len(),
                    restarts_recommended: found.iter().filter(|i| i.restart).count(),
                    causes,
                    last_cause: last.cause,
                    last_seen: last.at,
                    truncated: a.health.incidents.len() >= KEPT,
                });
            }
        }
        all.sort_by(|a, b| {
            let key = |f: &Flapping| {
                (std::cmp::Reverse((f.restarts_recommended, f.incidents)), f.account.clone(), f.app.clone())
            };
            key(a).cmp(&key(b))
        });
        all.truncate(limit);
        Ok(all)
    }

    /// Starts applications again whose check asks for it, and tells the administrator if most are ill.
    fn recover(&mut self) {
        let settings = self.store.state.apps.web.health.clone();
        let at = now();
        let (mut checked, mut ill, mut wanted) = (0, 0, Vec::new());
        for (user, mine) in &self.store.state.apps.accounts {
            for a in mine.web.values() {
                let Some(h) = &a.health.last else { continue };
                if a.live.is_none() || a.stopped || a.auto_recovery == Some(false) {
                    continue;
                }
                checked += 1;
                ill += usize::from([State::Recovering, State::NeedsAttention, State::Unreachable].contains(&h.state));
                let today = a.health.acted.iter().filter(|t| **t > at - DAY).count();
                let rested = a.health.acted.last().is_none_or(|t| *t <= at - i64::from(settings.cooldown));
                if h.action == Action::Restart
                    && a.auto_recovery.unwrap_or(settings.auto_recovery)
                    && rested
                    && today < settings.daily_cap as usize
                {
                    wanted.push((user.clone(), a.id));
                }
            }
        }
        if ill >= MANY && ill * 2 > checked {
            panelkeel_log::warn!("{ill} of {checked} web applications are ill, so none is started again automatically");
            if settings.notify_admin && !self.apps.alarmed {
                let to = self.alarm_addresses(&settings.notify_target);
                self.send_to(
                    &to,
                    "Many web applications are not healthy",
                    &format!(
                        "{ill} of {checked} web applications on this server are not healthy. When most fail at once, the \
                         reason is often the server itself. Until fewer do, none is started again automatically.\n"
                    ),
                );
            }
            self.apps.alarmed = true;
            return;
        }
        self.apps.alarmed = false;
        if wanted.is_empty() {
            return;
        }
        for (user, id) in wanted {
            panelkeel_log::info!("web application {id} of {user} is started again");
            let saved = self.save_apps(&user, |m, _| {
                if let Some(a) = m.web.get_mut(&id) {
                    a.generation += 1;
                    a.health.acted.retain(|t| *t > at - DAY);
                    a.health.acted.push(at);
                }
            });
            if let Err(e) = saved {
                panelkeel_log::error!("the new start of a web application was not saved: {e:?}");
            }
        }
        self.push();
    }

    fn alarm_addresses(&self, target: &str) -> Vec<String> {
        if let Ok(a) = self.account(target) {
            return vec![a.contact_email.clone()].into_iter().filter(|a| !a.is_empty()).collect();
        }
        if target.contains('@') {
            return vec![target.into()];
        }
        let contact = self.store.state.settings.text(&CONTACT);
        vec![if contact.is_empty() { "root".into() } else { contact.to_owned() }]
    }
}

impl<S: system::System> Panel<S> {
    /// How long to wait between two rounds.
    pub fn web_check_interval(&self) -> Duration {
        Duration::from_secs(self.lock().store.state.apps.web.health.sweep_interval.into())
    }

    /// One round of checks of all applications, one account after the other.
    pub fn check_web_apps(&self) {
        let users: Vec<String> = {
            let p = self.lock();
            let has = |m: &Mine| m.web.values().any(|a| a.live.is_some());
            p.store.state.apps.accounts.iter().filter(|(_, m)| has(m)).map(|(u, _)| u.clone()).collect()
        };
        if users.is_empty() {
            return;
        }
        self.tend_apps();
        for user in &users {
            self.check_account(user);
        }
        self.lock().recover();
        self.deliver();
    }

    fn check_account(&self, user: &str) {
        let mut questions = Vec::new();
        {
            let p = self.lock();
            // A suspended account has nothing to check.
            let (Ok(_), Ok(a), Some(mine)) = (p.who(user), p.account(user), p.mine(user)) else { return };
            for w in mine.web.values().filter(|w| w.live.is_some() && w.auto_recovery != Some(false)) {
                questions.push((w.id, w.generation, p.question_for(user, w, &a.home)));
            }
        }
        let asked: Vec<_> = questions.iter().filter_map(|q| q.2.clone()).collect();
        let mut answers = Vec::new();
        if !asked.is_empty() {
            match self.as_customer(user, webapps::Job::Probe(asked)) {
                Ok(webapps::Found::Probes(all)) => answers = all,
                other => panelkeel_log::warn!("the web applications of {user} were not checked: {:?}", other.err()),
            }
        }
        let mut answers = answers.into_iter();
        let mut p = self.lock();
        let mut records = Vec::new();
        for (id, generation, question) in questions {
            let probe = question.and_then(|_| answers.next());
            // One that changed meanwhile is for the next round.
            let Some(a) = p.mine(user).and_then(|m| m.web.get(&id)).filter(|a| a.generation == generation) else {
                continue;
            };
            records.push((id, p.check(user, a, probe, true).0));
        }
        let saved = p.save_apps(user, |m, _| {
            for (id, record) in records {
                m.web.entry(id).and_modify(|a| a.health = record);
            }
        });
        if let Err(e) = saved {
            panelkeel_log::error!("the health of web applications was not saved: {e:?}");
        }
    }

    /// A check that somebody asked for. It changes nothing but the record, and is not counted.
    pub(super) fn diagnose_web(&self, user: &str, name: &str) -> Result<Diagnosis, Failure> {
        let question = {
            let p = self.lock();
            p.who(user)?;
            p.question_for(user, p.web_app(user, name)?, &p.account(user)?.home)
        };
        let probe = match question {
            None => None,
            Some(q) => match self.as_customer(user, webapps::Job::Probe(vec![q]))? {
                webapps::Found::Probes(mut all) => all.pop().map(|p| Probe { error: p.error.map(|e| tidy(&e)), ..p }),
                _ => return Err(strange()),
            },
        };
        let mut p = self.lock();
        let a = p.web_app(user, name)?.clone();
        let (record, health) = p.check(user, &a, probe.clone(), false);
        p.save_apps(user, |m, _| {
            m.web.entry(a.id).and_modify(|w| w.health = record);
        })?;
        let domain = a.live.as_ref().map_or(&a.domain, |l| &l.domain).clone();
        Ok(Diagnosis {
            secure: p.is_secure(user, &domain),
            name: a.name.clone(),
            domain,
            health,
            program: a.is_live_program().then(|| p.report(&a).cloned()).flatten(),
            probe,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_fault_gets_its_own_name() {
        let running = |listening, status| Facts {
            deployed: true,
            has_domain: true,
            has_program: true,
            report: Some(Report { status: AppStatus::Running, answered: true, ..Report::default() }),
            probe: Some(Probe { listening: Some(listening), status, error: None }),
            ..Facts::default()
        };
        let failed = |answered, signal, out_of_memory| Facts {
            report: Some(Report {
                status: AppStatus::Failed("x".into()),
                answered,
                signal,
                out_of_memory,
                ..Report::default()
            }),
            ..running(false, None)
        };
        let cause = |f: Facts| judge(&f).0;
        assert_eq!(judge(&running(true, Some(404))), (Cause::Healthy, State::Healthy, Action::None));
        assert_eq!(cause(running(true, Some(500))), Cause::AppError);
        assert_eq!(judge(&running(true, None)), (Cause::PublicUnreachable, State::Unreachable, Action::Notify));
        assert_eq!(judge(&running(false, None)), (Cause::Wedged, State::Recovering, Action::Restart));
        assert_eq!(judge(&failed(false, None, None)), (Cause::CrashOnBoot, State::NeedsAttention, Action::Notify));
        assert_eq!(judge(&failed(true, None, None)), (Cause::Dead, State::Recovering, Action::Restart));
        assert_eq!(cause(failed(true, Some(9), Some(1))), Cause::OutOfMemory);
        // Ended by somebody, not by the kernel.
        assert_eq!(cause(failed(true, Some(9), Some(0))), Cause::Dead);
        let often = Facts { memory_incidents: 3, ..failed(true, Some(9), Some(1)) };
        assert_eq!(judge(&often).2, Action::Notify);
        assert_eq!(cause(Facts { has_domain: false, ..running(true, Some(200)) }), Cause::MissingInclude);
        assert_eq!(cause(Facts { stopped: true, ..running(false, None) }), Cause::StoppedByUser);
        assert_eq!(cause(Facts { deploying: true, ..running(false, None) }), Cause::Deploying);
        assert_eq!(cause(Facts::default()), Cause::NeverDeployed);
        assert_eq!(cause(Facts { report: None, ..running(true, Some(200)) }), Cause::Unknown);
        // Without a program, only visitors count.
        let pages = Facts { has_program: false, report: None, ..running(false, Some(200)) };
        assert_eq!(cause(pages), Cause::Healthy);
    }
}
