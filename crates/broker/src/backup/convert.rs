//! Turns an addon domain into an account of its own.
//!
//! The settings move with the parts' own copies for backups, through the rules
//! for new ones. Files, messages and copied databases stay in the old account
//! too, so nothing is lost if the result is not as expected.

use super::archive::Reader;
use super::jobs::Work;
use super::{Move, Notes, pack, problem, reason, restore, tools};
use crate::session::How;
use crate::{Caller, Inner, Panel, calendars, db, dns, domains, ftp, internal, mail, now, people, reject, resellers};
use crate::{ssl, system, web, webdisk};
use panelkeel_proto::backup::Outcome;
use panelkeel_proto::convert::*;
use panelkeel_proto::resellers::Op as Reseller;
use panelkeel_proto::{Failure, Limits, Op as AnyOp, web::Op as Web};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Stdio;

const REMEMBERED: usize = 100;
const PRIVILEGE: &str = "rearrange-accts";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct State {
    last: u64,
    all: Vec<Stored>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    job: Conversion,
    order: Start,
    /// Who asked. Their privileges and limits are looked up again when the work begins.
    by: String,
    /// Set from the moment the domain leaves the old account until all of it is
    /// in the new one, so that a stop in between loses nothing.
    rescue: Option<Box<Saved>>,
    /// Went on once after a stop. A second stop is not a coincidence.
    #[serde(default)]
    resumed: bool,
}

/// Everything about the domain that goes when it is removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Saved {
    addon: domains::copy::Addon,
    dns: dns::copy::Copy,
    dynamic: Vec<dns::dynamic::Stored>,
    ssl: ssl::copy::Copy,
    mail: mail::copy::Copy,
    ftp: BTreeMap<String, ftp::Stored>,
    #[serde(default)]
    web_disk: BTreeMap<String, webdisk::Stored>,
    #[serde(default)]
    people: people::People,
    #[serde(default)]
    shares: Vec<panelkeel_proto::calendars::Share>,
    /// Since when the account had the names, so that it finds its old messages in the log again.
    #[serde(default)]
    since: BTreeMap<String, i64>,
    php: Option<String>,
    /// Of the old account.
    limits: Limits,
}

impl State {
    pub(super) fn is_running(&self) -> bool {
        self.all.iter().any(|s| s.job.stage == Stage::Running)
    }

    /// Whether a domain is leaving the account, or arriving in it.
    pub(super) fn at_work(&self, user: &str) -> bool {
        let open = |s: &&Stored| matches!(s.job.stage, Stage::Queued | Stage::Running);
        self.all.iter().filter(open).any(|s| s.job.source == user || s.job.target == user)
    }
}

fn allowed(caller: &Caller, account: &str) -> bool {
    caller.manages(account)
}

/// What the caller may convert. The privilege is checked before.
fn addon<S: system::System>(p: &Inner<S>, caller: &Caller, domain: &str) -> Result<domains::copy::Addon, Failure> {
    let domain = crate::validate::domain(domain).map_err(Failure::Rejected)?;
    match domains::copy::addons(p).into_iter().find(|a| a.domain == domain && allowed(caller, &a.account)) {
        Some(a) => Ok(a),
        None => reject(format!("There is no addon domain “{domain}”.")),
    }
}

fn describe<S: system::System>(p: &Inner<S>, a: &domains::copy::Addon) -> Result<AddonDomain, Failure> {
    let account = p.account(&a.account)?;
    Ok(AddonDomain {
        domain: a.domain.clone(),
        account: a.account.clone(),
        owner: account.owner.clone(),
        subdomain: a.carrier.clone(),
        docroot: format!("{}/{}", account.home, a.docroot),
        ip: account.ip.clone(),
    })
}

/// Why this domain cannot leave its account now.
fn obstacle<S: system::System>(p: &mut Inner<S>, a: &domains::copy::Addon) -> Result<(), Failure> {
    crate::nodes::mail_is_here(p, &a.account, "a domain becomes an account of its own")?;
    let state = &p.store.state;
    if p.account(&a.account)?.suspension.is_some() {
        return reject("The account is suspended. Unsuspend it first.");
    }
    if !a.subdomains.is_empty() {
        return reject(format!("First remove the subdomains of this domain: {}.", a.subdomains.join(", ")));
    }
    if let Some(app) = crate::apps::web::on_domain(state, &a.account, &[&a.domain, &a.carrier]) {
        return reject(format!(
            "The domain belongs to the web application “{app}”, which cannot move. Delete it first."
        ));
    }
    let others = domains::names(state, &a.account);
    if let Some(n) = others.iter().find(|n| domains::below(&a.domain, n) || domains::below(n, &a.domain)) {
        return reject(format!("The domain and {n} belong together, so they cannot be in two accounts."));
    }
    let zone = state.dns.zones.get(&a.domain);
    if zone.is_some_and(|z| z.owner != a.account) {
        return reject("The DNS zone of the domain does not belong to the account.");
    }
    if p.mail_of(&a.account).lists.iter().any(|l| mail::copy::at(l, &a.domain)) {
        return reject("The domain has mailing lists, which cannot move. Delete them first.");
    }
    // The registrar names the old keys, and with new ones nobody would find the domain.
    if zone.is_some() && p.system.can_sign() {
        let signing = p.system.signing(&a.domain).map_err(internal("look for signing keys"))?;
        if !signing.keys.is_empty() {
            return reject("The zone is signed. Remove the DS record at the registrar, then turn DNSSEC off.");
        }
    }
    Ok(())
}

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    caller.need(PRIVILEGE)?;
    match op {
        Op::Domains => {
            let all = domains::copy::addons(p);
            let mine = all.iter().filter(|a| allowed(caller, &a.account));
            mine.map(|a| describe(p, a)).collect::<Result<_, _>>().map(Reply::Domains)
        }
        Op::Details { domain } => {
            let a = addon(p, caller, &domain)?;
            let obstacle = obstacle(p, &a).err().map(|e| reason(&e)).unwrap_or_default();
            let count = mail::copy::of_domain(p, &a.account, &a.domain).counts();
            Ok(Reply::Details(Box::new(Details {
                certificate: ssl::copy::of_website(p, &a.account, &a.carrier, &a.domain).is_installed(),
                shared_ip: p.account(&a.account)?.ip == p.store.state.shared_ip,
                mailboxes: count.boxes,
                forwarders: count.forwarders,
                domain_forwarders: count.domain_forwarders,
                responders: count.responders,
                obstacle,
                databases: db::copy::names(p, &a.account),
                database_users: db::copy::users(p, &a.account),
                addon: describe(p, &a)?,
            })))
        }
        Op::Start(order) => start(p, caller, *order).map(Reply::Started),
        Op::Jobs { ids } => {
            let seen = |s: &&Stored| allowed(caller, &s.job.source) || s.by == caller.user;
            let all = p.store.state.backup.conversions.all.iter().filter(seen).map(|s| s.job.clone());
            let found: Vec<Conversion> = all.filter(|j| ids.is_empty() || ids.contains(&j.id)).collect();
            if let Some(id) = ids.iter().find(|id| !found.iter().any(|j| j.id == **id)) {
                return reject(format!("There is no conversion with the number {id}."));
            }
            Ok(Reply::Conversions(found))
        }
    }
}

/// Everything that can be known before anything has changed.
fn check<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    order: &Start,
) -> Result<(domains::copy::Addon, Start), Failure> {
    caller.need(PRIVILEGE)?;
    caller.need("create-acct")?;
    let a = addon(p, caller, &order.domain)?;
    obstacle(p, &a)?;
    p.check_username(&order.username)?;
    let package = resellers::find_package(&p.store.state, caller, &order.package)?;
    let mut order = Start { domain: a.domain.clone(), package, ..order.clone() };
    let mut wanted: Vec<&String> = order.copy_databases.iter().map(|(old, _)| old).collect();
    wanted.extend(&order.move_databases);
    for (i, name) in wanted.iter().enumerate() {
        p.db().database(&a.account, name)?;
        if wanted[..i].contains(name) {
            return reject(format!("The database “{name}” is named twice."));
        }
    }
    let boxes = mail::copy::of_domain(p, &a.account, &a.domain).counts().boxes;
    if p.package(&order.package)?.email_accounts.is_some_and(|most| boxes > most) {
        return reject(format!("The package “{}” does not allow the {boxes} mailboxes of the domain.", order.package));
    }
    let most = p.package(&order.package)?.databases;
    if most.is_some_and(|m| wanted.len() as u64 > m) {
        return reject(format!("The package “{}” does not allow that many databases.", order.package));
    }
    for user in &order.move_users {
        p.db().user(&a.account, user)?;
    }
    let mut names = vec![];
    for (_, new) in &mut order.copy_databases {
        *new = p.new_database_name(&order.username, new, Some(16))?;
        if names.contains(new) {
            return reject(format!("Two copies would have the name “{new}”."));
        }
        names.push(new.clone());
    }
    order.move_users.sort();
    order.move_users.dedup();
    Ok((a, order))
}

fn start<S: system::System>(p: &mut Inner<S>, caller: &Caller, order: Start) -> Result<u64, Failure> {
    let (a, order) = check(p, caller, &order)?;
    let open = |s: &&Stored| matches!(s.job.stage, Stage::Queued | Stage::Running);
    let mut waiting = p.store.state.backup.conversions.all.iter().filter(open);
    if waiting.any(|s| s.job.domain == a.domain || s.job.target == order.username) {
        return reject("A conversion of this domain, or to this account, is waiting or running already.");
    }
    p.save_backup(|s| {
        let c = &mut s.conversions;
        c.last += 1;
        let job = Conversion {
            id: c.last,
            domain: a.domain,
            source: a.account,
            target: order.username.clone(),
            ..Conversion::default()
        };
        c.all.push(Stored { job, order, by: caller.user.clone(), rescue: None, resumed: false });
        if let Some(more) = c.all.len().checked_sub(REMEMBERED) {
            let mut more = more;
            c.all.retain(|s| {
                let gone = more > 0 && !matches!(s.job.stage, Stage::Queued | Stage::Running);
                more -= usize::from(gone);
                !gone
            });
        }
        c.last
    })
}

impl<S: system::System> Inner<S> {
    fn change_conversion(&mut self, id: u64, change: impl FnOnce(&mut Stored)) -> Result<(), Failure> {
        self.save_backup(|s| s.conversions.all.iter_mut().find(|s| s.job.id == id).map(change)).map(|_| ())
    }

    /// Takes the domain with everything that belongs to it.
    fn save_domain(&self, a: &domains::copy::Addon) -> Result<Saved, Failure> {
        let ftp = self.store.state.ftp.accounts.get(&a.account).cloned().unwrap_or_default();
        let mut zones = dns::copy::export(self, &a.account);
        zones.retain(|n, _| *n == a.domain);
        Ok(Saved {
            addon: a.clone(),
            dns: zones,
            dynamic: dns::dynamic::of_zone(self, &a.domain),
            ssl: ssl::copy::of_website(self, &a.account, &a.carrier, &a.domain),
            mail: mail::copy::of_domain(self, &a.account, &a.domain),
            ftp: ftp.into_iter().filter(|(login, _)| mail::copy::at(login, &a.domain)).collect(),
            web_disk: webdisk::of_domain(&self.store.state, &a.account, &a.domain),
            people: people::of_domain(&self.store.state, &a.account, &a.domain),
            shares: calendars::of_domain(&self.store.state, &a.account, &a.domain),
            since: [&a.domain, &a.carrier]
                .into_iter()
                .filter_map(|d| Some((d.clone(), *self.store.state.mail.domains_since.get(d)?)))
                .collect(),
            php: web::chosen(self, &a.account, &a.carrier),
            limits: self.account(&a.account)?.limits.clone(),
        })
    }

    fn give_php(&mut self, account: &str, site: &str, saved: &Saved, notes: &mut Notes) {
        let Some(version) = saved.php.clone() else { return };
        let version = Some(web_choice(version));
        let op = Web::Choose { account: Some(account.into()), sites: vec![site.into()], version, pool: None };
        notes.failure("PHP", "The PHP version", self.run(root(), AnyOp::Web(op)));
    }

    /// The domain goes back to where it was, because the new account could not be made.
    fn put_back(&mut self, saved: &Saved) -> Notes {
        let mut notes = Notes::default();
        let a = &saved.addon;
        let Ok(account) = self.account(&a.account).cloned() else {
            notes.add("Domains", Outcome::Failed, "The old account is gone.");
            return notes;
        };
        let caller = Caller::account(&a.account, How::Local);
        // An account can have more than its limits allow by now, and gets all of it back.
        let free = Limits {
            addon_domains: None,
            subdomains: None,
            parked_domains: None,
            email_accounts: None,
            mailbox_quota_mb: None,
            ..saved.limits.clone()
        };
        let lifted = self.limit(&a.account, free);
        notes.failure("Domains", "The limits", lifted);
        let returned = domains::copy::put_back(self, &caller, a);
        if notes.failure("Domains", &a.domain, returned).is_some() {
            self.put_back_rest(&caller, account, saved, &mut notes);
        }
        let limited = self.limit(&a.account, saved.limits.clone());
        notes.failure("Domains", "The limits", limited);
        notes
    }

    fn limit(&mut self, account: &str, limits: Limits) -> Result<(), Failure> {
        self.save(|s| {
            if let Some(a) = s.accounts.get_mut(account) {
                a.limits = limits;
            }
        })
        .map(|_| ())
    }

    fn put_back_rest(&mut self, caller: &Caller, account: crate::store::Account, saved: &Saved, notes: &mut Notes) {
        let a = &saved.addon;
        let to = Move {
            old_user: a.account.clone(),
            user: a.account.clone(),
            old_home: account.home.clone(),
            home: account.home,
            old_ip: account.ip.clone(),
            ip: account.ip,
            ..Move::default()
        };
        dns::copy::import(self, &to, saved.dns.clone(), notes);
        notes.failure("DynamicDNS", "The dynamic names", dns::dynamic::adopt(self, &a.account, &saved.dynamic));
        ssl::copy::import(self, caller, &to, saved.ssl.clone(), notes);
        mail::copy::import(self, caller, &to, saved.mail.clone(), notes);
        if !saved.ftp.is_empty() {
            let logins = saved.ftp.clone();
            let done = self.save(|s| s.ftp.accounts.entry(a.account.clone()).or_default().extend(logins));
            notes.failure("FTP", "The FTP accounts", done);
        }
        let done = self.save(|s| s.mail.domains_since.extend(saved.since.clone()));
        notes.failure("Email", "Since when the account has the domain", done);
        let done = webdisk::give_back(self, &a.account, saved.web_disk.clone());
        notes.failure("WebDisk", "The web disk logins", done.map_err(internal("save the change")));
        let done = people::give_back(self, &a.account, saved.people.clone());
        notes.failure("Users", "The users", done.map_err(internal("save the change")));
        let done = calendars::give_back(self, &a.account, saved.shares.clone());
        notes.failure("Calendars", "What was shared", done.map_err(internal("save the change")));
        self.give_php(&a.account, &a.carrier, saved, notes);
    }
}

fn root() -> Caller {
    Caller::root(How::Local)
}

fn web_choice(version: String) -> panelkeel_proto::web::Choice<String> {
    panelkeel_proto::web::Choice::Own(version)
}

/// One conversion at work.
/// What is documented for hooks. Those of the options that nobody can choose here say what always happens.
fn described(o: &Start, by: &str) -> Value {
    json!({
        "username": o.username, "domain": o.domain,
        "conversion options": {
            "pkgname": o.package, "notify-user": by, "copy-mysqldb": !o.copy_databases.is_empty() as u8,
            "move-mysqldb": !o.move_databases.is_empty() as u8, "move-mysqluser": !o.move_users.is_empty() as u8,
            "docroot": 1, "email-accounts": 1, "email-forwarders": 1, "autoresponders": 1, "webmail-data": 1,
            "custom-dns-records": 1, "copy-installed-ssl-cert": 1, "remove-subdomain": 1, "daemonize": 1,
            "ftp-accounts": 0, "webdisk-accounts": 0, "custom-vhost-includes": 0,
        },
    })
}

struct Job<'a, 'b, S> {
    work: &'b mut Work<'a, S>,
    id: u64,
    failed: bool,
    skipped: bool,
}

impl<S: system::System> Job<'_, '_, S> {
    /// Runs one step and keeps what became of it. An error ends this step, not the ones after it.
    fn step(&mut self, name: &str, run: impl FnOnce(&mut Work<S>, &mut Notes) -> Result<(), Failure>) -> bool {
        let begun =
            Step { name: name.into(), started: now(), finished: 0, stage: Stage::Running, warnings: String::new() };
        let _ = self.work.panel.lock().change_conversion(self.id, |s| s.job.steps.push(begun));
        let mut notes = Notes::default();
        let result = run(self.work, &mut notes);
        let mut lines: Vec<String> = result.as_ref().err().map(reason).into_iter().collect();
        lines.extend(notes.0.iter().filter(|f| f.result != Outcome::Restored).map(|f| f.text.clone()));
        let failed = result.is_err() || notes.count(Outcome::Failed) > 0;
        let skipped = notes.count(Outcome::Skipped) + notes.count(Outcome::Dangerous) > 0;
        (self.failed, self.skipped) = (self.failed || failed, self.skipped || skipped);
        let stage = match (failed, skipped) {
            (true, _) => Stage::Failed,
            (_, true) => Stage::Skipped,
            _ => Stage::Done,
        };
        let text: String = lines.join("\n").chars().take(4000).collect();
        let _ = self.work.panel.lock().change_conversion(self.id, |s| {
            if let Some(step) = s.job.steps.last_mut() {
                (step.finished, step.stage, step.warnings) = (now(), stage, text);
            }
        });
        !failed
    }
}

impl<S: system::System> Panel<S> {
    /// Runs the next conversion. False if there is none.
    pub fn convert_next(&self) -> bool {
        let (id, seconds) = {
            let mut p = self.lock();
            let next = p.store.state.backup.conversions.all.iter().find(|s| s.job.stage == Stage::Queued);
            let Some(id) = next.map(|s| s.job.id) else { return false };
            let begun = p.change_conversion(id, |s| {
                s.job.stage = Stage::Running;
                if s.job.started == 0 {
                    s.job.started = now();
                }
            });
            if begun.is_err() {
                return false;
            }
            (id, p.settings().restore_timeout)
        };
        let _context = panelkeel_log::enter(panelkeel_log::Context::new("conversion"));
        let hooked = self.event("ConvertAddon", "convert_addon", None, |p| {
            let all = &p.store.state.backup.conversions.all;
            all.iter().find(|s| s.job.id == id).map(|s| described(&s.order, &s.by)).unwrap_or_default()
        });
        let _ = self.begin_stage(&hooked, "pre");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut work = Work::new(self, seconds)?;
            self.convert(&mut work, id)
        }));
        let stage = match result {
            Ok(Ok(stage)) => stage,
            other => {
                let text = match other {
                    Ok(Err(e)) => reason(&e),
                    _ => "The server made a mistake. The panel's log has the details.".into(),
                };
                panelkeel_log::error!("conversion {id}: {text}");
                self.lock().end_step(id, &text);
                Stage::Failed
            }
        };
        let _ = self.lock().change_conversion(id, |s| (s.job.stage, s.job.finished, s.rescue) = (stage, now(), None));
        panelkeel_log::info!("conversion {id} ended: {stage:?}");
        let ended = self.lock().store.state.backup.conversions.all.iter().find(|s| s.job.id == id).map(|s| {
            // Undocumented which words there are, so these are those of the function for the status.
            let status = if stage == Stage::Failed { "FAILED" } else { "DONE" };
            json!({ "username": s.order.username, "domain": s.order.domain, "status": status })
        });
        self.end_stage(hooked, "post", ended);
        true
    }

    fn convert(&self, work: &mut Work<S>, id: u64) -> Result<Stage, Failure> {
        let stored = self.lock().store.state.backup.conversions.all.iter().find(|s| s.job.id == id).cloned();
        let Some(Stored { order, by, rescue, .. }) = stored else { return reject("The conversion is gone.") };
        let mut job = Job { work, id, failed: false, skipped: false };
        // After a stop. The domain is in the new account already.
        if let Some(saved) = rescue {
            let source = self.lock().account(&saved.addon.account)?.clone();
            return self.fill_account(&mut job, &order, &saved, &source);
        }

        let mut saved = None;
        let ready = job.step("Saving the settings of the domain", |work, _| {
            let mut p = work.panel.lock();
            let caller = caller(&p, &by)?;
            let (a, _) = check(&mut p, &caller, &order)?;
            let account = p.account(&a.account)?.clone();
            let gid = p.system.group_id(&a.account).map_err(internal("look up the group"))?;
            let there = p.system.has_folder(&account.home, account.uid, gid, &a.docroot);
            if !there.map_err(internal("look at the folder"))? {
                return reject(format!("The folder of the website, {}, does not exist.", a.docroot));
            }
            saved = Some((p.save_domain(&a)?, account));
            Ok(())
        });
        let (true, Some((mut saved, source))) = (ready, saved) else { return Ok(Stage::Failed) };
        let a = saved.addon.clone();

        // Both under one lock, so that nobody can take the domain in between.
        let moved = job.step("Moving the domain to a new account", |work, notes| {
            let mut p = work.panel.lock();
            let caller = caller(&p, &by)?;
            // Something may have changed since the first look.
            check(&mut p, &caller, &order)?;
            saved = p.save_domain(&a)?;
            p.change_conversion(id, |s| s.rescue = Some(Box::new(saved.clone())))?;
            let made = switch(&mut p, caller, &order, &saved, &source, notes);
            if let Err(e) = made {
                let back = p.put_back(&saved);
                notes.0.extend(back.0.into_iter().filter(|f| f.result == Outcome::Failed));
                notes.add("Domains", Outcome::Altered, "The domain is in its old account again.");
                p.change_conversion(id, |s| s.rescue = None)?;
                return Err(e);
            }
            Ok(())
        });
        if !moved && self.lock().account(&order.username).is_err() {
            return Ok(Stage::Failed);
        }
        self.fill_account(&mut job, &order, &saved, &source)
    }

    /// Everything after the account has been made. Can run again after a stop.
    fn fill_account(
        &self,
        job: &mut Job<S>,
        order: &Start,
        saved: &Saved,
        source: &crate::store::Account,
    ) -> Result<Stage, Failure> {
        let a = &saved.addon;
        let (target, old_ipv6, ipv6) = {
            let p = self.lock();
            let v6 = |user: &str| crate::ipv6::of(&p.store.state, user);
            (p.account(&order.username)?.clone(), v6(&a.account), v6(&order.username))
        };
        let to = Move {
            old_user: a.account.clone(),
            user: order.username.clone(),
            old_home: source.home.clone(),
            home: target.home,
            old_ip: source.ip.clone(),
            ip: target.ip,
            old_ipv6,
            ipv6,
            ..Move::default()
        };
        let caller = Caller::account(&to.user, How::Local);

        job.step("Copying the document root", |work, notes| {
            copy_files(work, &to, &a.docroot, "public_html", notes)?;
            // The web server must be able to read them.
            domains::copy::publish(&mut work.panel.lock(), &to.user)
        });
        job.step("Copying the messages and calendars of the mailboxes", |work, notes| {
            let mut folders = vec![format!("mail/{}", a.domain), format!("mail/archive/{}", a.domain)];
            folders.extend(saved.mail.mailboxes().map(|m| format!("{}/{m}", panelkeel_proto::calendars::DIR)));
            for folder in folders {
                let there = {
                    let p = work.panel.lock();
                    let gid = p.system.group_id(&a.account).map_err(internal("look up the group"))?;
                    p.system.has_folder(&source.home, source.uid, gid, &folder)
                };
                if there.map_err(internal("look at the folder"))? {
                    copy_files(work, &to, &folder, &folder, notes)?;
                }
            }
            Ok(())
        });
        job.step("Restoring the DNS records", |work, notes| {
            let mut p = work.panel.lock();
            dns::copy::import(&mut p, &to, saved.dns.clone(), notes);
            dns::dynamic::adopt(&mut p, &to.user, &saved.dynamic)
        });
        job.step("Restoring the mail settings", |work, notes| {
            let mut p = work.panel.lock();
            mail::copy::import(&mut p, &caller, &to, saved.mail.clone(), notes);
            calendars::give_back(&mut p, &to.user, saved.shares.clone()).map_err(internal("save the change"))
        });
        job.step("Restoring the certificate", |work, notes| {
            let copy = saved.ssl.clone().renamed(&a.carrier, &a.domain);
            ssl::copy::import(&mut work.panel.lock(), &caller, &to, copy, notes);
            Ok(())
        });
        job.step("Restoring the redirects and the PHP version", |work, notes| {
            let mut p = work.panel.lock();
            domains::copy::redirects(&mut p, &caller, a, &to.user, notes);
            p.give_php(&to.user, &a.domain, saved, notes);
            Ok(())
        });
        if !order.move_databases.is_empty() || !order.move_users.is_empty() {
            job.step("Moving databases", |work, notes| {
                let mut p = work.panel.lock();
                // After a stop they may be there already.
                let (databases, users) = (db::copy::names(&p, &a.account), db::copy::users(&p, &a.account));
                let left = |all: &[String], old: &[String]| {
                    all.iter().filter(|n| old.contains(n)).cloned().collect::<Vec<_>>()
                };
                let (databases, users) = (left(&order.move_databases, &databases), left(&order.move_users, &users));
                db::copy::hand_over(&mut p, &a.account, &to.user, &databases, &users, notes)
            });
        }
        for (old, new) in &order.copy_databases {
            job.step(&format!("Copying the database {old}"), |work, notes| {
                copy_database(work, &a.account, &to, old, new, notes)
            });
        }
        Ok(match (job.failed, job.skipped) {
            (true, _) => Stage::Failed,
            (_, true) => Stage::Skipped,
            _ => Stage::Done,
        })
    }

    /// At the start of the service: what a stop left half done has failed.
    pub(super) fn recover_conversions(&self) {
        let mut p = self.lock();
        let all = &p.store.state.backup.conversions.all;
        let half: Vec<Stored> = all.iter().filter(|s| s.job.stage == Stage::Running).cloned().collect();
        for s in half {
            let id = s.job.id;
            if s.rescue.is_some() && !s.resumed && p.account(&s.job.target).is_ok() {
                p.end_step(id, "The panel was stopped here. It went on afterwards.");
                let _ = p.change_conversion(id, |s| (s.job.stage, s.resumed) = (Stage::Queued, true));
                continue;
            }
            let mut text = "The panel was stopped in the middle.".to_owned();
            // An account whose creation was cut off is gone already, see `finish_creation`.
            if let Some(saved) = s.rescue.filter(|_| p.account(&s.job.target).is_err()) {
                let failed = p.put_back(&saved).0.into_iter().filter(|f| f.result == Outcome::Failed);
                text = failed.fold(text + " The domain is in its old account again.", |t, f| t + "\n" + &f.text);
            }
            p.end_step(id, &text);
            let _ = p.change_conversion(id, |s| {
                (s.job.stage, s.job.finished, s.rescue) = (Stage::Failed, now(), None);
            });
        }
    }
}

impl<S: system::System> Inner<S> {
    fn end_step(&mut self, id: u64, text: &str) {
        let _ = self.change_conversion(id, |s| match s.job.steps.last_mut().filter(|s| s.stage == Stage::Running) {
            Some(step) => (step.stage, step.finished, step.warnings) = (Stage::Failed, now(), text.into()),
            None => {
                let (name, warnings) = ("Ending".into(), text.into());
                s.job.steps.push(Step { name, started: now(), finished: now(), stage: Stage::Failed, warnings });
            }
        });
    }
}

/// Who asked, with what they may do now.
fn caller<S: system::System>(p: &Inner<S>, by: &str) -> Result<Caller, Failure> {
    let found = resellers::caller(&p.store.state, by, None, How::Local);
    found.ok_or_else(|| Failure::Rejected("Whoever asked for this may not do it any more.".into()))
}

/// Takes the domain out of the old account and makes the new one.
fn switch<S: system::System>(
    p: &mut Inner<S>,
    caller: Caller,
    order: &Start,
    saved: &Saved,
    source: &crate::store::Account,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let a = &saved.addon;
    let said = domains::copy::take_out(p, a)?;
    // About the mailboxes and records that the next steps bring back, except for these.
    if !saved.ftp.is_empty() {
        let logins: Vec<&str> = saved.ftp.keys().map(String::as_str).collect();
        notes.add("FTP", Outcome::Skipped, format!("These FTP accounts are gone: {}.", logins.join(", ")));
    }
    if !saved.web_disk.is_empty() {
        let logins: Vec<&str> = saved.web_disk.keys().map(String::as_str).collect();
        notes.add("WebDisk", Outcome::Skipped, format!("These web disk logins are gone: {}.", logins.join(", ")));
    }
    said.iter().for_each(|n| panelkeel_log::info!("conversion: {n}"));
    dns::copy::drop_zone(p, &a.domain)?;
    let op = Reseller::CreateAccount {
        user: order.username.clone(),
        domain: a.domain.clone(),
        password: None,
        contact_email: source.contact_email.clone(),
        package: order.package.clone(),
        // A reseller's new accounts belong to it, as the old one does.
        owner: caller
            .is_administrator()
            .then(|| if source.owner == a.account { "root".into() } else { source.owner.clone() }),
        reseller: false,
        feature_list: None,
        more: Default::default(),
    };
    p.run(caller, AnyOp::Resellers(op))?;
    notes.add("Password", Outcome::Altered, "The new account has a random password. Set one before you hand it over.");
    Ok(())
}

/// From one home directory to the other. Each side runs as its own account, so
/// neither reaches what the other does not give, and nothing is written elsewhere.
fn copy_files<S: system::System>(
    work: &mut Work<S>,
    to: &Move,
    from: &str,
    into: &str,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let owner = work.panel.lock().mail_owner(&to.old_user)?;
    let tools = work.tools.clone();
    let mut c = tools.as_owner(&owner, work.seconds_left()?, "tar").map_err(problem("read the files"))?;
    c.args(["--create", "--file=-", "--format=gnu", "--one-file-system", "--ignore-failed-read", "--hard-dereference"]);
    c.arg("--").arg(format!("./{from}/")).stdout(Stdio::piped());
    let mut running = tools::start(c).map_err(problem("read the files"))?;
    let output = running.output().map_err(problem("read the files"))?;
    let mut reader = Reader::new(BufReader::with_capacity(1 << 16, output));
    let place = |path: &Path| -> Option<PathBuf> {
        let rest = super::archive::clean(path)?.strip_prefix(from).ok()?.to_owned();
        Some(if rest.as_os_str().is_empty() { into.into() } else { Path::new(into).join(rest) })
    };
    let done = restore::unpack(work, &mut reader, &to.user, true, notes, |mut entry, dangerous| {
        let Some(path) = place(&entry.path) else { return Ok(None) };
        if entry.kind == super::archive::Kind::HardLink {
            let Some(target) = place(&entry.target) else {
                dangerous.push(format!("{}: it is another name for a file elsewhere", entry.path.display()));
                return Ok(None);
            };
            entry.target = target;
        }
        entry.path = path;
        Ok(Some(entry))
    });
    drop(reader);
    let end = running.wait().map_err(problem("read the files"))?;
    let count = done?;
    match end.code {
        None => reject("Reading the files took too long, or was stopped."),
        Some(_) if count == 0 => reject(format!("Nothing could be read: {}", tools::last_line(&end.messages))),
        // The program ends well when it could not read a file, and only says so.
        Some(_) => {
            for line in end.messages.lines().filter(|l| !l.contains("Exiting with failure")).take(100) {
                notes.add("Homedir", Outcome::Skipped, line.chars().take(400).collect::<String>());
            }
            Ok(())
        }
    }
}

/// The old database stays as it is. Its users do not come along, because they may use others too.
fn copy_database<S: system::System>(
    work: &mut Work<S>,
    from: &str,
    to: &Move,
    old: &str,
    new: &str,
    notes: &mut Notes,
) -> Result<(), Failure> {
    let (copy, server) = {
        let mut p = work.panel.lock();
        let copy = db::copy::like(&p, from, old, new)?;
        // The names are ready, so nothing may be renamed. After a stop it may be there, and is filled again.
        let there = db::copy::names(&p, &to.user).iter().any(|n| n == new);
        let made = db::copy::import(
            &mut p,
            &Move { old_user: to.user.clone(), user: to.user.clone(), ..Move::default() },
            &copy,
            notes,
        );
        if made.is_empty() && !there {
            return reject("The new database could not be made.");
        }
        (copy, p.db().active().to_owned())
    };
    let tools = work.tools.clone();
    let path = pack::dump(work, &*tools, &server, old).map_err(problem("read the database"))?;
    let file = File::open(&path).map_err(problem("read the database"))?;
    let done = restore::fill(work, to, new, &copy.databases[new], file);
    let _ = std::fs::remove_file(&path);
    done?;
    notes.add(
        "Mysql",
        Outcome::Altered,
        format!("The copy is called {new}. Programs need its name, and a database user."),
    );
    Ok(())
}

#[cfg(test)]
impl Panel<crate::FakeSystem> {
    /// Leaves the state as it is when the machine goes off after the domain has left its old account.
    pub(super) fn stop_conversion_halfway(&self) {
        let mut p = self.lock();
        let next = p.store.state.backup.conversions.all.iter().find(|s| s.job.stage == Stage::Queued);
        let id = next.unwrap().job.id;
        let a = domains::copy::addons(&*p).pop().unwrap();
        let saved = p.save_domain(&a).unwrap();
        p.change_conversion(id, |s| (s.job.stage, s.rescue) = (Stage::Running, Some(Box::new(saved)))).unwrap();
        domains::copy::take_out(&mut p, &a).unwrap();
    }

    /// Leaves the state as it is when the machine goes off after the new account was made.
    pub(super) fn stop_conversion_after_the_account(&self) {
        let mut p = self.lock();
        let id = p.store.state.backup.conversions.last;
        let target = p.store.state.backup.conversions.all.last().unwrap().job.target.clone();
        let saved = Saved {
            addon: domains::copy::Addon::for_test("new.example", "bob", "new.bob.example", "sites/new"),
            dns: Default::default(),
            dynamic: vec![],
            ssl: Default::default(),
            mail: mail::copy::of_domain(&*p, &target, "new.example"),
            ftp: BTreeMap::new(),
            web_disk: BTreeMap::new(),
            people: Default::default(),
            shares: vec![],
            since: BTreeMap::new(),
            php: None,
            limits: Limits::default(),
        };
        p.change_conversion(id, |s| (s.job.stage, s.rescue) = (Stage::Running, Some(Box::new(saved)))).unwrap();
        p.save(|s| {
            s.mail.accounts.get_mut(&target).unwrap().boxes.clear();
        })
        .unwrap();
    }
}
