//! Server functions (API 1) for disk limits and for changes to one account.

use crate::{Ctx, Handled, Handler, Stop, data, resellers, unexpected, yn};
use panelkeel_api::Params;
use panelkeel_proto::mail::{self, DomainAction, Outgoing, SpamChange};
use panelkeel_proto::security::{self, Shell};
use panelkeel_proto::{AccountInfo, Limit, Op as AnyOp, Reply as AnyReply, accounts, backup};
use panelkeel_proto::{quota::Op, quota::Reply, resellers::Op as Reseller};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("editquota", edit_quota),
    ("massmodifyacct", modify_accounts),
    ("modifyacct", modify_account),
    ("quota_enabled", quota_enabled),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Quota(op))? {
        panelkeel_proto::Reply::Quota(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// A sentence for answers about a new limit, if the kernel does not enforce it.
pub(crate) fn note(problem: Option<&str>) -> Option<String> {
    problem.map(|why| format!("The disk limit is saved, but not enforced, because {why}."))
}

pub(crate) fn status(c: &Ctx) -> Result<Option<String>, Stop> {
    match call(c, Op::Status)? {
        Reply::Status(problem) => Ok(note(problem.as_deref())),
        _ => Err(unexpected()),
    }
}

fn number(name: &str, value: &str, zero_is_unlimited: bool) -> Result<Limit, String> {
    match value {
        "unlimited" => Ok(None),
        "0" if zero_is_unlimited => Ok(None),
        v => v.parse().map(Some).map_err(|_| format!("“{name}” must be a whole number or “unlimited”.")),
    }
}

fn edit_quota(c: &Ctx) -> Handled {
    let user = c.params.required("user")?.to_owned();
    let quota_mb = number("quota", c.params.required("quota")?, true)?;
    let Reply::Status(problem) = call(c, Op::Set { user, quota_mb })? else { return Err(unexpected()) };
    Ok((note(problem.as_deref()).unwrap_or_else(|| "Set quota for user.".into()), None, None))
}

fn quota_enabled(c: &Ctx) -> Handled {
    let Reply::Status(problem) = call(c, Op::Status)? else { return Err(unexpected()) };
    data(json!({ "quota_enabled": problem.is_none() as u8 }))
}

/// What else to change, beside the account's own settings.
#[derive(Default)]
struct Others {
    /// Cannot be changed here.
    refused: BTreeSet<String>,
    shell: Option<Shell>,
    created_at: Option<i64>,
    backup: Option<bool>,
    dkim: Option<bool>,
    spf: Option<bool>,
    dmarc: Option<bool>,
    spam: Option<bool>,
    outgoing: Option<Outgoing>,
    enhancements: bool,
    /// Whether the mailboxes that exist get the new limit.
    mailbox_quotas: bool,
    new_user: Option<String>,
    new_domain: Option<String>,
    /// Whether databases get the new user name in front.
    keep_databases: bool,
    /// Where the mail goes. `None` inside means to this server.
    mail_node: Option<Option<String>>,
    warnings: Vec<String>,
}

/// Applies the parameters to the account, and collects what needs steps of its own.
fn apply(p: &Params, a: &mut AccountInfo) -> Result<Others, String> {
    let l = &mut a.limits;
    let mut others = Others::default();
    let mut new_mailbox_limit = false;
    // Undocumented: the documentation lists both spellings of some names, so capitals do not matter.
    let is_user = |n: &str| n == "user" || n.strip_prefix("user-").is_some_and(|n| n.parse::<u32>().is_ok());
    for (name, value) in p.pairs().filter(|(n, v)| !is_user(n) && !n.starts_with("api.") && !v.is_empty()) {
        let limit = |zero| number(name, value, zero);
        let yes = || match value {
            "1" | "y" => Ok(true),
            "0" | "n" => Ok(false),
            _ => Err(format!("“{name}” must be 1 or 0.")),
        };
        let same = |now: &str| value == now;
        // Settings of package extensions, whose names have capitals that matter.
        if let Some(setting) = l.extensions.values_mut().find_map(|e| e.get_mut(name)) {
            *setting = value.into();
            continue;
        }
        match name.to_ascii_uppercase().as_str() {
            "QUOTA" => l.quota_mb = limit(true)?,
            // In kilobytes. Rounded up, so that a small limit does not become zero.
            "DISK_BLOCK_LIMIT" => l.quota_mb = limit(true)?.map(|kb| kb.div_ceil(1024)),
            // In bytes, unlike the packages.
            "BWLIMIT" => l.bandwidth_mb = limit(true)?.map(|b| b.div_ceil(1 << 20)),
            "MAXADDON" => l.addon_domains = limit(true)?,
            "MAXFTP" => l.ftp_accounts = limit(false)?,
            "MAXLST" => l.mailing_lists = limit(true)?,
            "MAXPARK" => l.parked_domains = limit(false)?,
            "MAXPOP" => l.email_accounts = limit(false)?,
            "MAXSQL" => l.databases = limit(false)?,
            "MAXSUB" => l.subdomains = limit(false)?,
            "MAX_EMAILACCT_QUOTA" => {
                l.mailbox_quota_mb = limit(false)?;
                new_mailbox_limit = true;
            }
            "MAX_EMAIL_PER_HOUR" => l.email_per_hour = limit(true)?,
            "MAX_DEFER_FAIL_PERCENTAGE" => l.defer_fail_percentage = limit(true)?,
            "MAX_TEAM_USERS" => l.team_users = limit(false)?.ok_or("“max_team_users” must be a number.")?,
            "HASSHELL" => l.shell = yes()?,
            "SHELL" => {
                let wanted = match value {
                    "/usr/sbin/nologin" => Shell::None,
                    "/bin/bash" => Shell::Full,
                    // The documented path is in a folder of another program, so only the name counts.
                    v if v.starts_with('/') && v.ends_with("/jailshell") => Shell::Restricted,
                    _ => return Err("“shell” must be “/bin/bash”, “/usr/sbin/nologin” or the restricted shell.".into()),
                };
                l.shell = wanted != Shell::None;
                others.shell = Some(wanted);
            }
            "HASCGI" => l.cgi = yes()?,
            "LANG" | "LOCALE" => l.language = value.into(),
            "RS" => l.theme = value.into(),
            "CONTACTEMAIL" => a.contact_email = value.into(),
            "STARTDATE" => {
                others.created_at = Some(value.parse().map_err(|_| "“STARTDATE” must be a Unix time.")?);
            }
            "BACKUP" => others.backup = Some(yes()?),
            "HASDKIM" => others.dkim = Some(yes()?),
            "HASSPF" => others.spf = Some(yes()?),
            "HASDMARC" => others.dmarc = Some(yes()?),
            "SPAMASSASSIN" => others.spam = Some(yes()?),
            "OUTGOING_EMAIL_SUSPENDED" => {
                others.outgoing = Some(if yes()? { Outgoing::Refused } else { Outgoing::Allowed });
            }
            "ACCOUNT_ENHANCEMENTS" => others.enhancements = true,
            "UPDATE_EXISTING_EMAIL_ACCOUNT_QUOTAS" => others.mailbox_quotas = yes()?,
            "REMOVE_MISSING_EXTENSIONS" => {
                for name in value.split_whitespace() {
                    if l.extensions.remove(name).is_none() {
                        return Err(format!("The account does not have the package extension “{name}”."));
                    }
                }
            }
            // Callers often send these along unchanged.
            "DBOWNER" if same(&a.user) => {}
            "MAILBOX_FORMAT" if same("maildir") => {}
            // Documented: only the name of a linked server, or this for the server itself.
            "MAIL_NODE_ALIAS" => {
                let wanted = (value != ".local").then(|| value.to_owned());
                others.mail_node = Some(wanted).filter(|w| *w != a.mail_node);
            }
            // Documented: “DNS” counts if both are there.
            "DNS" => others.new_domain = Some(value.into()),
            "DOMAIN" => _ = others.new_domain.get_or_insert(value.into()),
            "NEWUSER" => others.new_user = Some(value.into()),
            // Documented: 1 unless the caller says otherwise. Only for a new name of the user.
            "RENAME_DATABASE_OBJECTS" => others.keep_databases = !yes()?,
            "MODIFY_FIREWALL" => {
                if yes()? {
                    others
                        .warnings
                        .push("The firewall has no rules for single accounts, so nothing changed there.".into());
                }
            }
            // Done by `status_changes`.
            "OWNER" | "RESELLER" => {}
            _ => _ = others.refused.insert(name.to_owned()),
        }
    }
    others.new_domain = others.new_domain.filter(|d| !d.eq_ignore_ascii_case(&a.domain));
    others.new_user = others.new_user.filter(|u| *u != a.user);
    if others.mailbox_quotas && !new_mailbox_limit {
        return Err("“update_existing_email_account_quotas” needs “MAX_EMAILACCT_QUOTA”.".into());
    }
    Ok(others)
}

/// Changes of the owner and of the reseller status, and what to say if a later step fails.
fn status_changes(c: &Ctx, a: &AccountInfo) -> Result<Vec<(Reseller, &'static str)>, Stop> {
    let find = |name: &str| c.params.pairs().find(|(k, v)| k.eq_ignore_ascii_case(name) && !v.is_empty());
    let mut changes = Vec::new();
    if let Some((_, owner)) = find("owner").filter(|(_, o)| *o != a.owner) {
        changes.push((Reseller::SetOwner { user: a.user.clone(), owner: owner.into() }, "The owner is changed. "));
    }
    let wanted = match find("reseller") {
        None => return Ok(changes),
        Some((_, "1")) => true,
        Some((_, "0")) => false,
        Some(_) => return Err("“reseller” must be 1 or 0.".into()),
    };
    let now = match resellers::names(c) {
        Ok(all) => all.contains(&a.user),
        // Callers often send it along unchanged. Whoever may not ask may not change it either.
        Err(_) if !wanted => return Ok(changes),
        Err(e) => return Err(e),
    };
    if now != wanted {
        let user = a.user.clone();
        let op = if wanted { Reseller::Add { user, own_itself: false } } else { Reseller::Remove { user } };
        changes.push((op, "The reseller status is changed. "));
    }
    Ok(changes)
}

/// Steps after the account's own settings are changed, each with a name for the answer.
fn further_steps(c: &Ctx, a: &AccountInfo, others: &Others) -> Result<Vec<(&'static str, AnyOp)>, Stop> {
    let account = || a.user.clone();
    let mut steps = Vec::new();
    if others.shell.is_some() {
        steps.push(("shell", AnyOp::Security(security::Op::Shell { user: account(), set: others.shell })));
    }
    if others.enhancements {
        let names = crate::accounts::enhancement_names(c, c.params.list("account_enhancements"))?;
        steps.push((
            "account_enhancements",
            AnyOp::Accounts(accounts::Op::SetEnhancements { account: account(), names }),
        ));
    }
    if others.backup.is_some() {
        let op = backup::Op::SetAccount { user: Some(account()), enabled: others.backup };
        steps.push(("BACKUP", AnyOp::Backup(op)));
    }
    let records = |on, off, set: Option<bool>| {
        let action = if set? { on } else { off };
        // Without a domain, all of the account.
        Some(AnyOp::Mail(mail::Op::Domains { account: Some(account()), domains: vec![], action }))
    };
    steps.extend(records(DomainAction::EnableDkim, DomainAction::DisableDkim, others.dkim).map(|s| ("HASDKIM", s)));
    // One that the customer wrote stays.
    steps.extend(records(DomainAction::UsualSpf, DomainAction::RemoveSpf, others.spf).map(|s| ("HASSPF", s)));
    steps.extend(records(DomainAction::UsualDmarc, DomainAction::RemoveDmarc, others.dmarc).map(|s| ("HASDMARC", s)));
    if let Some(on) = others.spam {
        let op = mail::Op::SetSpam { account: account(), change: SpamChange::Enabled(on) };
        steps.push(("spamassassin", AnyOp::Mail(op)));
    }
    if let Some(outgoing) = others.outgoing {
        let op = mail::Op::SetAccountOutgoing { account: account(), outgoing };
        steps.push(("OUTGOING_EMAIL_SUSPENDED", AnyOp::Mail(op)));
    }
    if others.mailbox_quotas {
        let quota = a.limits.mailbox_quota_mb.map_or(mail::Quota::Unlimited, mail::Quota::Mb);
        for mailbox in crate::mail::overview(c, &a.user)?.mailboxes {
            let change = mail::Change::Quota(quota);
            let op = mail::Op::ChangeMailbox { account: account(), address: mailbox.address, change };
            steps.push(("update_existing_email_account_quotas", AnyOp::Mail(op)));
        }
    }
    Ok(steps)
}

/// What the documentation calls the account's user file. Settings of package extensions stand beside the others.
fn user_file(a: &AccountInfo, enhancements: &[accounts::Enhancement]) -> Value {
    let l = &a.limits;
    let text = |v: Limit| v.map_or("unlimited".to_owned(), |n| n.to_string());
    let mut file = json!({
        "USER": a.user, "DOMAIN": a.domain, "OWNER": a.owner, "IP": a.ip, "PLAN": a.package,
        "CONTACTEMAIL": a.contact_email, "STARTDATE": a.created_at.to_string(), "RS": l.theme, "LOCALE": l.language,
        "FEATURELIST": l.feature_list, "HASCGI": (l.cgi as u8).to_string(), "HASSHELL": yn(l.shell),
        "BACKUP": (a.backup as u8).to_string(), "MAILBOX_FORMAT": "maildir",
        "DISK_BLOCK_LIMIT": l.quota_mb.unwrap_or(0).saturating_mul(1024).to_string(),
        "BWLIMIT": l.bandwidth_mb.unwrap_or(0).saturating_mul(1 << 20).to_string(),
        "MAXADDON": text(l.addon_domains), "MAXFTP": text(l.ftp_accounts), "MAXLST": text(l.mailing_lists),
        "MAXPARK": text(l.parked_domains), "MAXPOP": text(l.email_accounts), "MAXSQL": text(l.databases),
        "MAXSUB": text(l.subdomains), "MAX_EMAILACCT_QUOTA": text(l.mailbox_quota_mb),
        "MAX_EMAIL_PER_HOUR": text(l.email_per_hour),
        "MAX_DEFER_FAIL_PERCENTAGE": text(l.defer_fail_percentage), "MAX_TEAM_USERS": l.team_users.to_string(),
        "OUTGOING_MAIL_SUSPENDED": ((a.outgoing_mail == Outgoing::Refused) as u8).to_string(),
        "_PACKAGE_EXTENSIONS": l.extensions.keys().map(String::as_str).collect::<Vec<_>>().join(" "),
        "ACCOUNT_ENHANCEMENTS": enhancements.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(","),
    });
    for (key, value) in l.extensions.values().flatten() {
        file[key] = json!(value);
    }
    file
}

/// Changes one account. Returns the documented data, and what the caller should know.
fn modify(c: &Ctx, user: &str) -> Result<(Value, Vec<String>), Stop> {
    let args = || {
        let others = c.params.pairs().filter(|(k, _)| *k != "user" && !k.starts_with("user-"));
        let others = others.map(|(k, v)| (k.to_owned(), v.to_owned()));
        others.chain([("user".to_owned(), user.to_owned())]).collect()
    };
    crate::hooks::around(c, "modifyacct", args, || change(c, user), |(data, _)| Some(data.clone()))
}

fn change(c: &Ctx, user: &str) -> Result<(Value, Vec<String>), Stop> {
    let mut user = user.to_owned();
    let Reply::Account(mut a) = call(c, Op::Read { user: user.clone() })? else { return Err(unexpected()) };
    let quota_before = a.limits.quota_mb;
    let mut others = apply(c.params, &mut a)?;
    if !others.refused.is_empty() {
        let names = others.refused.into_iter().collect::<Vec<_>>().join(", ");
        return Err(format!("Nothing was changed, because this version cannot change: {names}.").into());
    }
    let mut before = String::new();
    if others.new_user.is_some() || others.new_domain.is_some() {
        // Later steps can fail, so what they need is asked for before anything changes.
        further_steps(c, &a, &others)?;
        let op = accounts::Op::Rename {
            account: user.clone(),
            user: others.new_user.take(),
            domain: others.new_domain.take(),
            databases: !others.keep_databases,
        };
        let accounts::Reply::Renamed { user: now, notes, .. } = crate::accounts::call(c, op)? else {
            return Err(unexpected());
        };
        others.warnings.extend(notes);
        user = now;
        let Reply::Account(renamed) = call(c, Op::Read { user: user.clone() })? else { return Err(unexpected()) };
        a = renamed;
        apply(c.params, &mut a)?;
        before += "The account has its new names. ";
    }
    if let Some(Some(alias)) = &others.mail_node {
        crate::nodes::check_mail_node(c, alias)?;
    }
    let steps = further_steps(c, &a, &others)?;
    for (op, what) in status_changes(c, &a)? {
        resellers::call(c, op)?;
        before += what;
    }
    let (limits, contact_email) = (Box::new(a.limits), a.contact_email);
    let op = Op::Modify { user: user.clone(), limits, contact_email, created_at: others.created_at };
    call(c, op).map_err(|e| match e {
        Stop::Message(m) => Stop::Message(before + &m),
        denied => denied,
    })?;
    for (name, op) in steps {
        let failed = match c.call(op) {
            Ok(AnyReply::Mail(mail::Reply::Domains(all))) => all.into_iter().find(|d| !d.done).map(|d| d.message),
            Ok(_) => None,
            Err(Stop::Message(why)) => Some(why),
            Err(denied) => return Err(denied),
        };
        if let Some(why) = failed {
            return Err(format!("“{name}” was not changed, but what comes before it was: {why}").into());
        }
    }
    // Last, because it can take long.
    let moved = match others.mail_node {
        None => Ok(crate::nodes::Moved::Done),
        Some(Some(alias)) => crate::nodes::send_mail(c, &user, Some(alias)),
        Some(None) => crate::nodes::bring_mail_back(c, &user),
    };
    match moved {
        Ok(crate::nodes::Moved::Done) => {}
        Ok(crate::nodes::Moved::Working) => {
            others.warnings.push("The mail is still being moved. “Linked servers” shows when it has arrived.".into());
        }
        Err(Stop::Message(why)) => {
            return Err(format!("“mail_node_alias” was not changed, but what comes before it was: {why}").into());
        }
        Err(denied) => return Err(denied),
    }
    let Reply::Account(a) = call(c, Op::Read { user: user.clone() })? else { return Err(unexpected()) };
    let accounts::Reply::Enhancements(own) = crate::accounts::call(c, accounts::Op::EnhancementsOf { account: user })?
    else {
        return Err(unexpected());
    };
    let mut warnings = others.warnings;
    if a.limits.quota_mb != quota_before {
        warnings.extend(status(c)?);
    }
    let out = json!({ "cpuser": user_file(&a, &own), "domain": a.domain, "setshell": a.shell, "user": a.user });
    Ok((out, warnings))
}

fn modify_account(c: &Ctx) -> Handled {
    let (out, warnings) = modify(c, c.params.required("user")?)?;
    let notes = if warnings.is_empty() { None } else { Some(warnings.join("\n")) };
    Ok(("Account Modified".into(), Some(out), notes))
}

fn modify_accounts(c: &Ctx) -> Handled {
    let users = c.params.list("user");
    if users.is_empty() {
        return Err("The “user” parameter is required.".into());
    }
    let mut payload = Vec::new();
    for user in users {
        payload.push(match modify(c, &user) {
            Ok((extended, warnings)) => json!({
                "user": user, "result": 1, "reason": "Account Modified", "extended": extended, "messages": [],
                "proxied_from": [], "warnings": warnings,
            }),
            // Documented without the changed settings.
            Err(Stop::Message(why)) => json!({
                "user": user, "result": 0, "reason": why, "extended": {}, "messages": [], "proxied_from": [],
                "warnings": [],
            }),
            Err(denied) => return Err(denied),
        });
    }
    data(json!({ "payload": payload }))
}

/// `modifyacct` is documented with lists where other functions have their output as one text.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    if function == "modifyacct" && answer["metadata"]["result"] == 1 {
        let warnings: Vec<Value> = answer["metadata"]["output"]["raw"].as_str().map(|r| json!(r)).into_iter().collect();
        answer["metadata"]["output"] = json!({ "messages": [], "warnings": warnings });
    }
}
