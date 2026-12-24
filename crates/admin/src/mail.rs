//! The administrator's functions for the accounts' mail.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::object;
use panelkeel_proto::mail::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Search, SearchBy, Secret};
use panelkeel_uapi::mail::{dkim_check, dmarc_check, number_of, spf_check};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("apply_dmarc", |c| domains(c, DomainAction::Dmarc(c.params.required("policy")?.into()))),
    ("disable_dkim", |c| domains(c, DomainAction::DisableDkim)),
    ("enable_dkim", |c| domains(c, DomainAction::EnableDkim)),
    ("ensure_dkim_keys_exist", |c| domains(c, DomainAction::EnsureKeys)),
    ("expunge_mailbox_messages", |c| expunge(c, Folder::Name(c.params.required("mailbox")?.into()))),
    ("expunge_messages_for_mailbox_guid", |c| expunge(c, Folder::Guid(c.params.required("mailbox_guid")?.into()))),
    ("fetch_dkim_private_keys", |c| domains(c, DomainAction::Keys)),
    ("fetch_mail_queue", fetch_mail_queue),
    ("get_default_dmarc_record", get_default_dmarc_record),
    ("get_mailbox_status", get_mailbox_status),
    ("get_mailbox_status_list", get_mailbox_status_list),
    ("get_user_email_forward_destination", get_user_forward),
    ("hold_outgoing_email", |c| outgoing(c, Outgoing::Held)),
    ("install_dkim_private_keys", |c| {
        domains(c, DomainAction::InstallKeys(c.params.list("key").into_iter().map(Secret).collect()))
    }),
    ("install_spf_records", |c| domains(c, DomainAction::Spf(c.params.list("record")))),
    ("list_pops_for", list_pops_for),
    ("normalize_user_email_configuration", |c| nothing(c, Op::Reapply { account: account(c, "username")? })),
    ("release_outgoing_email", |c| outgoing(c, Outgoing::Allowed)),
    ("remove_dmarc", |c| domains(c, DomainAction::RemoveDmarc)),
    ("set_default_dmarc_record", set_default_dmarc_record),
    ("set_user_email_forward_destination", set_user_forward),
    ("set_manual_mx_redirects", |c| redirect(c, true)),
    ("suspend_outgoing_email", |c| outgoing(c, Outgoing::Refused)),
    ("terminate_cpuser_mailbox_sessions", |c| nothing(c, Op::EndSessions { account: account(c, "username")? })),
    ("unset_manual_mx_redirects", |c| redirect(c, false)),
    ("unsuspend_outgoing_email", |c| outgoing(c, Outgoing::Allowed)),
    ("updateuserdomains", |c| nothing(c, Op::WriteFiles)),
    ("validate_current_dkims", |c| checks(c, dkim)),
    ("validate_current_dmarcs", |c| checks(c, dmarc_check)),
    ("validate_current_spfs", |c| checks(c, spf_check)),
    // Ours.
    ("panelkeel_mail_routing", all_routing),
    ("panelkeel_repair_mail_permissions", repair_files),
    ("panelkeel_set_mail_routing", set_routing),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Mail(op))? {
        AnyReply::Mail(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn nothing(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

fn account(c: &Ctx, key: &str) -> Result<String, Stop> {
    Ok(c.params.required(key)?.into())
}

fn outgoing(c: &Ctx, outgoing: Outgoing) -> Handled {
    nothing(c, Op::SetAccountOutgoing { account: account(c, "user")?, outgoing })
}

pub(crate) fn overview(c: &Ctx, account: &str) -> Result<Overview, Stop> {
    match call(c, Op::Overview { account: account.into() })? {
        Reply::Overview(o) => Ok(*o),
        _ => Err(unexpected()),
    }
}

fn repair_files(c: &Ctx) -> Handled {
    match call(c, Op::RepairFiles { account: account(c, "user")? })? {
        Reply::Repaired { changed, foreign } => data(json!({ "changed": changed, "foreign": foreign })),
        _ => Err(unexpected()),
    }
}

fn redirect(c: &Ctx, set: bool) -> Handled {
    let redirects = panelkeel_uapi::mail::redirects(c.params, set)?;
    match call(c, Op::SetRedirects { account: None, redirects })? {
        Reply::Redirected(before) => {
            data(json!({ "payload": object(before.into_iter().map(|(d, to)| (d, json!(to)))) }))
        }
        _ => Err(unexpected()),
    }
}

fn all_routing(c: &Ctx) -> Handled {
    let AnyReply::Accounts(all) = c.call(AnyOp::ListAccounts { search: None })? else { return Err(unexpected()) };
    let mut rows = vec![];
    for user in all.into_iter().map(|a| a.user) {
        rows.extend(overview(c, &user)?.domains.into_iter().map(|d| {
            json!({
                "detected": number_of(d.detected), "domain": d.name, "mxcheck": number_of(d.routing), "user": user,
            })
        }));
    }
    data(json!({ "domains": rows }))
}

fn set_routing(c: &Ctx) -> Handled {
    let routing = routing(c.params.required("mxcheck")?)?;
    nothing(c, Op::SetRouting { account: account(c, "user")?, domain: account(c, "domain")?, routing })
}

fn routing(word: &str) -> Result<Routing, String> {
    let all = [Routing::Auto, Routing::Local, Routing::Secondary, Routing::Remote];
    let found = all.into_iter().find(|r| number_of(*r) == word);
    found.ok_or("“mxcheck” must be “auto”, “local”, “secondary” or “remote”.".into())
}

fn list_pops_for(c: &Ctx) -> Handled {
    let o = overview(c, &account(c, "user")?)?;
    data(json!({ "pops": o.mailboxes.iter().map(|m| &m.address).collect::<Vec<_>>() }))
}

fn get_user_forward(c: &Ctx) -> Handled {
    match call(c, Op::UserForward { account: account(c, "user")? })? {
        Reply::Texts(to) => data(json!({ "forward_to": to })),
        _ => Err(unexpected()),
    }
}

fn set_user_forward(c: &Ctx) -> Handled {
    let to = c.params.required("forward_to")?.split(',').map(str::trim).filter(|t| !t.is_empty());
    nothing(c, Op::ForwardUser { account: account(c, "user")?, to: to.map(Into::into).collect() })
}

fn fetch_mail_queue(c: &Ctx) -> Handled {
    let Reply::Queue(all) = call(c, Op::Queue)? else { return Err(unexpected()) };
    let row = |q: Queued| {
        json!({
            "frozen": q.frozen as u8, "msgid": q.id, "recipients": q.recipients, "sender": q.sender, "size": q.size,
            "time": q.time, "user": q.account,
        })
    };
    data(json!({ "records": all.into_iter().map(row).collect::<Vec<_>>() }))
}

// ---- records ----

fn domains(c: &Ctx, action: DomainAction) -> Handled {
    let rows: Vec<_> = match call(c, Op::Domains { account: None, domains: c.params.list("domain"), action })? {
        Reply::Domains(all) => {
            all.iter().map(|r| json!({ "domain": r.domain, "msg": r.message, "status": r.done as u8 })).collect()
        }
        Reply::Keys(all) => all.iter().map(|(d, key)| json!({ "domain": d, "pem": key.0 })).collect(),
        _ => return Err(unexpected()),
    };
    data(json!({ "payload": rows }))
}

fn checks(c: &Ctx, row: fn(&DomainCheck) -> Value) -> Handled {
    match call(c, Op::CheckDomains { account: None, domains: c.params.list("domain") })? {
        Reply::Checks(all) => data(json!({ "payload": all.iter().map(row).collect::<Vec<_>>() })),
        _ => Err(unexpected()),
    }
}

/// Documented here without the reasons.
fn dkim(d: &DomainCheck) -> Value {
    let mut row = dkim_check(d);
    for record in row["records"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
        record.remove("reason");
    }
    row
}

fn get_default_dmarc_record(c: &Ctx) -> Handled {
    match call(c, Op::DefaultDmarc)? {
        Reply::Texts(t) => data(json!({ "payload": { "record": t.first() } })),
        _ => Err(unexpected()),
    }
}

fn set_default_dmarc_record(c: &Ctx) -> Handled {
    call(c, Op::SetDefaultDmarc(c.params.text("record").map(Into::into)))?;
    data(json!({ "payload": { "success": 1 } }))
}

// ---- folders ----

/// Whose mailbox an administrator means: the account, and the name that signs in.
pub(crate) fn mailbox(c: &Ctx) -> Result<(String, String), Stop> {
    let name = c.params.required("account")?;
    let Some((local, domain)) = name.rsplit_once('@') else { return Ok((name.into(), name.into())) };
    let search = Search { by: SearchBy::Domain, text: domain.to_ascii_lowercase(), exact: true };
    let AnyReply::Accounts(found) = c.call(AnyOp::ListAccounts { search: Some(search) })? else {
        return Err(unexpected());
    };
    let owner = found.into_iter().next().ok_or("There is no account with this domain.")?.user;
    // The documented other name of the main mailbox.
    Ok(if local == "_mainaccount" { (owner.clone(), owner) } else { (owner, name.into()) })
}

fn folders(c: &Ctx) -> Result<Vec<FolderStatus>, Stop> {
    let (account, address) = mailbox(c)?;
    match call(c, Op::Folders { account, address })? {
        Reply::Folders(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// Undocumented shape: an entry for each folder, by its name.
fn get_mailbox_status(c: &Ctx) -> Handled {
    let entry = |f: FolderStatus| (f.name, json!({ "guid": f.guid, "messages": f.messages, "vsize": f.bytes }));
    data(object(folders(c)?.into_iter().map(entry)))
}

fn get_mailbox_status_list(c: &Ctx) -> Handled {
    let row = |f: FolderStatus| json!({ "guid": f.guid, "mailbox": f.name, "messages": f.messages, "vsize": f.bytes });
    data(json!({ "mailboxes": folders(c)?.into_iter().map(row).collect::<Vec<_>>() }))
}

fn expunge(c: &Ctx, folder: Folder) -> Handled {
    let (account, address) = mailbox(c)?;
    nothing(c, Op::Expunge { account, address, folder, query: c.params.required("query")?.into() })
}

// ---- new accounts ----

/// Applies the mail settings of `createacct` and reports each one that is not as asked. The account exists already,
/// so none of them may turn the answer into a failure.
pub fn created(c: &Ctx, user: &str, domain: &str) -> Result<String, Stop> {
    let p = c.params;
    let (account, domains) = (|| user.to_owned(), || vec![domain.to_owned()]);
    let records = |action| Op::Domains { account: Some(account()), domains: domains(), action };
    let spam = |change| Op::SetSpam { account: account(), change };
    let mut report = String::new();
    let mut problem = |name: &str, why: &str| report += &format!("Not applied: {name}: {why}\n");

    let now = overview(c, user).ok();
    let has = |test: fn(&Overview) -> bool| now.as_ref().is_some_and(test);
    let dmarc = || {
        let op = Op::CheckDomains { account: Some(account()), domains: domains() };
        matches!(call(c, op), Ok(Reply::Checks(all)) if all.iter().any(|d| !d.dmarc.is_empty()))
    };
    // A new account has all of these, so there is something to do only for those that are not wanted.
    let steps = [
        ("dkim", has(|o| o.domains.iter().any(|d| d.dkim)), records(DomainAction::DisableDkim)),
        ("spf", has(|o| o.domains.iter().any(|d| d.spf)), records(DomainAction::RemoveSpf)),
        ("dmarc", dmarc(), records(DomainAction::RemoveDmarc)),
        ("spamassassin", has(|o| !o.host.is_empty() && o.spam.enabled), spam(SpamChange::Enabled(false))),
        ("spambox", has(|o| !o.host.is_empty() && o.spam.folder), spam(SpamChange::Folder(false))),
    ];
    for (name, on, off) in steps {
        match p.flag(name) {
            Ok(None) => {}
            Ok(Some(true)) if on => {}
            Ok(Some(true)) if now.as_ref().is_some_and(|o| !o.host.is_empty()) => {
                problem(name, "The server's settings turn it off for new accounts.");
            }
            Ok(Some(true)) => problem(name, "No mail server is set up on this server."),
            Ok(Some(false)) if !on => {}
            Ok(Some(false)) => match call(c, off) {
                Ok(Reply::Domains(all)) => {
                    all.iter().filter(|r| !r.done).for_each(|r| problem(name, &r.message));
                }
                Ok(_) => {}
                Err(Stop::Message(why)) => problem(name, &why),
                Err(Stop::Denied) => problem(name, "Access was denied."),
            },
            Err(why) => problem(name, &why),
        }
    }
    let routing = p.text("mxcheck").and_then(|word| routing(word).map_err(|why| problem("mxcheck", &why)).ok());
    if let Some(routing) = routing
        && let Err(Stop::Message(why)) = call(c, Op::SetRouting { account: account(), domain: domain.into(), routing })
    {
        problem("mxcheck", &why);
    }
    Ok(report)
}
