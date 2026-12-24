//! UAPI `Email`, `EmailAuth`, `Mailboxes` and `SpamAssassin`: the mail of one account.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_api::{Params, object};
use panelkeel_proto::dns::{self, Record, StoredRecord};
use panelkeel_proto::files::{Kind, Work};
use panelkeel_proto::mail::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const EMAIL: &[(&str, Handler)] = &[
    ("list_filters_backups", crate::backup::domains_with_filters),
    ("list_forwarders_backups", crate::backup::domains_with_forwarders),
    ("account_name", account_name),
    ("add_auto_responder", add_auto_responder),
    ("add_domain_forwarder", add_domain_forwarder),
    ("add_forwarder", add_forwarder),
    ("add_list", crate::lists::add_list),
    ("add_mx", add_mx),
    ("add_pop", add_pop),
    ("add_spam_filter", add_spam_filter),
    ("change_mx", change_mx),
    ("count_auto_responders", |c| Ok(json!(overview(c)?.responders.len()))),
    ("count_filters", |c| Ok(json!(overview(c)?.filters.len()))),
    ("count_forwarders", |c| Ok(json!(overview(c)?.forwarders.len()))),
    ("count_lists", crate::lists::count_lists),
    ("count_pops", |c| Ok(json!(overview(c)?.mailboxes.len()))),
    ("delete_auto_responder", delete_auto_responder),
    ("delete_domain_forwarder", delete_domain_forwarder),
    ("delete_filter", |c| change_filter(c, FilterChange::Delete).map(|_| Value::Null)),
    ("delete_forwarder", delete_forwarder),
    ("delete_held_messages", |c| held(c, true)),
    ("delete_list", crate::lists::delete_list),
    ("delete_mx", delete_mx),
    ("delete_pop", delete_pop),
    ("disable_filter", |c| change_filter(c, FilterChange::Disable)),
    ("disable_mailbox_autocreate", |c| change(c, Change::AutoCreate(false)).map(|()| json!(1))),
    ("disable_spam_assassin", |c| spam(c, SpamChange::Enabled(false))),
    ("disable_spam_autodelete", disable_spam_autodelete),
    ("disable_spam_box", |c| spam(c, SpamChange::Folder(false))),
    ("dispatch_client_settings", dispatch_client_settings),
    ("edit_pop_quota", edit_pop_quota),
    ("enable_filter", |c| change_filter(c, FilterChange::Enable)),
    ("enable_mailbox_autocreate", |c| change(c, Change::AutoCreate(true)).map(|()| json!(1))),
    ("enable_spam_assassin", |c| spam(c, SpamChange::Enabled(true))),
    ("enable_spam_box", |c| spam(c, SpamChange::Folder(true))),
    ("fetch_charmaps", |_| Ok(json!([{ "map": CHARSET }]))),
    ("get_auto_responder", get_auto_responder),
    ("get_charsets", |_| Ok(json!([CHARSET]))),
    ("get_client_settings", get_client_settings),
    ("get_default_email_quota", |c| Ok(json!(overview(c)?.default_quota << 20))),
    ("get_default_email_quota_mib", |c| Ok(json!(overview(c)?.default_quota))),
    ("get_disk_usage", get_disk_usage),
    ("get_filter", get_filter),
    ("get_held_message_count", |c| held(c, false)),
    ("get_lists_total_disk_usage", crate::lists::total_disk_usage),
    ("get_mailbox_autocreate", get_mailbox_autocreate),
    ("get_main_account_disk_usage", |c| Ok(json!(human(main_usage(c)?, " ")))),
    ("get_main_account_disk_usage_bytes", |c| Ok(json!(main_usage(c)?))),
    ("get_max_email_quota", |c| Ok(json!(overview(c)?.largest_quota << 20))),
    ("get_max_email_quota_mib", |c| Ok(json!(overview(c)?.largest_quota))),
    ("get_pop_quota", get_pop_quota),
    ("get_spam_settings", get_spam_settings),
    ("get_webmail_settings", get_webmail_settings),
    // Passwords are accepted only over encrypted connections.
    ("has_plaintext_authentication", |c| overview(c).map(|_| json!(0))),
    ("hold_outgoing", |c| nothing(change(c, Change::Outgoing(Outgoing::Held)))),
    ("list_auto_responders", list_auto_responders),
    ("list_default_address", list_default_address),
    ("list_domain_forwarders", list_domain_forwarders),
    ("list_filters", list_filters),
    ("list_forwarders", list_forwarders),
    ("list_lists", crate::lists::list_mailing_lists),
    ("list_mail_domains", list_mail_domains),
    ("list_mxs", list_mxs),
    ("set_manual_mx_redirects", |c| redirect(c, true)),
    ("unset_manual_mx_redirects", |c| redirect(c, false)),
    ("list_pops", list_pops),
    ("list_pops_with_disk", list_pops_with_disk),
    ("passwd_list", crate::lists::passwd_list),
    ("passwd_pop", passwd_pop),
    ("release_outgoing", |c| nothing(change(c, Change::Outgoing(Outgoing::Allowed)))),
    ("reorder_filters", reorder_filters),
    ("set_always_accept", set_always_accept),
    ("set_default_address", set_default_address),
    ("set_list_privacy_options", crate::lists::set_list_privacy_options),
    ("store_filter", store_filter),
    ("suspend_incoming", |c| nothing(change(c, Change::SuspendIncoming(true)))),
    ("suspend_login", |c| nothing(change(c, Change::SuspendLogin(true)))),
    // These two are documented to return 1, unlike the others.
    ("suspend_outgoing", |c| change(c, Change::Outgoing(Outgoing::Refused)).map(|()| json!(1))),
    ("terminate_mailbox_sessions", terminate_mailbox_sessions),
    ("trace_filter", trace_filter),
    ("trace_filter_data", trace_filter_data),
    ("unsuspend_incoming", |c| change(c, Change::SuspendIncoming(false)).map(|()| json!(1))),
    ("unsuspend_login", |c| nothing(change(c, Change::SuspendLogin(false)))),
    ("unsuspend_outgoing", |c| nothing(change(c, Change::Outgoing(Outgoing::Allowed)))),
    ("add_mailman_delegates", crate::lists::add_mailman_delegates),
    ("export_lists", crate::lists::export_lists),
    ("generate_mailman_otp", crate::lists::generate_mailman_otp),
    ("get_mailman_delegates", crate::lists::get_mailman_delegates),
    ("has_delegated_mailman_lists", crate::lists::has_delegated_mailman_lists),
    ("remove_mailman_delegates", crate::lists::remove_mailman_delegates),
    ("verify_password", verify_password),
    ("stats_db_status", crate::delivery::stats_db_status),
    ("trace_delivery", crate::delivery::trace_delivery),
    ("browse_mailbox", browse_mailbox),
    // The service that this once was for has ended.
    ("check_fastmail", |c| overview(c).map(|_| Value::Null)),
    ("fts_rescan_mailbox", fts_rescan_mailbox),
    ("get_archiving_configuration", get_archiving_configuration),
    ("get_archiving_default_configuration", |c| archives(c).map(|a| directions(&a.default, a.lists))),
    ("get_archiving_types", get_archiving_types),
    // The name in the address where the backup part gives the file.
    ("list_system_filter_info", |c| {
        overview(c).map(|_| json!({ "filter_info": format!("filter_info.{}.yaml.gz", c.user) }))
    }),
    ("set_archiving_configuration", set_archiving_configuration),
    ("set_archiving_default_configuration", set_archiving_default_configuration),
];

pub const EMAIL_AUTH: &[(&str, Handler)] = &[
    ("apply_dmarc", |c| domains(c, DomainAction::Dmarc(c.params.required("policy")?.into()), false)),
    ("disable_dkim", |c| domains(c, DomainAction::DisableDkim, true)),
    ("enable_dkim", |c| domains(c, DomainAction::EnableDkim, true)),
    ("ensure_dkim_keys_exist", |c| domains(c, DomainAction::EnsureKeys, true)),
    ("fetch_dkim_private_keys", |c| domains(c, DomainAction::Keys, true)),
    ("install_dkim_private_keys", |c| {
        domains(c, DomainAction::InstallKeys(c.params.list("key").into_iter().map(Secret).collect()), true)
    }),
    ("install_spf_records", |c| domains(c, DomainAction::Spf(c.params.list("record")), true)),
    ("remove_dmarc", |c| domains(c, DomainAction::RemoveDmarc, false)),
    ("validate_current_dkims", |c| checks(c, true, dkim_check)),
    ("validate_current_dmarcs", |c| checks(c, false, dmarc_check)),
    ("validate_current_ptrs", crate::lookup::pointers),
    ("validate_current_spfs", |c| checks(c, true, spf_check)),
];

pub const MAILBOXES: &[(&str, Handler)] = &[
    ("expunge_mailbox_messages", |c| expunge(c, Folder::Name(c.params.required("mailbox")?.into()))),
    ("expunge_messages_for_mailbox_guid", |c| expunge(c, Folder::Guid(c.params.required("mailbox_guid")?.into()))),
    ("get_mailbox_status_list", get_mailbox_status_list),
    ("has_utf8_mailbox_names", has_utf8_mailbox_names),
    ("set_utf8_mailbox_names", set_utf8_mailbox_names),
];

pub const SPAM_ASSASSIN: &[(&str, Handler)] = &[
    ("clear_spam_box", clear_spam_box),
    ("get_symbolic_test_names", get_symbolic_test_names),
    ("get_user_preferences", |c| overview(c).map(|o| preferences(&o.spam))),
    ("update_user_preference", update_user_preference),
];

/// Everything is stored and sent in it.
const CHARSET: &str = "utf-8";

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Mail(op))? {
        AnyReply::Mail(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Result<(), Stop> {
    match call(c, op)? {
        Reply::Done => Ok(()),
        _ => Err(unexpected()),
    }
}

/// Documented as null.
fn nothing(result: Result<(), Stop>) -> Handled {
    result.map(|()| Value::Null)
}

pub(crate) fn overview(c: &Ctx) -> Result<Overview, Stop> {
    match call(c, Op::Overview { account: c.user.into() })? {
        Reply::Overview(o) => Ok(*o),
        _ => Err(unexpected()),
    }
}

fn main_domain(c: &Ctx) -> Result<String, Stop> {
    overview(c)?.domains.into_iter().next().map(|d| d.name).ok_or_else(unexpected)
}

/// The address that `email` means: complete, or a name at `domain` or the account's main domain.
fn address(c: &Ctx, key: &str) -> Result<String, Stop> {
    let name = c.params.required(key)?;
    match (name.contains('@'), c.params.text("domain")) {
        // An address at one domain, asked for at another, is a mistake.
        (true, Some(d)) if !name.to_ascii_lowercase().ends_with(&format!("@{}", d.to_ascii_lowercase())) => {
            Err(format!("“{key}” and “domain” do not belong together.").into())
        }
        (true, _) => Ok(name.into()),
        (false, Some(d)) => Ok(format!("{name}@{d}")),
        (false, None) => Ok(format!("{name}@{}", main_domain(c)?)),
    }
}

/// A complete address, or the account's name for its main mailbox.
fn login(c: &Ctx, key: &str) -> Result<String, Stop> {
    Ok(c.params.required(key)?.into())
}

/// The published functions take Perl's expressions, some with their slashes.
pub(crate) fn pattern(c: &Ctx) -> Result<Option<Regex>, Stop> {
    let Some(text) = c.params.text("regex") else { return Ok(None) };
    let bare = text.strip_prefix('/').and_then(|t| t.strip_suffix('/')).unwrap_or(text);
    let made = regex::RegexBuilder::new(bare).size_limit(1 << 20).build();
    made.map(Some).map_err(|_| "“regex” is not a valid regular expression.".into())
}

pub(crate) fn fits(pattern: &Option<Regex>, texts: &[&str]) -> bool {
    pattern.as_ref().is_none_or(|p| texts.iter().any(|t| p.is_match(t)))
}

fn at(address: &str, domain: &str) -> bool {
    address.rsplit_once('@').is_some_and(|(_, d)| d.eq_ignore_ascii_case(domain))
}

fn domain<'a>(o: &'a Overview, name: &str) -> Result<&'a Domain, Stop> {
    let found = o.domains.iter().find(|d| d.name.eq_ignore_ascii_case(name));
    found.ok_or_else(|| format!("The account has no domain “{}”.", name.escape_debug()).into())
}

/// The one named in `domain`, or all.
fn wanted_domains<'a>(c: &Ctx, o: &'a Overview) -> Result<Vec<&'a Domain>, Stop> {
    match c.params.text("domain") {
        Some(name) => Ok(vec![domain(o, name)?]),
        None => Ok(o.domains.iter().collect()),
    }
}

fn mailbox<'a>(o: &'a Overview, address: &str) -> Result<&'a Mailbox, Stop> {
    let found = o.mailboxes.iter().find(|m| m.address.eq_ignore_ascii_case(address));
    found.ok_or_else(|| format!("There is no mailbox “{}”.", address.escape_debug()).into())
}

// ---- mailboxes ----

fn account_name(c: &Ctx) -> Handled {
    let o = overview(c)?;
    // Undocumented: `account` is the address in question, and `display` changes only how the main one is named.
    match c.params.text("account").filter(|a| *a != c.user) {
        Some(a) => Ok(json!(mailbox(&o, a)?.address)),
        None if c.params.flag("display")? == Some(true) => Ok(json!("Main Account")),
        None => Ok(json!(c.user)),
    }
}

fn quota(text: Option<&str>) -> Result<Quota, Stop> {
    match text {
        None => Ok(Quota::Default),
        Some("0" | "unlimited") => Ok(Quota::Unlimited),
        Some(n) => {
            n.parse().map(Quota::Mb).map_err(|_| "The quota must be a whole number of MB, or “unlimited”.".into())
        }
    }
}

fn add_pop(c: &Ctx) -> Handled {
    let p = c.params;
    let address = address(c, "email")?;
    let password = match (p.text("password"), p.text("password_hash")) {
        (Some(_), Some(_)) => return Err("Use only one of “password” and “password_hash”.".into()),
        (None, Some(h)) => NewPassword::Hash(Secret(h.into())),
        _ => NewPassword::Plain(Secret(p.required("password")?.into())),
    };
    let welcome = p.flag("send_welcome_email")? == Some(true);
    let quota = quota(p.text("quota"))?;
    // There is no copy of the list of mailboxes that could be left as it is, so it changes nothing.
    c.params.flag("skip_update_db")?;
    done(c, Op::AddMailbox { account: c.user.into(), address: address.clone(), password, quota, welcome })?;
    Ok(json!(address.to_ascii_lowercase().replacen('@', "+", 1)))
}

fn delete_pop(c: &Ctx) -> Handled {
    let keep_files = c.params.text("flags") == Some("passwd");
    let address = address(c, "email")?;
    // The quota is part of the mailbox. There is no other file with it that could stay.
    c.params.flag("skip_quota")?;
    nothing(done(c, Op::DeleteMailbox { account: c.user.into(), address, keep_files }))
}

fn change(c: &Ctx, change: Change) -> Result<(), Stop> {
    done(c, Op::ChangeMailbox { account: c.user.into(), address: login(c, "email")?, change })
}

fn passwd_pop(c: &Ctx) -> Handled {
    let change = Change::Password(Secret(c.params.required("password")?.into()));
    nothing(done(c, Op::ChangeMailbox { account: c.user.into(), address: address(c, "email")?, change }))
}

fn edit_pop_quota(c: &Ctx) -> Handled {
    let mut quota = quota(c.params.text("quota"))?;
    let largest = overview(c)?.largest_quota;
    if matches!(quota, Quota::Mb(n) if n > largest) {
        // Documented for this function, unlike for `add_pop`.
        c.warn(format!("The quota is {largest} MB, which is the largest possible one."));
        quota = Quota::Mb(largest);
    }
    let address = address(c, "email")?;
    nothing(done(c, Op::ChangeMailbox { account: c.user.into(), address, change: Change::Quota(quota) }))
}

fn get_pop_quota(c: &Ctx) -> Handled {
    // Undocumented for an unlimited one: 0, as where a quota is set.
    let mb = mailbox(&overview(c)?, &address(c, "email")?)?.quota_mb.unwrap_or(0);
    Ok(json!(if c.params.flag("as_bytes")? == Some(true) { mb << 20 } else { mb }))
}

fn verify_password(c: &Ctx) -> Handled {
    let password = Secret(c.params.required("password")?.into());
    match call(c, Op::CheckPassword { account: c.user.into(), address: address(c, "email")?, password })? {
        Reply::Fits(f) => Ok(json!(f as u8)),
        _ => Err(unexpected()),
    }
}

fn held(c: &Ctx, delete: bool) -> Handled {
    match call(c, Op::Held { account: c.user.into(), address: login(c, "email")?, delete })? {
        Reply::Count(n) => Ok(json!(n)),
        _ => Err(unexpected()),
    }
}

fn get_mailbox_autocreate(c: &Ctx) -> Handled {
    let (name, o) = (login(c, "email")?, overview(c)?);
    Ok(json!(if name == c.user { o.main_auto_create } else { mailbox(&o, &name)?.auto_create } as u8))
}

fn terminate_mailbox_sessions(c: &Ctx) -> Handled {
    nothing(done(c, Op::EndSessions { account: c.user.into() }))
}

fn usage(c: &Ctx, addresses: Vec<String>) -> Result<Vec<Usage>, Stop> {
    match call(c, Op::Usage { account: c.user.into(), addresses })? {
        Reply::Usage(u) => Ok(u),
        _ => Err(unexpected()),
    }
}

fn main_usage(c: &Ctx) -> Result<u64, Stop> {
    Ok(usage(c, vec![c.user.into()])?.first().map_or(0, |u| u.bytes))
}

fn mb(bytes: u64) -> f64 {
    // Two digits, like the published examples.
    (bytes as f64 / 1048576.0 * 100.0).round() / 100.0
}

pub(crate) fn human(bytes: u64, space: &str) -> String {
    let (mut n, mut unit) = (bytes as f64, "bytes");
    for bigger in ["KB", "MB", "GB", "TB"] {
        if n < 1024.0 {
            break;
        }
        (n, unit) = (n / 1024.0, bigger);
    }
    format!("{}{space}{unit}", (n * 100.0).round() / 100.0)
}

fn get_disk_usage(c: &Ctx) -> Handled {
    let (user, domain) = (c.params.required("user")?, c.params.required("domain")?);
    let wanted = format!("{user}@{domain}").to_ascii_lowercase();
    let login = match mailbox(&overview(c)?, &wanted) {
        Ok(m) => m.address.clone(),
        Err(_) if user == c.user => user.into(),
        Err(e) => return Err(e),
    };
    let bytes = usage(c, vec![login.clone()])?.first().map_or(0, |u| u.bytes);
    Ok(json!({ "diskused": mb(bytes), "domain": domain, "login": login, "user": user }))
}

/// In webmail, only the main mailbox itself sees the main mailbox.
fn shows_main(c: &Ctx) -> bool {
    c.mailbox().is_none_or(|own| own == c.user)
}

fn list_pops(c: &Ctx) -> Handled {
    let (o, pattern) = (overview(c)?, pattern(c)?);
    // The list is checked when it changes, not when it is read, so there is nothing to leave out.
    c.params.flag("no_validate")?;
    let mut rows = vec![];
    if shows_main(c) && c.params.flag("skip_main")? != Some(true) && fits(&pattern, &[c.user]) {
        rows.push(json!({ "email": c.user, "login": "Main Account", "suspended_incoming": 0, "suspended_login": 0 }));
    }
    rows.extend(o.mailboxes.iter().filter(|m| fits(&pattern, &[&m.address])).map(|m| {
        json!({
            "email": m.address, "login": m.address, "suspended_incoming": m.incoming_suspended as u8,
            "suspended_login": m.login_suspended as u8,
        })
    }));
    Ok(json!(rows))
}

fn list_pops_with_disk(c: &Ctx) -> Handled {
    let (o, p, pattern) = (overview(c)?, c.params, pattern(c)?);
    // The list is checked when it changes, not when it is read, so there is nothing to leave out.
    c.params.flag("no_validate")?;
    let most = match p.text("maxaccounts") {
        Some(n) => n.parse().map_err(|_| "“maxaccounts” must be a whole number.")?,
        None => usize::MAX,
    };
    let (wanted_domain, name) = (p.text("domain"), p.text("email"));
    let infinite = match (p.text("infinityimg"), p.flag("infinitylang")?) {
        // It becomes part of a page, so nothing in it may end the attribute.
        (Some(image), _) => json!(format!("<img src=\"{}\" border=\"0\" alt=\"\" />", html(image))),
        (None, Some(true)) => json!("∞"),
        _ => json!("unlimited"),
    };
    let restrictions = p.flag("get_restrictions")? == Some(true);
    let mut found: Vec<_> = o.mailboxes.iter().filter_map(|m| Some((m, m.address.rsplit_once('@')?))).collect();
    found.retain(|(m, (local, domain))| {
        wanted_domain.is_none_or(|d| d.eq_ignore_ascii_case(domain))
            && name.is_none_or(|n| n.eq_ignore_ascii_case(local) || n.eq_ignore_ascii_case(&m.address) || n == c.user)
            // The published example is for the part before the "@".
            && fits(&pattern, &[local, &m.address])
    });
    // Undocumented: the main mailbox belongs to no address, so a search by one leaves it out.
    let main = shows_main(c)
        && wanted_domain.is_none()
        && name.is_none_or(|n| n == c.user)
        && fits(&pattern, &[c.user])
        && most > 0;
    found.truncate(most.saturating_sub(main as usize));
    let mut names: Vec<String> = main.then(|| c.user.to_owned()).into_iter().collect();
    names.extend(found.iter().map(|(m, _)| m.address.clone()));
    let used = if p.flag("no_disk")? == Some(true) { vec![] } else { usage(c, names)? };

    let row = |login: &str, email: &str, user: &str, domain: &str, m: Option<&Mailbox>| {
        let (bytes, changed) = used.iter().find(|u| u.address == login).map_or((0, 0), |u| (u.bytes, u.changed));
        let quota = m.and_then(|m| m.quota_mb);
        let percent = quota.filter(|q| *q > 0).map_or(0.0, |q| bytes as f64 / (q << 20) as f64 * 100.0);
        let mut row = json!({
            "_diskquota": quota.unwrap_or(0) << 20, "_diskused": bytes,
            "diskquota": quota.map_or(infinite.clone(), |q| json!(q)), "diskused": bytes >> 20,
            "diskusedpercent": percent.round() as u64,
            // Undocumented: the name suggests steps of 20.
            "diskusedpercent20": (percent / 20.0).round() as u64 * 20, "diskusedpercent_float": percent,
            "domain": domain, "email": email,
            "humandiskquota": quota.map_or("None".into(), |q| human(q << 20, "\u{a0}")),
            "humandiskused": human(bytes, "\u{a0}"), "login": login, "mtime": changed,
            "txtdiskquota": quota.map_or(json!("unlimited"), |q| json!(q)), "user": user,
        });
        if restrictions {
            let (sign_in, incoming, outgoing) =
                m.map_or((false, false, o.outgoing), |m| (m.login_suspended, m.incoming_suspended, m.outgoing));
            let (held, refused) = (outgoing == Outgoing::Held, outgoing == Outgoing::Refused);
            row["suspended_login"] = json!(sign_in as u8);
            row["suspended_incoming"] = json!(incoming as u8);
            row["suspended_outgoing"] = json!(refused as u8);
            row["hold_outgoing"] = json!(held as u8);
            row["has_suspended"] = json!((sign_in || incoming || held || refused) as u8);
        }
        row
    };
    let first = o.domains.first().map_or("", |d| d.name.as_str());
    let mut rows: Vec<Value> = main.then(|| row(c.user, "Main Account", c.user, first, None)).into_iter().collect();
    rows.extend(found.iter().map(|(m, (local, domain))| row(&m.address, &m.address, local, domain, Some(m))));
    Ok(json!(rows))
}

// ---- mail programs ----

/// The mailbox that a function is about, which is the main one if none is named.
fn named(c: &Ctx, o: &Overview) -> Result<String, Stop> {
    match c.params.text("account").filter(|a| *a != c.user) {
        Some(a) => Ok(mailbox(o, a)?.address.clone()),
        None => Ok(c.user.into()),
    }
}

fn get_client_settings(c: &Ctx) -> Handled {
    let o = overview(c)?;
    let account = named(c, &o)?;
    let main = o.domains.first().map_or("", |d| d.name.as_str());
    // The server's own name, because its certificate is for that. The names of
    // the calendar service are missing, as documented where there is none.
    Ok(json!({
        "account": account, "activesync_available": 0, "display": account,
        "domain": account.rsplit_once('@').map_or(main, |(_, d)| d), "from_archiving": 0,
        "has_plaintext_authentication": 0, "inbox_host": o.host, "inbox_insecure_port": 143, "inbox_port": 993,
        "inbox_service": "imap", "inbox_username": account, "mail_domain": o.host, "smtp_host": o.host,
        "smtp_insecure_port": 25, "smtp_port": 465, "smtp_username": account,
    }))
}

fn get_webmail_settings(c: &Ctx) -> Handled {
    let o = overview(c)?;
    Ok(json!({ "domain": o.host, "has_maildir": 1, "user": named(c, &o)? }))
}

fn dispatch_client_settings(c: &Ctx) -> Handled {
    let to = c.params.required("to")?.to_owned();
    nothing(done(c, Op::SendSettings { account: c.user.into(), address: login(c, "account")?, to }))
}

// ---- forwarders ----

/// Reads `fwdopt` and the parameters that go with it.
fn targets(c: &Ctx) -> Result<Vec<Target>, Stop> {
    let p = c.params;
    let one = |t| Ok(vec![t]);
    match p.required("fwdopt")? {
        "fwd" => {
            let all = p.required("fwdemail")?.split(',').map(str::trim).filter(|a| !a.is_empty());
            // Undocumented: a name without a domain is a system user, as in the forwarding files.
            Ok(all.map(|a| if a.contains('@') { Target::Address(a.into()) } else { Target::User(a.into()) }).collect())
        }
        "system" => one(Target::User(p.text("fwdsystem").unwrap_or(c.user).into())),
        "fail" => one(Target::Fail(p.text("failmsgs").unwrap_or_default().into())),
        "blackhole" => one(Target::Discard),
        "pipe" => one(Target::Pipe(p.required("pipefwd")?.into())),
        _ => Err("“fwdopt” must be “fwd”, “system”, “fail”, “blackhole” or “pipe”.".into()),
    }
}

fn add_forwarder(c: &Ctx) -> Handled {
    let (address, to, domain) = (address(c, "email")?, targets(c)?, c.params.required("domain")?);
    let before = overview(c)?.forwarders;
    done(c, Op::AddForwarders { account: c.user.into(), address, to })?;
    let after = overview(c)?.forwarders.into_iter().filter(|f| !before.contains(f));
    Ok(after.map(|(email, to)| json!({ "domain": domain, "email": email, "forward": to })).collect())
}

fn delete_forwarder(c: &Ctx) -> Handled {
    let (address, to) = (login(c, "address")?, c.params.required("forwarder")?.into());
    nothing(done(c, Op::DeleteForwarder { account: c.user.into(), address, to }))
}

fn html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn uri(text: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    text.bytes().map(|b| if plain(b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn list_forwarders(c: &Ctx) -> Handled {
    let (o, pattern) = (overview(c)?, pattern(c)?);
    let wanted = &domain(&o, c.params.required("domain")?)?.name;
    let found = o.forwarders.iter().filter(|(a, to)| at(a, wanted) && fits(&pattern, &[a, to]));
    let row = |(a, to): &(String, String)| {
        json!({
            "dest": a, "forward": to, "html_dest": html(a), "html_forward": html(to), "uri_dest": uri(a),
            "uri_forward": uri(to),
        })
    };
    Ok(found.map(row).collect())
}

fn add_domain_forwarder(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.to_ascii_lowercase();
    let to = Some(c.params.required("destdomain")?.into());
    done(c, Op::ForwardDomain { account: c.user.into(), domain: domain.clone(), to })?;
    Ok(json!(format!("The domain is forwarded. File: /etc/vdomainaliases/{domain}")))
}

fn delete_domain_forwarder(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.into();
    nothing(done(c, Op::ForwardDomain { account: c.user.into(), domain, to: None }))
}

fn list_domain_forwarders(c: &Ctx) -> Handled {
    let o = overview(c)?;
    let row = |d: &&Domain| Some(json!({ "dest": d.name, "forward": d.forward_to.as_ref()? }));
    Ok(wanted_domains(c, &o)?.iter().filter_map(row).collect())
}

fn set_default_address(c: &Ctx) -> Handled {
    let domain = match c.params.text("domain") {
        Some(d) => d.to_ascii_lowercase(),
        None => main_domain(c)?,
    };
    let Ok([to]) = <[Target; 1]>::try_from(targets(c)?) else {
        return Err("A default address has one destination.".into());
    };
    done(c, Op::SetDefault { account: c.user.into(), domain: domain.clone(), to })?;
    let o = overview(c)?;
    Ok(json!([{ "domain": domain, "dest": self::domain(&o, &domain)?.default }]))
}

fn list_default_address(c: &Ctx) -> Handled {
    if c.params.required("user")? != c.user {
        return Err("“user” must be the account itself.".into());
    }
    let o = overview(c)?;
    let row = |d: &&Domain| json!({ "domain": d.name, "defaultaddress": d.default });
    Ok(wanted_domains(c, &o)?.iter().map(row).collect())
}

// ---- automatic answers ----

fn number<T: std::str::FromStr>(p: &Params, key: &str) -> Result<T, Stop> {
    p.required(key)?.parse().map_err(|_| format!("“{key}” must be a whole number.").into())
}

fn charset(c: &Ctx, key: &str) {
    if c.params.text(key).is_some_and(|t| !t.eq_ignore_ascii_case(CHARSET)) {
        c.warn(format!("“{key}” had no effect: the character set is always UTF-8."));
    }
}

fn add_auto_responder(c: &Ctx) -> Handled {
    let p = c.params;
    p.required("domain")?;
    charset(c, "charset");
    // Without one of the times there is no limit. Documented as required, but other programs leave them empty.
    let time = |key| if p.text(key).is_some() { number(p, key) } else { Ok(0) };
    let responder = Responder {
        from: p.required("from")?.into(),
        subject: p.required("subject")?.into(),
        body: p.required("body")?.into(),
        html: p.flag("is_html")? == Some(true),
        interval: number(p, "interval")?,
        start: time("start")?,
        stop: time("stop")?,
    };
    nothing(done(
        c,
        Op::SetResponder { account: c.user.into(), address: address(c, "email")?, responder: Some(responder) },
    ))
}

fn get_auto_responder(c: &Ctx) -> Handled {
    let (address, o) = (address(c, "email")?.to_ascii_lowercase(), overview(c)?);
    charset(c, "temp_charset");
    let r = o.responders.get(&address).ok_or("There is no automatic answer for this address.")?;
    Ok(json!({
        "body": r.body, "charset": CHARSET, "from": r.from, "interval": r.interval, "is_html": r.html as u8,
        "start": r.start, "stop": r.stop, "subject": r.subject,
    }))
}

fn delete_auto_responder(c: &Ctx) -> Handled {
    let address = address(c, "email")?;
    nothing(done(c, Op::SetResponder { account: c.user.into(), address, responder: None }))
}

fn list_auto_responders(c: &Ctx) -> Handled {
    let (o, pattern) = (overview(c)?, pattern(c)?);
    let wanted = &domain(&o, c.params.required("domain")?)?.name;
    let found = o.responders.iter().filter(|(a, r)| at(a, wanted) && fits(&pattern, &[a, &r.subject]));
    Ok(found.map(|(a, r)| json!({ "email": a, "subject": r.subject })).collect())
}

// ---- filters ----

/// None: the filters of the whole account.
fn filter_owner(c: &Ctx) -> Option<String> {
    let asked = c.params.text("account");
    match c.mailbox() {
        // In webmail the account's own filters and settings are out of reach, so its name means nothing here.
        Some(own) if own != c.user => Some(asked.unwrap_or(&own).into()),
        _ => asked.filter(|a| *a != c.user).map(Into::into),
    }
}

/// The main mailbox has no filters and settings of its own: they are the whole account's, which webmail does not show.
fn not_the_accounts(c: &Ctx, owner: &Option<String>) -> Result<(), Stop> {
    if owner.is_none() && c.mailbox().is_some() {
        return Err("In webmail, the main mailbox does not show the settings of the whole account.".into());
    }
    Ok(())
}

fn filters(c: &Ctx) -> Result<Vec<Filter>, Stop> {
    let o = overview(c)?;
    let owner = filter_owner(c);
    not_the_accounts(c, &owner)?;
    match owner {
        None => Ok(o.filters),
        Some(a) => Ok(o.mailbox_filters.get(&mailbox(&o, &a)?.address).cloned().unwrap_or_default()),
    }
}

/// Values of `name1`, `name2` and so on, by their number.
fn numbered<'a>(p: &'a Params, name: &str) -> std::collections::BTreeMap<u32, &'a str> {
    let number = |k: &str| k.strip_prefix(name).filter(|n| n.starts_with(|c: char| c.is_ascii_digit()))?.parse().ok();
    p.pairs().filter_map(|(k, v)| Some((number(k)?, v))).collect()
}

fn store_filter(c: &Ctx) -> Handled {
    let p = c.params;
    let [parts, matches, values, opts, actions, dests] =
        ["part", "match", "val", "opt", "action", "dest"].map(|n| numbered(p, n));
    let mut rules = vec![];
    for (n, part) in &parts {
        rules.push(Rule {
            part: part.to_string(),
            operator: matches.get(n).copied().unwrap_or_default().into(),
            value: values.get(n).copied().unwrap_or_default().into(),
            and: match opts.get(n).copied().unwrap_or("or") {
                "and" => true,
                "or" | "" | "null" => false,
                _ => return Err(format!("“opt{n}” must be “and” or “or”.").into()),
            },
        });
    }
    if let Some(n) = matches.keys().chain(values.keys()).find(|n| !parts.contains_key(n)) {
        return Err(format!("“part{n}” is missing.").into());
    }
    let mut steps = vec![];
    for (n, action) in &actions {
        let dest = || {
            let to = dests.get(n).filter(|d| !d.is_empty());
            to.map(|d| d.to_string()).ok_or_else(|| format!("“dest{n}” is missing."))
        };
        steps.push(match *action {
            "deliver" => Action::Deliver(dest()?),
            "save" => Action::Save(dest()?),
            "pipe" => Action::Pipe(dest()?),
            "fail" => Action::Fail,
            "finish" => Action::Finish,
            _ => return Err(format!("“action{n}” must be “deliver”, “save”, “pipe”, “fail” or “finish”.").into()),
        });
    }
    let (address, replaces) = (filter_owner(c), p.text("oldfiltername").map(Into::into));
    let name: String = p.required("filtername")?.into();
    // A filter that is off stays off when it is changed.
    let old = replaces.as_ref().unwrap_or(&name);
    let enabled = filters(c)?.iter().find(|f| f.name == *old).is_none_or(|f| f.enabled);
    let filter = Filter { name, enabled, rules, actions: steps };
    done(c, Op::StoreFilter { account: c.user.into(), address: address.clone(), replaces, filter })?;
    // Documented: only for the filter of one mailbox.
    Ok(address.map_or(json!({}), |a| json!({ "account": a })))
}

fn change_filter(c: &Ctx, change: FilterChange) -> Handled {
    c.params.required("account")?;
    let name = c.params.required("filtername")?;
    done(c, Op::ChangeFilter { account: c.user.into(), address: filter_owner(c), name: name.into(), change })?;
    Ok(json!({ "filtername": name, "updated": 1 }))
}

fn reorder_filters(c: &Ctx) -> Handled {
    let names: Vec<String> = numbered(c.params, "filter").into_values().map(Into::into).collect();
    if names.is_empty() {
        return Err("The “filter1” parameter is required.".into());
    }
    nothing(done(c, Op::OrderFilters { account: c.user.into(), address: login(c, "mailbox")?, names }))
}

fn rules(f: &Filter, numbers: bool) -> Vec<Value> {
    let row = |(i, r): (usize, &Rule)| {
        let opt = if i + 1 == f.rules.len() { "null" } else { ["or", "and"][r.and as usize] };
        let mut row = json!({ "match": r.operator, "opt": opt, "part": r.part, "val": r.value });
        if numbers {
            row["number"] = json!(i + 1);
        }
        row
    };
    f.rules.iter().enumerate().map(row).collect()
}

fn actions(f: &Filter, numbers: bool) -> Vec<Value> {
    let row = |(i, a): (usize, &Action)| {
        let (action, dest) = match a {
            Action::Deliver(to) => ("deliver", to.as_str()),
            Action::Save(to) => ("save", to.as_str()),
            Action::Pipe(to) => ("pipe", to.trim_start_matches('|')),
            Action::Fail => ("fail", ""),
            Action::Finish => ("finish", ""),
        };
        let mut row = json!({ "action": action, "dest": dest });
        if numbers {
            row["number"] = json!(i + 1);
        }
        row
    };
    f.actions.iter().enumerate().map(row).collect()
}

fn list_filters(c: &Ctx) -> Handled {
    let row = |f: &Filter| {
        json!({
            "actions": actions(f, false), "enabled": f.enabled as u8, "filtername": f.name, "rules": rules(f, false),
            // Undocumented. The values here are as they were given.
            "unescaped": true,
        })
    };
    Ok(filters(c)?.iter().map(row).collect())
}

fn get_filter(c: &Ctx) -> Handled {
    c.params.required("account")?;
    let name = c.params.required("filtername")?;
    let all = filters(c)?;
    let f = all.iter().find(|f| f.name == name);
    let f = f.ok_or_else(|| format!("There is no filter named “{}”.", name.escape_debug()))?;
    Ok(json!({
        "actions": actions(f, true), "filtername": f.name, "metadata": { "transformed": 1 }, "rules": rules(f, true),
    }))
}

fn trial(c: &Ctx, message: String) -> Result<(String, String), Stop> {
    match call(c, Op::TryFilters { account: c.user.into(), address: filter_owner(c), message })? {
        Reply::Trial { result, reasoning } => Ok((result, reasoning)),
        _ => Err(unexpected()),
    }
}

fn trace_filter(c: &Ctx) -> Handled {
    // Documented: the text is the body of a message.
    let (result, reasoning) = trial(c, format!("\n{}", c.params.required("msg")?))?;
    // Documented to contain HTML, so what a message says must not become some.
    Ok(json!({ "trace": html(&format!("{reasoning}\n{result}")) }))
}

fn trace_filter_data(c: &Ctx) -> Handled {
    let (result, reasoning) = trial(c, c.params.required("msg")?.replace("\r\n", "\n"))?;
    let (mut matched, mut messages) = (vec![], vec![]);
    for line in reasoning.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(text) = line.strip_prefix("Sub-condition is true:") {
            matched.push(json!({ "sub_condition": 1, "text": text.trim() }));
        } else if let Some(text) = line.strip_prefix("Condition is true:") {
            matched.push(json!({ "sub_condition": 0, "text": text.trim() }));
        } else {
            messages.push(line);
        }
    }
    matched.reverse();
    let outcome = ["Filtering ", "Normal delivery will", "No other deliveries will"];
    let results = result.lines().map(|l| {
        let significant = outcome.iter().any(|o| l.starts_with(o));
        json!({ "significant": significant as u8, "text": l })
    });
    // The test is always for a message with a sender, so it is never an error message.
    Ok(json!({
        "is_error_message": 0, "matched_conditions": matched, "messages": messages,
        "results": results.collect::<Vec<_>>(),
    }))
}

// ---- spam ----

fn spam(c: &Ctx, change: SpamChange) -> Handled {
    nothing(done(c, Op::SetSpam { account: c.user.into(), change }))
}

fn add_spam_filter(c: &Ctx) -> Handled {
    // Documented default.
    let text = c.params.text("required_score").unwrap_or("5");
    let score = text.parse::<f64>().ok().filter(|n| (0.1..1000.0).contains(n)).map(|n| (n * 10.0).round() as u32);
    let score = score.ok_or("“required_score” must be a number above 0 and below 1000.")?;
    let address = filter_owner(c);
    if address.is_some() && overview(c)?.spam.delete_from.is_some_and(|whole| score >= whole) {
        return Err("The score of one mailbox must be lower than the account's own.".into());
    }
    spam(c, SpamChange::DeleteFrom { address, score: Some(score) })
}

fn disable_spam_autodelete(c: &Ctx) -> Handled {
    // It has no parameter for one mailbox. In webmail there is only one.
    spam(c, SpamChange::DeleteFrom { address: c.mailbox(), score: None })?;
    Ok(json!({ "spam_auto_delete": 0 }))
}

fn score(tenths: u32) -> Value {
    if tenths.is_multiple_of(10) { json!(tenths / 10) } else { json!(tenths as f64 / 10.0) }
}

fn get_spam_settings(c: &Ctx) -> Handled {
    let o = overview(c)?;
    let owner = filter_owner(c);
    not_the_accounts(c, &owner)?;
    let own = match &owner {
        Some(a) => mailbox(&o, a)?.delete_spam_from,
        None => o.spam.delete_from,
    };
    // Documented: other names if the mailbox has no setting of its own.
    let inherited = owner.is_some() && own.is_none();
    let (value, prefix) = if inherited { (o.spam.delete_from, "cpuser_") } else { (own, "") };
    let mut all = json!({
        "rewrites_subjects": 0, "spam_as_acl": 1, "spam_box_enabled": o.spam.folder as u8,
        "spam_enabled": o.spam.enabled as u8, "spam_status_changeable": 1,
    });
    all[format!("{prefix}spam_auto_delete")] = json!(value.is_some() as u8);
    all[format!("{prefix}spam_auto_delete_score")] = value.map_or(Value::Null, score);
    Ok(all)
}

/// The four published lists are always there, and others if they are set.
fn preferences(spam: &Spam) -> Value {
    let mut all: Map<String, Value> = ["blacklist_from", "required_score", "score", "whitelist_from"]
        .map(|n| (n.to_owned(), json!([])))
        .into_iter()
        .collect();
    // SpamAssassin's own default.
    all.insert("required_score".into(), json!([5]));
    for (name, values) in &spam.preferences {
        let numbers = || values.iter().filter_map(|v| v.parse::<f64>().ok()).collect::<Vec<_>>();
        all.insert(name.clone(), if name == "required_score" { json!(numbers()) } else { json!(values) });
    }
    Value::Object(all)
}

fn update_user_preference(c: &Ctx) -> Handled {
    let (name, values) = (c.params.required("preference")?.to_owned(), c.params.list("value"));
    spam(c, SpamChange::Preference { name, values })?;
    Ok(preferences(&overview(c)?.spam))
}

fn clear_spam_box(c: &Ctx) -> Handled {
    nothing(done(c, Op::ClearSpam { account: c.user.into() }))
}

// ---- mail exchangers ----

fn exchangers(c: &Ctx, zone: &str) -> Result<Vec<StoredRecord>, Stop> {
    let op = dns::Op::Records { account: Some(c.user.into()), zone: zone.into(), only_mx: true };
    match c.call(AnyOp::Dns(op))? {
        AnyReply::Dns(dns::Reply::Records { records, .. }) => {
            Ok(records.into_iter().filter(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(zone)).collect())
        }
        _ => Err(unexpected()),
    }
}

fn priority(r: &StoredRecord) -> u32 {
    r.data.first().and_then(|p| p.parse().ok()).unwrap_or(0)
}

fn exchanger(r: &StoredRecord) -> &str {
    r.data.get(1).map_or("", |n| n.trim_end_matches('.'))
}

pub fn number_of(r: Routing) -> &'static str {
    match r {
        Routing::Auto => "auto",
        Routing::Local => "local",
        Routing::Secondary => "secondary",
        Routing::Remote => "remote",
    }
}

/// `domain`, `domain-1` … with the `mx_host` of the same number.
pub fn redirects(params: &Params, set: bool) -> Result<Vec<(String, Option<String>)>, String> {
    let of = |name: &str| -> BTreeMap<String, String> {
        let part = |k: &str| k.strip_prefix(name).filter(|r| r.is_empty() || r.starts_with('-')).map(str::to_owned);
        params.pairs().filter_map(|(k, v)| Some((part(k)?, v.trim().to_owned()))).collect()
    };
    let mut hosts = of("mx_host");
    let mut all = vec![];
    for (number, domain) in of("domain") {
        let host = hosts.remove(&number).filter(|h| !h.is_empty());
        if domain.is_empty() {
            return Err(format!("“domain{number}” is empty."));
        }
        if set && host.is_none() {
            return Err(format!("“mx_host{number}” is missing."));
        }
        all.push((domain, host.filter(|_| set)));
    }
    if let Some(number) = hosts.keys().next().filter(|_| set) {
        return Err(format!("“mx_host{number}” has no “domain{number}”."));
    }
    if all.is_empty() { Err("“domain” is missing.".into()) } else { Ok(all) }
}

fn redirect(c: &Ctx, set: bool) -> Handled {
    match call(c, Op::SetRedirects { account: Some(c.user.into()), redirects: redirects(c.params, set)? })? {
        Reply::Redirected(before) => Ok(object(before.into_iter().map(|(d, to)| (d, json!(to))))),
        _ => Err(unexpected()),
    }
}

/// Changes the zone, then the routing if it was asked for, and answers for both.
fn edit_mx(c: &Ctx, zone: &str, op: Option<dns::Op>, routing: Option<Routing>, message: String) -> Handled {
    let before = domain(&overview(c)?, zone)?.detected;
    if let Some(op) = op {
        c.call(AnyOp::Dns(op))?;
    }
    if let Some(routing) = routing {
        done(c, Op::SetRouting { account: c.user.into(), domain: zone.into(), routing })?;
    }
    let o = overview(c)?;
    let d = domain(&o, zone)?;
    let now = |r| (d.detected == r) as u8;
    let warnings: Vec<_> = d.warning.iter().collect();
    Ok(json!({
        "checkmx": {
            "changed": (d.detected != before) as u8, "detected": number_of(d.detected), "isprimary": now(Routing::Local),
            "issecondary": now(Routing::Secondary), "local": now(Routing::Local), "mxcheck": number_of(d.routing),
            "remote": now(Routing::Remote), "secondary": now(Routing::Secondary), "warnings": warnings,
        },
        "results": message, "status": 1, "statusmsg": message,
    }))
}

/// Undocumented for 0: the server decides again.
fn always_accept(c: &Ctx) -> Result<Option<Routing>, Stop> {
    Ok(c.params.flag("alwaysaccept")?.map(|on| if on { Routing::Local } else { Routing::Auto }))
}

fn own_zone(c: &Ctx) -> Result<String, Stop> {
    Ok(domain(&overview(c)?, c.params.required("domain")?)?.name.clone())
}

fn mx(c: &Ctx, zone: &str, line_index: Option<u32>) -> Result<Record, Stop> {
    let exchanger = c.params.required("exchanger")?.trim_end_matches('.');
    let priority: u16 = number(c.params, "priority")?;
    let data = vec![priority.to_string(), format!("{exchanger}.")];
    Ok(Record { line_index, dname: format!("{zone}."), ttl: 14400, record_type: "MX".into(), data })
}

fn edit_zone(c: &Ctx, zone: &str, add: Vec<Record>, edit: Vec<Record>, remove: Vec<u32>) -> dns::Op {
    dns::Op::EditZone { account: Some(c.user.into()), zone: zone.into(), serial: None, add, edit, remove }
}

fn add_mx(c: &Ctx) -> Handled {
    let zone = own_zone(c)?;
    let new = mx(c, &zone, None)?;
    if exchangers(c, &zone)?.iter().any(|r| r.data == new.data) {
        return Err("This mail exchanger exists already.".into());
    }
    let message = format!("Added entry: {} {}", new.data[0], new.data[1]);
    edit_mx(c, &zone, Some(edit_zone(c, &zone, vec![new], vec![], vec![])), always_accept(c)?, message)
}

/// The record with this exchanger. The priority decides only between several.
fn find_mx(c: &Ctx, zone: &str, name: &str, wanted: Option<u32>) -> Result<StoredRecord, Stop> {
    let mut found = exchangers(c, zone)?;
    found.retain(|r| exchanger(r).eq_ignore_ascii_case(name.trim_end_matches('.')));
    if found.len() > 1 {
        let wanted = wanted.ok_or("There are several records for this mail exchanger. Name its priority too.")?;
        found.retain(|r| priority(r) == wanted);
    }
    found.pop().ok_or_else(|| "There is no such mail exchanger.".into())
}

fn change_mx(c: &Ctx) -> Handled {
    let zone = own_zone(c)?;
    let old_priority = c.params.text("oldpriority").map(|_| number(c.params, "oldpriority")).transpose()?;
    let old = find_mx(c, &zone, c.params.required("oldexchanger")?, old_priority)?;
    let new = mx(c, &zone, Some(old.line_index))?;
    let message = format!("Replaced entry: {} by {} {}", old.data.join(" "), new.data[0], new.data[1]);
    let op = (new.data != old.data).then(|| edit_zone(c, &zone, vec![], vec![new], vec![]));
    edit_mx(c, &zone, op, always_accept(c)?, message)
}

fn delete_mx(c: &Ctx) -> Handled {
    let zone = own_zone(c)?;
    let old = find_mx(c, &zone, c.params.required("exchanger")?, Some(number(c.params, "priority")?))?;
    let message = format!("Removed entry: {}", old.data.join(" "));
    edit_mx(c, &zone, Some(edit_zone(c, &zone, vec![], vec![], vec![old.line_index])), None, message)
}

fn set_always_accept(c: &Ctx) -> Handled {
    let kind = match (c.params.text("mxcheck"), c.params.text("alwaysaccept")) {
        (Some(a), Some(b)) if a != b => return Err("Use only one of “mxcheck” and “alwaysaccept”.".into()),
        (a, b) => a.or(b).ok_or("The “mxcheck” parameter is required.")?,
    };
    let all = [Routing::Auto, Routing::Local, Routing::Secondary, Routing::Remote];
    let routing = all.into_iter().find(|r| number_of(*r) == kind);
    let routing = routing.ok_or("“mxcheck” must be “auto”, “local”, “secondary” or “remote”.")?;
    let zone = own_zone(c)?;
    let mut all = edit_mx(c, &zone, None, Some(routing), format!("The mail exchanger type is now: {kind}"))?;
    for name in ["detected", "local", "mxcheck", "remote", "secondary"] {
        all[name] = all["checkmx"][name].clone();
    }
    Ok(all)
}

fn list_mxs(c: &Ctx) -> Handled {
    let o = overview(c)?;
    let mut rows = vec![];
    for d in wanted_domains(c, &o)? {
        let mut found = exchangers(c, &d.name)?;
        found.sort_by_key(priority);
        let now = |r| (d.detected == r) as u8;
        let entry = |(i, r): (usize, &StoredRecord)| {
            json!({
                "domain": d.name, "entrycount": i + 1, "mx": exchanger(r), "priority": priority(r),
                "row": if i % 2 == 0 { "odd" } else { "even" },
            })
        };
        rows.push(json!({
            "alwaysaccept": now(Routing::Local), "detected": number_of(d.detected), "domain": d.name,
            "entries": found.iter().enumerate().map(entry).collect::<Vec<_>>(), "local": now(Routing::Local),
            "mx": found.first().map_or("", exchanger), "mxcheck": number_of(d.routing), "remote": now(Routing::Remote),
            "secondary": now(Routing::Secondary), "status": 1, "statusmsg": "The mail exchangers were read.",
        }));
    }
    Ok(json!(rows))
}

fn list_mail_domains(c: &Ctx) -> Handled {
    crate::domains::no_effect(c, "return_temporary_domain", crate::domains::NO_TEMPORARY)?;
    let (p, o) = (c.params, overview(c)?);
    let (www, wildcard) = (p.flag("add_www")? == Some(true), p.flag("include_wildcard")? == Some(true));
    let mut names = vec![];
    for d in &o.domains {
        names.push(d.name.clone());
        if www {
            names.push(format!("www.{}", d.name));
        }
        if wildcard {
            names.push(format!("*.{}", d.name));
        }
    }
    let row = |name: String| match p.text("select") {
        Some(s) if s.eq_ignore_ascii_case(&name) => json!({ "domain": name, "select": 1 }),
        _ => json!({ "domain": name }),
    };
    Ok(names.into_iter().map(row).collect())
}

// ---- records ----

/// `all`: whether the domains must be named. The others work on all of the account's if none is.
fn named_domains(c: &Ctx, must: bool) -> Result<Vec<String>, Stop> {
    let all = c.params.list("domain");
    if must && all.is_empty() { Err("The “domain” parameter is required.".into()) } else { Ok(all) }
}

fn domains(c: &Ctx, action: DomainAction, must: bool) -> Handled {
    match call(c, Op::Domains { account: Some(c.user.into()), domains: named_domains(c, must)?, action })? {
        Reply::Domains(all) => {
            Ok(all.iter().map(|r| json!({ "domain": r.domain, "msg": r.message, "status": r.done as u8 })).collect())
        }
        Reply::Keys(all) => Ok(all.iter().map(|(d, key)| json!({ "domain": d, "pem": key.0 })).collect()),
        _ => Err(unexpected()),
    }
}

fn checks(c: &Ctx, must: bool, row: fn(&DomainCheck) -> Value) -> Handled {
    match call(c, Op::CheckDomains { account: Some(c.user.into()), domains: named_domains(c, must)? })? {
        Reply::Checks(all) => Ok(all.iter().map(row).collect()),
        _ => Err(unexpected()),
    }
}

/// Shared with the functions for administrators.
pub fn dkim_check(d: &DomainCheck) -> Value {
    let state = d.dkim_state();
    let record = |text: &String| {
        let mut row = json!({ "current": text });
        row["state"] = json!(match state {
            "VALID" | "MISMATCH" => state,
            // Without a key here there is nothing to compare with.
            "NOPUB" => "MISMATCH",
            _ => {
                row["reason"] = json!(if state == "MULTIPLE" {
                    "There is more than one DKIM record."
                } else {
                    "The record is not a complete DKIM record."
                });
                "PERMFAIL"
            }
        });
        row
    };
    let mut row = json!({
        "domain": format!("default._domainkey.{}", d.domain), "expected": d.dkim_expected.as_deref().unwrap_or_default(),
        "records": d.dkim.iter().map(record).collect::<Vec<_>>(), "state": state, "validity_cache_update": "none",
    });
    if let Some(e) = &d.error {
        row["error"] = json!(e);
    }
    row
}

pub fn spf_check(d: &DomainCheck) -> Value {
    let record = |r: &SpfRecord| {
        let mut row = json!({ "current": r.text, "state": r.result });
        if let Some(why) = &r.reason {
            row["reason"] = json!(why);
        }
        row
    };
    let mut row = json!({
        "domain": d.domain, "expected": d.spf_expected, "ip_address": d.ip, "ip_version": 4,
        "records": d.spf.iter().map(record).collect::<Vec<_>>(), "state": d.spf_state(),
    });
    if let Some(e) = d.spf_error() {
        row["error"] = json!(e);
    }
    row
}

pub fn dmarc_check(d: &DomainCheck) -> Value {
    let good = (d.dkim_state() == "VALID", d.spf_state() == "VALID");
    let state = match (d.error.is_some(), d.dmarc.is_empty(), d.dmarc_valid) {
        (true, ..) => "DNS_ERROR",
        (_, true, _) => "MISSING",
        (_, _, false) => "MALFORMED",
        _ => match good {
            (true, true) => "VALID",
            (false, false) => "DKIM_SPF_ERROR",
            (false, true) => "DKIM_ERROR",
            (true, false) => "SPF_ERROR",
        },
    };
    let mut row = json!({
        "domain": d.domain, "record": d.dmarc.first().map_or("", String::as_str), "state": state,
        "subdomain": format!("_dmarc.{}", d.domain), "suggested": d.dmarc_suggested,
    });
    if let Some(e) = &d.error {
        row["error"] = json!(e);
    } else if state.ends_with("_ERROR") {
        row["error"] = json!("The domain's SPF or DKIM record is not in order.");
    }
    row
}

// ---- folders ----

fn get_mailbox_status_list(c: &Ctx) -> Handled {
    match call(c, Op::Folders { account: c.user.into(), address: login(c, "account")? })? {
        Reply::Folders(all) => {
            let row = |f: &FolderStatus| json!({ "guid": f.guid, "mailbox": f.name, "messages": f.messages, "vsize": f.bytes });
            Ok(all.iter().map(row).collect())
        }
        _ => Err(unexpected()),
    }
}

fn expunge(c: &Ctx, folder: Folder) -> Handled {
    let (address, query) = (login(c, "account")?, c.params.required("query")?.into());
    done(c, Op::Expunge { account: c.user.into(), address, folder, query })?;
    Ok(json!({}))
}

fn has_utf8_mailbox_names(c: &Ctx) -> Handled {
    if c.params.text("user").is_some_and(|u| u != c.user) {
        return Err("“user” must be the account itself.".into());
    }
    overview(c)?;
    Ok(json!({ "enabled": 0 }))
}

fn set_utf8_mailbox_names(c: &Ctx) -> Handled {
    let wanted = c.params.flag("enabled")?.ok_or("The parameter “enabled” is required.")?;
    overview(c)?;
    if wanted {
        // It would rename the folders on the disk. Mail programs and webmail show all names correctly without it.
        return Err("This server stores folder names in the usual form of IMAP, and has no other one.".into());
    }
    Ok(json!({ "success": 1 }))
}

/// Documented: works only with an index for searches in the text of all messages.
fn fts_rescan_mailbox(c: &Ctx) -> Handled {
    let (name, o) = (login(c, "account")?, overview(c)?);
    if name != c.user {
        mailbox(&o, &name)?;
    }
    Err("This server has no index for searches in the text of messages, so there is nothing to scan again.".into())
}

fn get_symbolic_test_names(c: &Ctx) -> Handled {
    let Reply::SpamTests(all) = call(c, Op::SpamTests { account: c.user.into() })? else { return Err(unexpected()) };
    let kind = |t: &SpamTest| match (&*t.kind, t.program) {
        ("body", _) => "body_tests",
        ("rawbody", _) => "rawbody_tests",
        ("header", true) => "head_evals",
        ("header", false) => "head_tests",
        ("full", true) => "full_evals",
        ("uri", _) => "uri_tests",
        ("meta", _) => "meta_tests",
        _ => "other_tests",
    };
    Ok(all.iter().map(|t| json!({ "key": t.name, "rule_type": kind(t), "score": t.score })).collect())
}

/// The folder of a mailbox, or of all mail, from the home directory.
pub(crate) fn folder(c: &Ctx) -> Result<String, Stop> {
    folder_in(c, &overview(c)?)
}

fn folder_in(c: &Ctx, o: &Overview) -> Result<String, Stop> {
    let mut dir = "mail".to_owned();
    if let Some(name) = c.params.text("account").filter(|a| *a != c.user) {
        let (local, domain) = mailbox(o, name)?.address.split_once('@').ok_or_else(unexpected)?;
        dir += &format!("/{domain}/{local}");
    }
    // Undocumented: a folder is named from there.
    if let Some(part) = c.params.text("dir").filter(|d| *d != "default" && *d != "mail") {
        let part = part.trim_matches('/');
        if part.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            return Err("“dir” is not the name of a mail folder.".into());
        }
        dir += &format!("/{part}");
    }
    Ok(dir)
}

/// What is in that folder. One level.
fn browse_mailbox(c: &Ctx) -> Handled {
    let o = overview(c)?;
    let dir = folder_in(c, &o)?;
    let hidden = c.params.flag("showdotfiles")? == Some(true);
    let work = Work::List { dir, leaves: false };
    let boxes: Vec<_> = o.mailboxes.iter().filter_map(|m| m.address.split_once('@')).collect();
    let rows = crate::fileman::entries(c, work)?.into_iter().filter(|e| hidden || !e.name.starts_with('.')).map(|e| {
        let full = format!("{}/{}", e.dir, e.name);
        // The home directory is above "mail", which the call began with.
        let inside = full.split_once("/mail/").map_or("", |(_, r)| r);
        let mut parts = inside.split('/');
        let own = matches!((parts.next(), parts.next()), (Some(d), Some(l)) if boxes.contains(&(l, d)));
        let folder = e.name.starts_with('.') && (own || !inside.contains('/'));
        let is_dir = e.kind == Kind::Dir;
        json!({
            // Undocumented: from the home directory, as in the published example.
            "depth": inside.split('/').count() + 1,
            "file": e.name, "fullpath": full, "isleaf": !is_dir as u8,
            "ismailbox": (is_dir && (folder || own && inside.split('/').count() == 2)) as u8,
            "mtime": e.mtime, "path": e.dir, "relpath": format!("/{inside}"),
            "type": if is_dir { "dir" } else { "file" },
        })
    });
    Ok(rows.collect())
}

// ---- archives ----

struct Archives {
    domains: Vec<(String, Archive, u64)>,
    default: Archive,
    lists: bool,
}

fn read_archives(reply: Reply) -> Result<Archives, Stop> {
    match reply {
        Reply::Archives { domains, default, lists } => Ok(Archives { domains, default, lists }),
        _ => Err(unexpected()),
    }
}

fn archives(c: &Ctx) -> Result<Archives, Stop> {
    read_archives(call(c, Op::Archives { account: c.user.into() })?)
}

/// Documented: without mailing lists on the server, there is nothing about them.
fn streams(lists: bool) -> impl Iterator<Item = Stream> {
    Stream::ALL.into_iter().filter(move |s| lists || *s != Stream::Lists)
}

fn get_archiving_types(c: &Ctx) -> Handled {
    let name = |s| match s {
        Stream::Incoming => "Incoming",
        Stream::Outgoing => "Outgoing",
        Stream::Lists => "Mailing lists",
    };
    let names: Map<_, _> = streams(archives(c)?.lists).map(|s| (s.name().to_owned(), json!(name(s)))).collect();
    Ok(json!([names]))
}

fn get_archiving_configuration(c: &Ctx) -> Handled {
    let (pattern, all) = (pattern(c)?, archives(c)?);
    let wanted = c.params.text("domain");
    let fits = |d: &str| wanted.is_none_or(|w| w.eq_ignore_ascii_case(d)) && fits(&pattern, &[d]);
    let row = |(domain, kept, used): &(String, Archive, u64)| {
        // Undocumented: the size is measured now, and not once a day.
        let mut row = json!({ "domain": domain, "diskused": used.to_string(), "has_archive": 1 });
        for s in streams(all.lists) {
            let days = kept.get(&s);
            row[format!("archive_{}", s.name())] = json!(days.is_some() as u8);
            row[format!("archive_{}_retain_days", s.name())] = json!(days.map(ToString::to_string));
        }
        row
    };
    Ok(all.domains.iter().filter(|d| fits(&d.0)).map(row).collect())
}

fn direction(s: Stream, kept: &Archive) -> Value {
    let days = kept.get(&s);
    // Documented: -1 when it is not kept.
    json!({ "direction": s.name(), "enabled": days.is_some() as u8, "retention_period": days.unwrap_or(&-1) })
}

fn directions(kept: &Archive, lists: bool) -> Value {
    streams(lists).map(|s| direction(s, kept)).collect()
}

/// What is given for each kind of mail. An empty value ends it.
fn keep(c: &Ctx) -> BTreeMap<Stream, Option<i64>> {
    // Documented: the whole number at the start counts, and without one it is 0.
    let days = |text: &str| {
        let text = text.trim();
        let end = text.char_indices().find(|(i, ch)| !(ch.is_ascii_digit() || *i == 0 && *ch == '-'));
        text[..end.map_or(text.len(), |(i, _)| i)].parse().unwrap_or(0)
    };
    let given = |s: Stream| c.params.get(s.name()).map(|t| (s, Some(t).filter(|t| !t.trim().is_empty()).map(days)));
    Stream::ALL.into_iter().filter_map(given).collect()
}

fn no_lists(c: &Ctx, a: &Archives) {
    if !a.lists && c.params.text("mailman").is_some() {
        c.warn("“mailman” had no effect, because this server has no mailing lists.");
    }
}

fn set_archiving_configuration(c: &Ctx) -> Handled {
    let text = c.params.text("domains").unwrap_or_default();
    let wanted: Vec<String> =
        text.split(',').map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    let mut keep = keep(c);
    let now = archives(c)?;
    no_lists(c, &now);
    keep.retain(|s, _| now.lists || *s != Stream::Lists);
    // Documented: a success without any rows.
    if wanted.is_empty() || keep.is_empty() {
        return Ok(json!([]));
    }
    let op = Op::SetArchives { account: c.user.into(), domains: Some(wanted.clone()), keep: keep.clone() };
    let after = read_archives(call(c, op)?)?;
    let mut rows = vec![];
    for (domain, kept, _) in after.domains.iter().filter(|(d, ..)| wanted.contains(d)) {
        for (s, days) in &keep {
            let mut row = direction(*s, kept);
            row["domain"] = json!(domain);
            row["status"] = json!(1);
            // Documented: not there when the archiving ends.
            if days.is_some() {
                row["statusmsg"] = json!(format!("The archive of {domain} was changed."));
            }
            rows.push(row);
        }
    }
    Ok(json!(rows))
}

fn set_archiving_default_configuration(c: &Ctx) -> Handled {
    let mut keep = keep(c);
    let now = archives(c)?;
    no_lists(c, &now);
    keep.retain(|s, _| now.lists || *s != Stream::Lists);
    // Documented: what is not named ends.
    for s in Stream::ALL {
        keep.entry(s).or_insert(None);
    }
    let after = read_archives(call(c, Op::SetArchives { account: c.user.into(), domains: None, keep })?)?;
    let row = |s| {
        let mut row = direction(s, &after.default);
        row["status"] = json!(1);
        row["statusmsg"] = json!("The archive settings for new domains were changed.");
        row
    };
    Ok(streams(after.lists).map(row).collect())
}
