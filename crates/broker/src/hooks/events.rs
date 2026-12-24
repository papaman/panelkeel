//! Which operation is which documented event, and what its hooks learn.
//!
//! The names come from this table and never from a message. The values can
//! come from customers, so hook programs must not trust them.

use super::Event;
use crate::security::jail;
use crate::{Caller, Inner, access, domains, resellers, session, system::System};
use panelkeel_proto::accounts::Op as Account;
use panelkeel_proto::domains::{Kind, Op as Domains};
use panelkeel_proto::resellers::Op as Reseller;
use panelkeel_proto::security::{Op as Security, Reply as SecurityReply, Shell};
use panelkeel_proto::server::Op as Server;
use panelkeel_proto::settings::{Module, Op as Settings};
use panelkeel_proto::ssl::{AgentOp, Op as Ssl};
use panelkeel_proto::{Limit, Limits, Op, Reply, Secret, dns};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The events below, for the note about hooks that never run.
pub(super) const RAISED: &[(&str, &str)] = &[
    ("ConvertAddon", "ConvertAddon::convert_addon"),
    ("DiskQuota", "critical"),
    ("DiskQuota", "fail"),
    ("DiskQuota", "warn"),
    ("Log::Retention", "post_deletion"),
    ("Log::Retention", "pre_deletion"),
    ("ModSecurity", "ModSecurity::modsec_add_rule"),
    ("ModSecurity", "ModSecurity::modsec_add_vendor"),
    ("ModSecurity", "ModSecurity::modsec_assemble_config_text"),
    ("ModSecurity", "ModSecurity::modsec_batch_settings"),
    ("ModSecurity", "ModSecurity::modsec_clone_rule"),
    ("ModSecurity", "ModSecurity::modsec_deploy_all_rule_changes"),
    ("ModSecurity", "ModSecurity::modsec_deploy_rule_changes"),
    ("ModSecurity", "ModSecurity::modsec_deploy_settings_changes"),
    ("ModSecurity", "ModSecurity::modsec_disable_rule"),
    ("ModSecurity", "ModSecurity::modsec_disable_vendor"),
    ("ModSecurity", "ModSecurity::modsec_disable_vendor_configs"),
    ("ModSecurity", "ModSecurity::modsec_disable_vendor_updates"),
    ("ModSecurity", "ModSecurity::modsec_discard_all_rule_changes"),
    ("ModSecurity", "ModSecurity::modsec_edit_rule"),
    ("ModSecurity", "ModSecurity::modsec_enable_vendor"),
    ("ModSecurity", "ModSecurity::modsec_enable_vendor_configs"),
    ("ModSecurity", "ModSecurity::modsec_enable_vendor_updates"),
    ("ModSecurity", "ModSecurity::modsec_make_config_active"),
    ("ModSecurity", "ModSecurity::modsec_make_config_inactive"),
    ("ModSecurity", "ModSecurity::modsec_remove_rule"),
    ("ModSecurity", "ModSecurity::modsec_remove_setting"),
    ("ModSecurity", "ModSecurity::modsec_remove_vendor"),
    ("ModSecurity", "ModSecurity::modsec_set_config_text"),
    ("ModSecurity", "ModSecurity::modsec_set_setting"),
    ("ModSecurity", "ModSecurity::modsec_undisable_rule"),
    ("ModSecurity", "ModSecurity::modsec_update_vendor"),
    ("Passwd", "ChangePasswd"),
    ("PkgAcct", "Create"),
    ("PkgAcct", "Restore"),
    ("Stats", "RunAll"),
    ("Stats", "RunUser"),
    ("System", "Backup"),
    ("System", "upcp"),
    ("Whostmgr", "AccountEnhancements::Assign"),
    ("Whostmgr", "AccountEnhancements::Unassign"),
    ("Whostmgr", "Accounts::Create"),
    ("Whostmgr", "Accounts::Modify"),
    ("Whostmgr", "Accounts::Rearrangeacct"),
    ("Whostmgr", "Accounts::Remove"),
    ("Whostmgr", "Accounts::SiteIP::set"),
    ("Whostmgr", "Accounts::change_package"),
    ("Whostmgr", "Accounts::set_shell"),
    ("Whostmgr", "Accounts::suspendacct"),
    ("Whostmgr", "Accounts::unsuspendacct"),
    ("Whostmgr", "AutoSSL::installssl"),
    ("Whostmgr", "Domain::addsubdomain"),
    ("Whostmgr", "Domain::delsubdomain"),
    ("Whostmgr", "Domain::park"),
    ("Whostmgr", "Domain::zone_add"),
    ("Whostmgr", "Domain::zone_remove"),
    ("Whostmgr", "Lang::PHP::ini_set_content"),
    ("Whostmgr", "Lang::PHP::ini_set_directives"),
    ("Whostmgr", "Lang::PHP::set_system_default_version"),
    ("Whostmgr", "Lang::PHP::set_vhost_versions"),
    ("Whostmgr", "Packages::verify_input_data"),
    ("Whostmgr", "ParkAdmin::park"),
    ("Whostmgr", "ParkAdmin::unpark"),
    ("Whostmgr", "RemoteMySQL::activate_profile"),
    ("Whostmgr", "SSL::installssl"),
    ("Whostmgr", "Server::Type::Change::disable"),
    ("Whostmgr", "Server::Type::Change::enable"),
    ("Whostmgr", "Transfers::Session"),
    ("Whostmgr", "TweakSettings::Main"),
];

/// Documented: these only tell what happens, so no hook can stop them.
pub(super) fn can_refuse(category: &str, event: &str) -> bool {
    match category {
        "ConvertAddon" | "DiskQuota" | "Log::Retention" | "ModSecurity" | "Stats" | "System" => false,
        "Whostmgr" => {
            !["Lang::PHP::", "Server::Type::", "TweakSettings::"].iter().any(|start| event.starts_with(start))
        }
        _ => true,
    }
}

pub(super) fn stages(category: &str, event: &str) -> &'static [&'static str] {
    match (category, event) {
        ("PkgAcct", "Create") => &["pre", "preFinalize", "postFinalize"],
        ("PkgAcct", "Restore") => &["postExtract", "post"],
        ("Log::Retention", "post_deletion")
        | ("Whostmgr", "Server::Type::Change::disable" | "Server::Type::Change::enable") => &["post"],
        ("Log::Retention" | "DiskQuota", _) | ("Whostmgr", "Packages::verify_input_data") => &["pre"],
        _ => &["pre", "post"],
    }
}

/// The stages before something happens. Only their hooks can stop it.
pub(super) fn is_before(stage: &str) -> bool {
    ["pre", "preFinalize", "postExtract"].contains(&stage)
}

/// The documentation writes some events with their category in front, and does not say which text a hook
/// must name. So both are good.
pub(super) fn same(category: &str, one: &str, other: &str) -> bool {
    let short = |e: &str| e.strip_prefix(category).and_then(|e| e.strip_prefix("::")).unwrap_or(e).to_owned();
    short(one) == short(other)
}

fn event(name: &'static str, data: Value) -> Event {
    Event { category: "Whostmgr".into(), event: name.into(), data }
}

pub(super) fn password(user: &str, new: &Secret) -> Event {
    // In plain text, as documented. It reaches hooks on standard input only.
    Event {
        category: "Passwd".into(),
        event: "ChangePasswd".into(),
        data: json!({ "user": user, "new_password": new.0 }),
    }
}

/// Nothing if the caller may not do this. Then `Inner::run` refuses it, and no program ran for a stranger.
pub(super) fn of<S: System>(p: &Inner<S>, caller: &Caller, op: &Op) -> Vec<Event> {
    if session::gate(caller, op).is_err() || access::check(p, caller, op).is_err() {
        return vec![];
    }
    let there = |user: &str| p.account(user).is_ok();
    let created = |user: &str, domain: &str, contact: &str, package: &str, owner: &str| {
        // The documentation does not mention a password here, so there is none.
        let data = json!({ "user": user, "username": user, "domain": domain, "contactemail": contact,
            "plan": package, "owner": owner });
        vec![event("Accounts::Create", data)]
    };
    match op {
        Op::CreateAccount { user, domain, contact_email, package, .. } if caller.has("create-acct") => {
            created(user, domain, contact_email, package, &caller.user)
        }
        Op::Resellers(Reseller::CreateAccount { user, domain, contact_email, package, owner, reseller, .. })
            if caller.has("create-acct") =>
        {
            let owner = owner.as_ref().unwrap_or(&caller.user);
            // Only an administrator makes resellers, or accounts for others.
            if !caller.has("all") && (*reseller || *owner != caller.user) {
                return vec![];
            }
            created(user, domain, contact_email, package, owner)
        }
        Op::RemoveAccount { user, keep_dns } if caller.has("kill-acct") && there(user) => {
            vec![event("Accounts::Remove", json!({ "user": user, "username": user, "keepdns": *keep_dns as u8 }))]
        }
        Op::ChangePackage { user, package } if caller.has("upgrade-account") => match p.account(user) {
            Ok(a) => {
                let data = json!({ "user": user, "cur_pkg": a.package, "new_pkg": package });
                vec![event("Accounts::change_package", data)]
            }
            Err(_) => vec![],
        },
        Op::SuspendAccount { user, reason, lock, .. } if caller.has("suspend-acct") && there(user) => {
            let data = json!({ "user": user, "reason": reason, "disallowun": *lock as u8 });
            vec![event("Accounts::suspendacct", data)]
        }
        Op::UnsuspendAccount { user } if caller.has("suspend-acct") && there(user) => {
            vec![event("Accounts::unsuspendacct", json!({ "user": user }))]
        }
        Op::SetPassword { user, password: new } if caller.has("passwd") && there(user) => vec![password(user, new)],
        Op::AddPackage { name, limits } if caller.has("add-pkg") => {
            let name = resellers::new_package_name(caller, name);
            vec![event("Packages::verify_input_data", package(&name, limits, "no"))]
        }
        Op::EditPackage { name, limits } if caller.has("edit-pkg") => {
            match resellers::own_package(&p.store.state, caller, name) {
                Ok(name) => vec![event("Packages::verify_input_data", package(&name, limits, "yes"))],
                Err(_) => vec![],
            }
        }
        Op::Dns(op) => zone(caller, op),
        Op::Domains(op) => domain(p, caller, op),
        Op::Ssl(Ssl::Install { account, domain, certificate, key, chain, ip }) => {
            if p.site_owner(caller, account, domain).is_err() {
                return vec![];
            }
            let data = json!({ "domain": domain, "crt": certificate, "key": key.as_ref().map(|k| &k.0), "cab": chain, "ip": ip });
            vec![event("SSL::installssl", data)]
        }
        // Documented without data.
        Op::Accounts(Account::Move { account, .. }) if caller.has("rearrange-accts") && there(account) => {
            vec![event("Accounts::Rearrangeacct", json!({}))]
        }
        Op::Accounts(op) if caller.has("assign-root-account-enhancements") => enhancements(p, caller, op),
        Op::Security(Security::Shell { user, set: Some(new) }) if caller.may_use(user).is_ok() => {
            let Ok(a) = p.account(user) else { return vec![] };
            if !caller.has(if *new == Shell::Full { "all" } else { "allow-shell" }) {
                return vec![];
            }
            let old = jail::kind(p, user, a.limits.shell);
            let data = json!({ "user": user, "current_shell": jail::path(old), "new_shell": jail::path(*new) });
            vec![event("Accounts::set_shell", data)]
        }
        Op::Server(Server::MoveAccount { account, address }) if caller.has("all") => match p.account(account) {
            Ok(a) => vec![event("Accounts::SiteIP::set", json!({ "user": account, "oldip": a.ip, "newip": address }))],
            Err(_) => vec![],
        },
        // Documented without data.
        Op::Settings(Settings::Set { module: Module::Main, .. } | Settings::Restore { module: Module::Main, .. })
            if caller.has("all") =>
        {
            vec![event("TweakSettings::Main", json!({}))]
        }
        _ => vec![],
    }
}

/// One event for each enhancement that comes or goes, also if a function sets the whole list.
fn enhancements<S: System>(p: &Inner<S>, caller: &Caller, op: &Account) -> Vec<Event> {
    let (Account::Assign { account, .. }
    | Account::Unassign { account, .. }
    | Account::SetEnhancements { account, .. }) = op
    else {
        return vec![];
    };
    if caller.may_use(account).is_err() || p.account(account).is_err() {
        return vec![];
    }
    let part = &p.store.state.account_part;
    let old = part.assigned.get(account).cloned().unwrap_or_default();
    let mut new: BTreeSet<String> = old.clone();
    match op {
        Account::Assign { name, .. } => _ = new.insert(name.clone()),
        Account::Unassign { name, .. } => _ = new.remove(name),
        Account::SetEnhancements { names, .. } => new = names.clone(),
        _ => {}
    }
    let one = |what: &'static str, name: &String| {
        let id = part.enhancements.get(name).map(|e| &e.id)?;
        // The user is not documented, but a hook could do nothing without it.
        Some(event(what, json!({ "id": id, "name": name, "user": account })))
    };
    let assigned = new.difference(&old).filter_map(|n| one("AccountEnhancements::Assign", n));
    assigned.chain(old.difference(&new).filter_map(|n| one("AccountEnhancements::Unassign", n))).collect()
}

/// Whether the caller may use this function for what its parameters name. If not, no program runs, and the
/// function itself says why it does nothing.
pub(super) fn may_use<S: System>(p: &Inner<S>, caller: &Caller, function: &str, args: &[(String, String)]) -> bool {
    match function {
        "modifyacct" => {
            let user = args.iter().find(|(k, _)| k == "user").map_or("", |(_, v)| v);
            caller.has("edit-account") && caller.may_use(user).is_ok() && p.account(user).is_ok()
        }
        // Undocumented for others, so it is the same as for the versions of PHP.
        "php_set_vhost_versions" => {
            let sites = args.iter().filter(|(k, _)| k == "vhost" || k.starts_with("vhost-"));
            let mut sites = sites.map(|(_, site)| {
                let name = domains::name(site)?;
                let user = domains::owner(p, caller, &name)?;
                caller.may_use(&user)
            });
            caller.has("all") || sites.all(|s| s.is_ok())
        }
        _ => caller.has("all"),
    }
}

/// The one operation of the certificate program that is an event.
pub(super) fn of_agent<S: System>(p: &Inner<S>, op: &AgentOp) -> Vec<Event> {
    let AgentOp::Finished { user, site, certificate: Some(certificate), .. } = op else { return vec![] };
    // Without a key, this is not the certificate that was asked for.
    let Some(key) = p.pending_key(user, site).map(|k| k.0) else { return vec![] };
    let data = json!({ "domain_set_name": site, "username": user, "certificate_pem": certificate, "key_pem": key, "cab_pem": null });
    vec![event("AutoSSL::installssl", data)]
}

fn zone(caller: &Caller, op: &dns::Op) -> Vec<Event> {
    match op {
        dns::Op::AddZone { zone, ip, ipv6, template, owner } if caller.has("create-dns") => {
            let data = json!({
                "domain": zone, "ip": ip, "trueowner": owner.as_ref().unwrap_or(&caller.user), "allowoverwrite": 0,
                "template": template, "has_ipv6": ipv6.is_some() as u8, "ipv6": ipv6,
            });
            vec![event("Domain::zone_add", data)]
        }
        dns::Op::RemoveZone { zone } if caller.has("kill-dns") => {
            vec![event("Domain::zone_remove", json!({ "domain": zone, "owner": caller.user }))]
        }
        _ => vec![],
    }
}

fn domain<S: System>(p: &Inner<S>, caller: &Caller, op: &Domains) -> Vec<Event> {
    let may = |user: &str| caller.may_use(user).is_ok() && p.account(user).is_ok();
    let sub = |name: &'static str, user: &str, sub: &str, root: Option<String>| {
        event(name, json!({ "user": user, "subdomain": sub, "rootdomain": root }))
    };
    let parked = |user: &str, new: &str, on: &str| {
        let data = json!({ "user": user, "new_domain": new, "target_domain": on });
        [event("Domain::park", data.clone()), event("ParkAdmin::park", data)]
    };
    match op {
        Domains::AddSubdomain { account, name, parent, .. } => {
            let found = domains::parent(p, caller, account.as_deref(), name);
            let Some((user, root)) = found.filter(|(user, _)| may(user)) else { return vec![] };
            vec![sub("Domain::addsubdomain", &user, name, parent.clone().or(root))]
        }
        Domains::AddAlias { account, domain, on } if may(account) => {
            let main = p.account(account).map(|a| a.domain.clone()).unwrap_or_default();
            parked(account, domain, on.as_ref().unwrap_or(&main)).into()
        }
        Domains::AddAddon { account, domain, subdomain, .. } if may(account) => {
            let mut all = vec![];
            if domains::kind_of(p, account, subdomain).is_err() {
                let root = domains::parent(p, caller, Some(account), subdomain).and_then(|(_, root)| root);
                all.push(sub("Domain::addsubdomain", account, subdomain, root));
            }
            all.extend(parked(account, domain, subdomain));
            all
        }
        Domains::Remove { account, domain, .. } => {
            let Ok(domain) = domains::name(domain) else { return vec![] };
            let user = account.clone().map_or_else(|| domains::owner(p, caller, &domain), Ok);
            let Ok(user) = user else { return vec![] };
            if !may(&user) {
                return vec![];
            }
            let root = || domains::parent(p, caller, Some(&user), &domain).and_then(|(_, root)| root);
            match domains::kind_of(p, &user, &domain) {
                Ok(Kind::Sub) => vec![sub("Domain::delsubdomain", &user, &domain, root())],
                Ok(Kind::Alias | Kind::Addon) => {
                    let on = domains::shown_on(p, &user, &domain);
                    vec![event("ParkAdmin::unpark", json!({ "user": user, "parent_domain": on, "domain": domain }))]
                }
                _ => vec![],
            }
        }
        _ => vec![],
    }
}

fn package(name: &str, l: &Limits, edit: &str) -> Value {
    let limit = |l: Limit| l.map_or("unlimited".into(), |n| n.to_string());
    let yn = |b: bool| if b { "y" } else { "n" };
    json!({
        "name": name, "edit": edit, "_package_extensions": "", "quota": limit(l.quota_mb),
        "bwlimit": limit(l.bandwidth_mb), "ip": yn(l.dedicated_ip), "cgi": l.cgi as u8, "hasshell": l.shell as u8,
        "digestauth": yn(l.digest_auth), "cpmod": l.theme, "language": l.language, "featurelist": l.feature_list,
        "maxftp": limit(l.ftp_accounts), "maxsql": limit(l.databases), "maxpop": limit(l.email_accounts),
        "maxlst": limit(l.mailing_lists), "maxsub": limit(l.subdomains), "maxpark": limit(l.parked_domains),
        "maxaddon": limit(l.addon_domains), "max_emails_per_hour": limit(l.email_per_hour),
        "max_defer_fail_percentages": limit(l.defer_fail_percentage),
    })
}

/// Adds what is documented for the end only.
pub(super) fn end(event: &mut Event, reply: &Reply) {
    let user = event.data["user"].as_str().unwrap_or_default().to_owned();
    let more = match event.event.as_str() {
        "Accounts::Create" => match reply {
            Reply::Created { account: a, .. } => {
                json!({ "ip": a.ip, "package": a.package, "homedir": a.home, "uid": a.uid })
            }
            _ => json!({}),
        },
        "ChangePasswd" => json!({ "rawout": format!("Password changed for {user}."), "applist": "system" }),
        "Accounts::suspendacct" => json!({ "rawout": format!("{user}'s account has been suspended") }),
        "Accounts::unsuspendacct" => json!({ "rawout": format!("{user}'s account is active again") }),
        "Accounts::set_shell" => match reply {
            Reply::Security(SecurityReply::Shell(now)) => {
                json!({ "rawout": format!("The shell of {user} is {} now.", jail::path(*now)) })
            }
            _ => json!({}),
        },
        // Undocumented: whether the values from before are still there. They are, so that a hook knows the domain.
        "SSL::installssl" | "AutoSSL::installssl" => json!({ "rawout": "The certificate is installed.", "status": 1 }),
        _ => json!({}),
    };
    if let (Value::Object(data), Value::Object(more)) = (&mut event.data, more) {
        data.extend(more);
    }
}
