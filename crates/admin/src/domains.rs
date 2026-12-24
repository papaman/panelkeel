//! Server functions (API 1) for the domains of accounts.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::domains::{Account, Changed, Kind, Op, Reply};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("create_parked_domain_for_user", create_parked_domain),
    ("create_subdomain", create_subdomain),
    ("delete_domain", delete_domain),
    ("domainuserdata", domain_data),
    ("get_domain_info", domain_info),
    ("getdomainowner", domain_owner),
    ("set_primary_domain_docroot", set_primary_docroot),
];

fn accounts(c: &Ctx) -> Result<Vec<Account>, Stop> {
    match c.call(panelkeel_proto::Op::Domains(Op::List { account: None }))? {
        panelkeel_proto::Reply::Domains(Reply::Accounts(all)) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// Makes a change. The notes go into the reason, the one place that every answer has.
fn change(c: &Ctx, op: Op) -> Result<(Changed, String), Stop> {
    match c.call(panelkeel_proto::Op::Domains(op))? {
        panelkeel_proto::Reply::Domains(Reply::Changed(done)) => {
            let reason = if done.notes.is_empty() { "OK".into() } else { done.notes.join(" ") };
            Ok((*done, reason))
        }
        _ => Err(unexpected()),
    }
}

fn create_subdomain(c: &Ctx) -> Handled {
    let op = Op::AddSubdomain {
        account: None,
        name: c.params.required("domain")?.into(),
        parent: None,
        docroot: Some(c.params.required("document_root")?.into()),
        canonical: c.params.flag("use_canonical_name")?.unwrap_or(false),
    };
    let (done, reason) = change(c, op)?;
    Ok((reason, Some(json!({ "username": done.user })), None))
}

fn create_parked_domain(c: &Ctx) -> Handled {
    let p = c.params;
    let op = Op::AddAlias {
        account: p.required("username")?.into(),
        domain: p.required("domain")?.into(),
        on: Some(p.required("web_vhost_domain")?.into()),
    };
    Ok((change(c, op)?.1, None, None))
}

fn delete_domain(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.into();
    // The subdomain of an addon domain stays: only the named domain goes.
    let (done, reason) = change(c, Op::Remove { account: None, domain, kind: None, subdomain: None })?;
    let kind = match done.kind {
        Kind::Addon => "addon",
        Kind::Alias => "parked",
        _ => "sub",
    };
    Ok((reason, Some(json!({ "type": kind, "username": done.user })), None))
}

fn domain_info(c: &Ctx) -> Handled {
    let mut rows: Vec<Value> = Vec::new();
    for a in accounts(c)? {
        let main = a.websites.first().map(|w| w.domain.clone()).unwrap_or_default();
        for (kind, domain, w) in a.domains() {
            let kind = match kind {
                Kind::Main => "main",
                Kind::Addon => "addon",
                Kind::Alias => "parked",
                Kind::Sub => "sub",
            };
            rows.push(json!({
                "domain": domain, "domain_type": kind, "parent_domain": main, "docroot": w.docroot, "user": a.user,
                "user_owner": a.owner, "ipv4": a.ip, "ipv4_ssl": if w.https { a.ip.as_str() } else { "" },
                "ipv6": a.ipv6.map(crate::ipv6::full),
                // Documented as: whether there is one.
                "ipv6_is_dedicated": a.ipv6.is_some() as u8, "modsecurity_enabled": 0, "port": 80, "port_ssl": 443,
                "php_version": w.php.as_deref().map(crate::php::package).unwrap_or_default(),
            }));
        }
    }
    data(json!({ "domains": rows }))
}

fn domain_owner(c: &Ctx) -> Handled {
    let wanted = c.params.required("domain")?.to_ascii_lowercase();
    let all = accounts(c)?;
    let owner = all.iter().find(|a| a.domains().iter().any(|(_, d, _)| *d == wanted));
    data(json!({ "user": owner.map(|a| &a.user) }))
}

/// Without `scriptalias`, because this server has no CGI folders.
fn domain_data(c: &Ctx) -> Handled {
    let wanted = c.params.required("domain")?.to_ascii_lowercase();
    let all = accounts(c)?;
    let found = all.iter().find_map(|a| {
        let (.., w) = a.domains().into_iter().find(|(_, d, _)| *d == wanted)?;
        Some((a, w.clone()))
    });
    let Some((a, w)) = found else { return Err(format!("No account has the domain “{wanted}”.").into()) };
    let mut names: Vec<String> = w.aliases.iter().flat_map(|d| [d.clone(), format!("www.{d}")]).collect();
    if !w.domain.starts_with("*.") {
        names.push(format!("www.{}", w.domain));
    }
    let log = format!("{}/domlogs/{}", panelkeel_places::here().apache_logs, w.domain.replace('*', "_wildcard_"));
    let userdata = json!({
        "servername": w.domain, "serveralias": names.join(" "), "documentroot": w.docroot, "homedir": a.home,
        "ip": a.ip, "port": 80, "user": a.user, "group": a.user, "owner": a.owner, "serveradmin": a.contact_email,
        "hascgi": 0, "phpopenbasedirprotect": 1, "userdirprotect": "", "customlog": [{ "format": "combined", "target": log }],
        "usecanonicalname": if w.canonical { "On" } else { "Off" },
    });
    data(json!({ "userdata": userdata }))
}

fn set_primary_docroot(c: &Ctx) -> Handled {
    let (account, docroot) = (c.params.required("username")?.into(), c.params.required("docroot")?.into());
    let (done, reason) = change(c, Op::SetMainDocroot { account, docroot })?;
    Ok((reason, Some(json!({ "documentroot": done.docroot })), None))
}
