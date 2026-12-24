//! Which name fits the certificate of a service, and the certificates of the mail servers.

use super::*;
use panelkeel_proto::setup::Daemon;

/// The certificates that a service may answer with, and the name for the case that none fits.
fn compare(leaf: &CertificateInfo, trusted_until: i64, domain: Option<&str>, host: &str, local: &[String]) -> Match {
    let has = |name: &str| leaf.domains.iter().any(|d| d == name);
    let wild = |name: &str| leaf.domains.iter().any(|d| d.starts_with("*.") && covers(d, name));
    let mut tries: Vec<(String, &str, bool)> = vec![];
    if let Some(d) = domain {
        tries.push((d.into(), "exact", has(d)));
        tries.push((d.into(), "exact-wildcard", wild(d)));
        for (label, method) in [("mail", "mail-wildcard"), ("www", "www-wildcard")] {
            let name = format!("{label}.{d}");
            let fits = has(&name) || wild(&name);
            tries.push((name, method, fits));
        }
    }
    tries.push((host.into(), "hostname-wildcard", wild(host)));
    tries.push((host.into(), "hostname", has(host)));
    // Another domain of this server leads here too.
    for d in local {
        for (label, method) in
            [("mail.", "localdomain_on_cert-mail-wildcard"), ("www.", "localdomain_on_cert-www-wildcard")]
        {
            let name = format!("{label}{d}");
            let fits = wild(&name);
            tries.push((name, method, fits));
        }
        tries.push((d.clone(), "localdomain_on_cert", has(d)));
    }
    let found = tries.into_iter().find(|(.., fits)| *fits);
    let wildcard = found.as_ref().is_some_and(|(name, ..)| !has(name));
    let (domain, method) = found.map_or((host.to_owned(), "none"), |(name, method, _)| (name, method));
    let fits = method != "none";
    Match {
        domain,
        method: method.into(),
        not_after: leaf.not_after,
        // Documented: without a match, this is always so.
        self_signed: leaf.self_signed || !fits,
        valid: fits && !leaf.self_signed && trusted_until > now(),
        wildcard,
    }
}

pub(super) fn best_name<S: system::System>(
    inner: &Inner<S>,
    caller: &Caller,
    account: Option<String>,
    service: ServiceKind,
    domain: Option<String>,
) -> Result<Reply, Failure> {
    let domain = domain.map(|d| domains::name(&d)).transpose()?;
    let mut local = vec![];
    if let Some(user) = &account {
        caller.may_use(user)?;
        inner.account(user)?;
        local = domains::names(&inner.store.state, user);
    }
    let read = |text: &str| certificates::describe(certificates::split(text).ok()?.first()?).ok();
    let (host, until) = (inner.system.hostname(), |i: &CertificateInfo| i.not_after);
    // The mail servers answer with the certificate of the domain, if it has a good one.
    if let (ServiceKind::Mail, Some(user), Some(d)) = (service, &account, &domain) {
        let served = mail_names(inner);
        let names = [d.clone(), format!("mail.{d}"), format!("www.{d}")];
        let found = names.iter().find_map(|n| served.get(n).filter(|(u, _)| u == user));
        if let Some(info) = found.and_then(|(u, id)| inner.storage(u).certificates.get(id)?.info(u, true)) {
            // Only names that lead to this certificate.
            let info = CertificateInfo {
                domains: info
                    .domains
                    .iter()
                    .filter(|n| n.starts_with("*.") || served.contains_key(*n))
                    .cloned()
                    .collect(),
                ..info
            };
            let best = compare(&info, until(&info), Some(d), &host, &[]);
            if best.method != "none" {
                return Ok(Reply::Match(best));
            }
        }
    }
    let daemon = match service {
        ServiceKind::Panel => Daemon::Panel,
        ServiceKind::Mail => Daemon::Mail,
    };
    let pair = inner.system.service_certificate(daemon).map_err(internal("read the certificate of the service"))?;
    let Some((text, _)) = pair else {
        return reject("This service has no certificate.");
    };
    // The one from the setup can be for a name without a dot, which fits nothing.
    let Some(info) = read(&text) else {
        let (domain, method) = (host, "none".to_owned());
        return Ok(Reply::Match(Match {
            domain,
            method,
            not_after: 0,
            self_signed: true,
            valid: false,
            wildcard: false,
        }));
    };
    Ok(Reply::Match(compare(&info, until(&info), domain.as_deref(), &host, &local)))
}

/// Names under which the mail servers show the certificate of a website: account and identifier.
/// Not self-signed ones, because a mail program would refuse them like the server's own.
pub(crate) fn mail_names<S: system::System>(inner: &Inner<S>) -> BTreeMap<String, (String, String)> {
    let mut all = BTreeMap::new();
    for (user, storage) in &inner.store.state.ssl.accounts {
        for w in domains::websites(inner, user) {
            let Some(info) = storage.installed(&w.name).and_then(|(_, c)| c.info(user, true)) else { continue };
            if info.self_signed || info.not_after <= now() {
                continue;
            }
            let own = w.names().into_iter().filter(|n| !n.starts_with("*."));
            for name in own.chain(names::below_mail(&w)).filter(|n| info.domains.iter().any(|d| covers(d, n))) {
                all.entry(name).or_insert_with(|| (user.clone(), info.id.clone()));
            }
        }
    }
    all
}

/// A certificate with its chain, and its key. Only for the mail servers' files.
pub(crate) fn mail_certificate<S: system::System>(
    inner: &Inner<S>,
    user: &str,
    id: &str,
) -> io::Result<(String, String)> {
    let storage = inner.store.state.ssl.accounts.get(user);
    let found = storage.and_then(|s| s.certificates.get(id)).and_then(|c| Some((c, c.info(user, true)?)));
    let (c, info) = found.ok_or_else(|| io::Error::other("the certificate is gone"))?;
    Ok((format!("{}{}", c.text, c.chain), inner.system.read_key(user, &key_id(&info.key))?))
}
