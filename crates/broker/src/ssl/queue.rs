//! Certificates that an administrator hands over together, installed one after the other.
//!
//! They wait in files that only root can read, because they hold private keys.

use super::*;

const MOST: usize = 1000;

pub(super) fn enqueue<S: system::System>(inner: &mut Inner<S>, all: Vec<Deferred>) -> Result<Reply, Failure> {
    let waiting = inner.system.kept(disk::QUEUE).map_err(internal("read the queue"))?;
    if all.is_empty() {
        return reject("Give at least one certificate.");
    }
    if waiting.len() + all.len() > MOST {
        return reject("Too many certificates are waiting. Try again when some are installed.");
    }
    // Everything is checked before anything waits, because nobody sees a later refusal.
    for (at, d) in all.iter().enumerate() {
        let place = |e: String| Failure::Rejected(format!("Certificate {}: {e}", at + 1));
        inner.account(&d.user).map_err(|_| place("the account does not exist.".into()))?;
        let site = domains::name(&d.site)?;
        let Some(website) = domains::websites(inner, &d.user).into_iter().find(|w| w.name == site) else {
            return Err(place(format!("the account has no website {site}.")));
        };
        let leaf = certificates::split(&d.certificate).map_err(place)?.into_iter().next();
        let leaf = leaf.ok_or_else(|| place("there is no certificate in the text.".into()))?;
        let info = certificates::describe(&leaf).map_err(place)?;
        certificates::usable(&leaf, now()).map_err(place)?;
        let key = certificates::read_key(&d.key.0).map_err(place)?;
        if key_id(&key.public) != key_id(&info.key) {
            return Err(place("the private key does not belong to it.".into()));
        }
        if !website.names().iter().any(|n| info.domains.iter().any(|d| covers(d, n))) {
            return Err(place(format!("it is not valid for {site}.")));
        }
        if !d.chain.trim().is_empty() {
            let chain = certificates::split(&d.chain).map_err(place)?;
            certificates::chain(&leaf, &chain, now()).map_err(place)?;
        }
    }
    let at = chrono::Utc::now().format("%Y%m%d%H%M%S%6f");
    for (n, d) in all.iter().enumerate() {
        let text = serde_json::to_string(d).map_err(|e| internal("fill the queue")(io::Error::other(e)))?;
        inner.system.keep(disk::QUEUE, &format!("{at}-{n:04}"), Some(&text)).map_err(internal("fill the queue"))?;
    }
    Ok(Reply::Done)
}

impl<S: system::System> Panel<S> {
    /// Installs what waits. The lock is free between two of them, so that the panel answers meanwhile.
    pub fn install_waiting(&self) {
        let waiting = match self.lock().system.kept(disk::QUEUE) {
            Ok(all) => all,
            Err(e) => return panelkeel_log::error!("the queue of certificates could not be read: {e}"),
        };
        for file in waiting {
            let mut inner = self.lock();
            // Gone first: one that makes the broker stop must not do so again after each start.
            if let Err(e) = inner.system.keep(disk::QUEUE, &file.name, None) {
                return panelkeel_log::error!("the queue of certificates could not be changed: {e}");
            }
            let Ok(d) = serde_json::from_str::<Deferred>(&file.text) else {
                panelkeel_log::error!("a waiting certificate could not be read");
                continue;
            };
            match install(&mut inner, &d) {
                Ok(()) => panelkeel_log::info!("the waiting certificate for {} of {} is installed", d.site, d.user),
                Err(e) => {
                    panelkeel_log::error!("the waiting certificate for {} of {}: {e:?}", d.site, d.user);
                }
            }
        }
    }
}

fn install<S: system::System>(inner: &mut Inner<S>, d: &Deferred) -> Result<(), Failure> {
    let site = domains::name(&d.site)?;
    let Some(website) = domains::websites(inner, &d.user).into_iter().find(|w| w.name == site) else {
        return reject(NO_SITE);
    };
    let leaf = certificates::split(&d.certificate).map_err(Failure::Rejected)?.into_iter().next().unwrap_or_default();
    let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
    let covered = website.names().into_iter().find(|n| info.domains.iter().any(|d| covers(d, n)));
    // Documented: without a chain, the server finds it by itself.
    let chain = if d.chain.trim().is_empty() { inner.known_chain(&leaf)?.1 } else { d.chain.clone() };
    let key = certificates::read_key(&d.key.0).map_err(Failure::Rejected)?;
    inner.install(&d.user, &website, &covered.unwrap_or(site), &d.certificate, Some(key), &chain, false)?;
    Ok(())
}
