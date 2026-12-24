//! What an account has stored: showing it, naming it, and everything of all accounts for administrators.

use super::*;
use crate::settings;

/// Undocumented for servers: which kind is the default.
const KEY_TYPE: settings::Key =
    settings::Key::main("ssl_default_key_type", settings::KeyKind::Choice(KeyKind::NAMES), "rsa-2048", "certificates");
/// Off: nobody hears of a certificate that ends, whatever the single messages are set to.
pub(super) const TELL_OF_END: settings::Key =
    settings::Key::main("notify_expiring_certificates", settings::KeyKind::Flag, "1", "certificates");
/// Off: only the administrator and the panel itself install certificates.
pub(crate) const MAY_INSTALL: settings::Key =
    settings::Key::main("allowcpsslinstall", settings::KeyKind::Flag, "1", "certificates");
pub const SETTINGS: &[settings::Key] = &[KEY_TYPE, TELL_OF_END, MAY_INSTALL];

impl<S: system::System> Inner<S> {
    fn server_key_type(&self) -> KeyKind {
        KeyKind::from_name(self.store.state.settings.text(&KEY_TYPE)).unwrap_or(KeyKind::Rsa2048)
    }

    /// The kind for new keys of this account, or of the server.
    pub(crate) fn key_type(&self, user: Option<&str>) -> KeyKind {
        let own = user.and_then(|u| self.store.state.ssl.accounts.get(u)?.key_type);
        own.unwrap_or_else(|| self.server_key_type())
    }

    /// The certificates above this one, from everything that the server knows, and who signed it.
    /// Certificates of authorities are public, so it does not matter which account brought them.
    pub(super) fn known_chain(&self, leaf: &[u8]) -> Result<(String, String), Failure> {
        let mut known = self.system.authorities();
        let stored = self.store.state.ssl.accounts.values().flat_map(|s| s.certificates.values());
        known.extend(stored.flat_map(|c| certificates::split(&c.chain).unwrap_or_default()));
        known.sort();
        known.dedup();
        let (name, chain) = certificates::known_chain(leaf, &known, now()).map_err(Failure::Rejected)?;
        Ok((name, certificates::join(&chain)))
    }

    fn full(
        &self,
        user: &str,
        ip: &str,
        id: &str,
        authorities: &[Vec<u8>],
        explain: bool,
    ) -> Result<Option<Shown>, Failure> {
        let storage = self.storage(user);
        let Some((c, info)) =
            storage.certificates.get(id).and_then(|c| Some((c, c.info(user, storage.in_use(&id.into()))?)))
        else {
            return Ok(None);
        };
        let leaf = certificates::split(&c.text).map_err(Failure::Rejected)?.pop().unwrap_or_default();
        let chain = certificates::split(&c.chain).map_err(Failure::Rejected)?;
        let key = key_id(&info.key);
        let explained = if explain { self.explained(Item::Certificate, &c.text)? } else { String::new() };
        Ok(Some(Shown {
            key: storage.keys.contains_key(&key).then(|| self.key_text(user, &key)).transpose()?,
            problem: certificates::problem(&leaf, &chain, authorities, now()).map(str::to_owned),
            info,
            text: c.text.clone(),
            chain: c.chain.clone(),
            ip: ip.into(),
            explained,
        }))
    }

    fn explained(&self, item: Item, text: &str) -> Result<String, Failure> {
        self.system.explain(item, text).map_err(internal("read the stored item"))
    }

    /// Everything, for the administrator's list. What cannot be read shows without its names.
    fn items(&self) -> Result<Vec<StoredItem>, Failure> {
        let mut all = vec![];
        for (user, storage) in &self.store.state.ssl.accounts {
            all.extend(items_of(user, storage));
        }
        for (item, folder) in disk::FOLDERS {
            for file in self.system.kept(folder).map_err(internal("list the stored items"))? {
                let Some(id) = file.name.strip_suffix(&format!(".{}", item.name())) else { continue };
                let read = |text: &str| certificates::describe(certificates::split(text).ok()?.first()?).ok();
                let certificate = if item == Item::Certificate { read(&file.text) } else { None };
                let domains = match (&certificate, item) {
                    (Some(c), _) => c.domains.clone(),
                    (None, Item::Request) => certificates::read_request(&file.text).map(|(_, d)| d).unwrap_or_default(),
                    _ => vec![],
                };
                all.push(StoredItem {
                    user: "root".into(),
                    item,
                    id: id.into(),
                    name: domains.first().cloned().unwrap_or_else(|| id.into()),
                    domains,
                    created: file.changed,
                    not_after: certificate.as_ref().map(|c| c.not_after),
                    self_signed: certificate.is_some_and(|c| c.self_signed),
                    in_use: false,
                });
            }
        }
        Ok(all)
    }

    /// The folder, the name of the file and its text.
    fn generated(&self, item: Item, id: &str) -> Result<(&'static str, String, String), Failure> {
        let folder = disk::FOLDERS.into_iter().find(|(i, _)| *i == item).map_or("", |(_, folder)| folder);
        let name = format!("{id}.{}", item.name());
        let all = self.system.kept(folder).map_err(internal("read the stored item"))?;
        match all.into_iter().find(|f| f.name == name) {
            Some(file) => Ok((folder, name, file.text)),
            None => reject("The server has no stored item with this identifier."),
        }
    }
}

fn items_of(user: &str, storage: &Storage) -> Vec<StoredItem> {
    let certificates = storage.infos(user);
    let new = |item, id: &str, name: &str, created| StoredItem {
        user: user.into(),
        item,
        id: id.into(),
        name: name.into(),
        domains: vec![],
        created,
        not_after: None,
        self_signed: false,
        in_use: false,
    };
    let keys = storage.keys.iter().map(|(id, k)| {
        let mut domains: BTreeSet<String> = BTreeSet::new();
        let signed: Vec<&CertificateInfo> = certificates.iter().filter(|c| key_id(&c.key) == *id).collect();
        domains.extend(signed.iter().flat_map(|c| c.domains.clone()));
        domains.extend(storage.requests.values().filter(|r| r.key_id == *id).flat_map(|r| r.domains.clone()));
        let (domains, in_use) = (domains.into_iter().collect(), signed.iter().any(|c| c.installed));
        StoredItem { domains, in_use, ..new(Item::Key, id, &k.name, k.created) }
    });
    let requests = storage
        .requests
        .iter()
        .map(|(id, r)| StoredItem { domains: r.domains.clone(), ..new(Item::Request, id, &r.name, r.created) });
    let shown = certificates.iter().map(|c| StoredItem {
        domains: c.domains.clone(),
        not_after: Some(c.not_after),
        self_signed: c.self_signed,
        in_use: c.installed,
        ..new(Item::Certificate, &c.id, &c.name, c.created)
    });
    keys.chain(requests).chain(shown).collect()
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let known = |caller: &Caller, inner: &Inner<S>, user: &str| {
        caller.may_use(user)?;
        inner.account(user).map(|_| ())
    };
    match op {
        Op::Show { account, user, find: wanted, explain } => {
            let mut accounts = inner.scope(caller, &account, "ssl")?;
            if let Some(user) = &user {
                accounts.retain(|(u, _)| u == user);
                if accounts.is_empty() {
                    return reject("The account does not exist.");
                }
            }
            let mut ids: Vec<(&str, &str, String)> = vec![];
            match wanted {
                Find::Which(which) => {
                    // The same certificate can be in several accounts, so this needs one.
                    let [(user, a)] = &accounts[..] else { return reject("Name the account of the certificate.") };
                    let storage = inner.storage(user);
                    ids.push((user, &a.ip, find(&storage.certificates, &which, |c| &c.name)?));
                }
                Find::Domains(domains) => {
                    let domains = domains.iter().map(|d| domains::name(d)).collect::<Result<Vec<_>, _>>()?;
                    for (user, a) in &accounts {
                        let fits = |i: &CertificateInfo| domains.iter().any(|d| i.domains.iter().any(|n| covers(n, d)));
                        let found = inner.storage(user).infos(user).into_iter().filter(fits);
                        ids.extend(found.map(|i| (user.as_str(), a.ip.as_str(), i.id)));
                    }
                }
            }
            let authorities = inner.system.authorities();
            let mut all = vec![];
            for (user, ip, id) in ids {
                all.extend(inner.full(user, ip, &id, &authorities, explain)?);
            }
            Ok(Reply::Shown(all))
        }
        Op::ShowKey { account: user, which } => {
            known(caller, inner, &user)?;
            let mut storage = inner.storage(&user);
            let id = find(&storage.keys, &which, |k| &k.name)?;
            let text = inner.key_text(&user, &id)?;
            let explained = Secret(inner.explained(Item::Key, &text.0)?);
            let Some(key) = storage.keys.remove(&id) else { return reject("The key does not exist.") };
            Ok(Reply::KeyShown { info: key.info(id), text, explained })
        }
        Op::ShowRequest { account: user, which } => {
            known(caller, inner, &user)?;
            let mut storage = inner.storage(&user);
            let id = find(&storage.requests, &which, |r| &r.name)?;
            let Some(request) = storage.requests.remove(&id) else { return reject("The request does not exist.") };
            let (subject, _) = certificates::read_request(&request.text).map_err(Failure::Rejected)?;
            let explained = inner.explained(Item::Request, &request.text)?;
            Ok(Reply::RequestShown { info: request.info(id), subject, explained })
        }
        Op::Rename { account: user, item, which, name } => {
            known(caller, inner, &user)?;
            if name.trim().is_empty() {
                return reject("Give the new name.");
            }
            validate::line("friendly name", &name, 200).map_err(Failure::Rejected)?;
            let s = inner.storage(&user);
            let id = match item {
                Item::Key => find(&s.keys, &which, |k| &k.name),
                Item::Request => find(&s.requests, &which, |r| &r.name),
                Item::Certificate => find(&s.certificates, &which, |c| &c.name),
            }?;
            inner.save_ssl(&user, |s| {
                let old = match item {
                    Item::Key => s.keys.get_mut(&id).map(|k| &mut k.name),
                    Item::Request => s.requests.get_mut(&id).map(|r| &mut r.name),
                    Item::Certificate => s.certificates.get_mut(&id).map(|c| &mut c.name),
                };
                if let Some(old) = old {
                    *old = name;
                }
            })?;
            Ok(Reply::Done)
        }
        Op::SelfSign { account: user, name, key_id, mut subject } => {
            known(caller, inner, &user)?;
            check_subject(&mut subject)?;
            let storage = inner.storage(&user);
            if !storage.keys.contains_key(&key_id) {
                return reject("The account has no private key with this identifier.");
            }
            let key = certificates::read_key(&inner.key_text(&user, &key_id)?.0).map_err(Failure::Rejected)?;
            let der = certificates::self_signed(&subject, &key).map_err(Failure::Rejected)?;
            let info = certificates::describe(&der).map_err(Failure::Rejected)?;
            room(&storage.certificates, &info.id, |c| c.automatic)?;
            let entry = Certificate {
                name: label(&name, || info.name.clone())?,
                created: now(),
                text: certificates::join(&[der]),
                chain: String::new(),
                automatic: false,
            };
            let id = info.id;
            inner.save_ssl(&user, |s| {
                s.certificates.insert(id.clone(), entry);
            })?;
            let ip = inner.account(&user)?.ip.clone();
            Ok(Reply::Shown(inner.full(&user, &ip, &id, &[], false)?.into_iter().collect()))
        }
        Op::Chain { account: user, certificate } => {
            known(caller, inner, &user)?;
            let leaf = certificates::split(&certificate).map_err(Failure::Rejected)?.into_iter().next();
            let Some(leaf) = leaf else { return reject("There is no certificate in the text.") };
            let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
            let (name, chain) = inner.known_chain(&leaf)?;
            Ok(Reply::Chain { name, chain, domain: info.name })
        }
        Op::KeyType { account: user } => {
            known(caller, inner, &user)?;
            Ok(Reply::KeyType { own: inner.storage(&user).key_type, server: inner.server_key_type() })
        }
        Op::SetKeyType { account: user, kind } => {
            known(caller, inner, &user)?;
            inner.save_ssl(&user, |s| s.key_type = kind)?;
            Ok(Reply::Done)
        }
        Op::Items => {
            caller.need("all")?;
            Ok(Reply::Items(inner.items()?))
        }
        Op::ShowGenerated { item, id } => {
            caller.need("all")?;
            Ok(Reply::Text(Secret(inner.generated(item, &id)?.2)))
        }
        Op::RemoveGenerated { item, id } => {
            caller.need("all")?;
            let (folder, name, _) = inner.generated(item, &id)?;
            inner.system.keep(folder, &name, None).map_err(internal("delete the stored item"))?;
            Ok(Reply::Done)
        }
        Op::Foreign { account, domains } => {
            let mut own: BTreeSet<String> = BTreeSet::new();
            for (user, _) in inner.scope(caller, &account, "ssl-info")? {
                own.extend(domains::names(&inner.store.state, &user));
                own.extend(domains::websites(inner, &user).iter().flat_map(Website::names));
            }
            let mut foreign = BTreeSet::new();
            for d in domains {
                let name = domains::name(&d)?;
                // Mail programs connect to this name, which belongs to the domain.
                if !own.contains(&name) && !name.strip_prefix("mail.").is_some_and(|n| own.contains(n)) {
                    foreign.insert(name);
                }
            }
            Ok(Reply::Domains(foreign))
        }
        _ => Err(Failure::AccessDenied),
    }
}
