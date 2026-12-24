//! Feature lists: which tools an account has. The table in `access` says which
//! operation belongs to which feature.

use crate::settings::{Key, KeyKind};
use crate::{Caller, Inner, profile, reject, resellers, store, system, validate};
use panelkeel_proto::{Failure, features::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Every feature that an operation of the panel needs. The ids are those that other tools
/// know. Undocumented: "anonftp", "api_shell", "caldavcarddav", "clamavconnector_scan", "dynamicdns", "forwarders", "handlers", "ipdeny",
/// "leechprotect", "lists", "mime", "modsecurity", "modules-perl", "modules-php-pear", "nettools", "optimizewebsite", "passengerapps", "password", "pgp", "phpmyadmin", "postgres",
/// "remotemysql", "team_manager", "twofactorauth", "updatecontact", "user_manager", "version_control", and those for
/// PHP, hotlinks, statistics and logs. Our own: "wordpress".
const KNOWN: &[(&str, &str)] = &[
    ("addondomains", "Addon domains"),
    ("anonftp", "FTP without a password"),
    ("api_shell", "API shell"),
    ("apitokens", "API tokens"),
    ("autoresponders", "Autoresponders"),
    ("autossl", "Automatic certificates"),
    ("awstats", "Visitor statistics"),
    ("backup", "Backups"),
    ("bandwidth", "Traffic"),
    ("blockers", "Email filters"),
    ("boxtrapper", "Unknown senders"),
    ("caldavcarddav", "Calendars and contacts"),
    ("changemx", "Email routing"),
    ("clamavconnector_scan", "Virus scanner"),
    ("cpanelpro_images", "Images"),
    ("cron", "Cron jobs"),
    ("defaultaddress", "Default address"),
    ("diskusageviewer", "Disk usage"),
    ("dynamicdns", "Dynamic DNS"),
    ("email_disk_usage", "Email disk usage"),
    ("emailarchive", "Email archives"),
    ("emailauth", "Email deliverability"),
    ("emaildomainfwd", "Email domain forwarding"),
    ("emailtrace", "Track delivery"),
    ("errlog", "Error logs"),
    ("filemanager", "File manager"),
    ("forwarders", "Email forwarders"),
    ("ftpaccts", "FTP accounts"),
    ("greylist", "Greylisting"),
    ("handlers", "Files that PHP runs"),
    ("hotlink", "Hotlink protection"),
    ("indexmanager", "Lists of files"),
    ("ipdeny", "Blocked visitors"),
    ("lastvisits", "Latest visitors"),
    ("leechprotect", "Leech protection"),
    ("lists", "Mailing lists"),
    ("mime", "Types of files"),
    ("modsecurity", "ModSecurity"),
    ("modules-perl", "Perl modules"),
    ("modules-php-pear", "PEAR packages"),
    ("multiphp", "PHP versions"),
    ("multiphp_ini_editor", "PHP settings"),
    ("mysql", "MySQL databases"),
    ("nettools", "Way to this server and DNS lookups"),
    ("optimizewebsite", "Compression"),
    ("parkeddomains", "Aliases"),
    ("passengerapps", "Node.js and Python apps"),
    ("password", "Password change"),
    ("pgp", "Encryption keys"),
    ("phpmyadmin", "phpMyAdmin"),
    ("popaccts", "Email accounts"),
    ("postgres", "PostgreSQL databases"),
    ("rawlog", "Saved visitor logs"),
    ("redirects", "Redirects"),
    ("remotemysql", "Remote access to MySQL"),
    ("setlang", "Language"),
    ("spamassassin", "Spam filter"),
    ("spambox", "Spam folder"),
    ("ssh", "SSH keys and terminal"),
    ("sslinstall", "Certificate installation"),
    ("sslmanager", "Certificates and keys"),
    ("subdomains", "Subdomains"),
    ("team_manager", "Team"),
    ("twofactorauth", "Two-factor sign-in"),
    ("updatecontact", "Contact addresses and messages"),
    ("user_manager", "Users"),
    ("version_control", "Git repositories"),
    ("webapp", "Web applications"),
    ("webdisk", "Web disk"),
    ("webprotect", "Folder passwords"),
    ("wordpress", "WordPress"),
    ("zoneedit", "DNS zone editor"),
];

pub(crate) const MAIL: &[&str] = &[
    "popaccts",
    "autoresponders",
    "blockers",
    "changemx",
    "defaultaddress",
    "email_disk_usage",
    "emailarchive",
    "emailauth",
    "emaildomainfwd",
    "emailtrace",
    "forwarders",
    "spamassassin",
    "spambox",
];

const API_SHELL: &str = "api_shell";
const SHELL: Key = Key::main(API_SHELL, KeyKind::Flag, "0", "features");
pub const SETTINGS: &[Key] = &[SHELL];

const DEFAULT: &str = "default";
/// Switches features off for everyone, also against other lists.
const DISABLED: &str = "disabled";
const MAIL_ONLY: &str = "Mail Only";
const PREDEFINED: &[&str] = &[DEFAULT, DISABLED, MAIL_ONLY];

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// A predefined list is here only after a change.
    lists: BTreeMap<String, Settings>,
    /// User name, then the account's own settings.
    accounts: BTreeMap<String, Settings>,
}

pub(crate) fn name(id: &str) -> &str {
    KNOWN.iter().find(|(k, _)| *k == id).map_or(id, |(_, n)| n)
}

/// All features of this server. Those of plugins belong here too.
fn known(state: &store::State) -> Vec<Feature> {
    let own = KNOWN.iter().map(|(id, name)| Feature { id: (*id).into(), name: (*name).into(), plugin: false });
    let mut all: Vec<Feature> = own.collect();
    for (id, name) in state.plugins.features() {
        if !all.iter().any(|f| f.id == id) {
            all.push(Feature { id: id.into(), name: name.into(), plugin: true });
        }
    }
    all
}

pub(crate) fn ids(state: &store::State) -> impl Iterator<Item = String> {
    known(state).into_iter().map(|f| f.id)
}

/// What the list itself says. Nothing if there is no such list.
fn list(state: &store::State, name: &str) -> Option<Settings> {
    state.features.lists.get(name).cloned().or_else(|| match name {
        MAIL_ONLY => Some(KNOWN.iter().map(|(id, _)| ((*id).to_owned(), MAIL.contains(id))).collect()),
        DEFAULT | DISABLED => Some(Settings::new()),
        _ => None,
    })
}

/// What a setting of the server switches off, for everyone.
fn switched_off(state: &store::State, feature: &str) -> bool {
    use crate::mail::{NO_LISTS, NO_SPAM_FILTER, NO_SPAM_FOLDER, NO_WAITING};
    let off = |key| state.settings.flag(key);
    match feature {
        "spamassassin" => off(&NO_SPAM_FILTER),
        "spambox" => off(&NO_SPAM_FOLDER) || off(&NO_SPAM_FILTER),
        "lists" => off(&NO_LISTS),
        "boxtrapper" => off(&NO_WAITING),
        "sslinstall" => !off(&crate::ssl::MAY_INSTALL),
        _ => false,
    }
}

/// The documented order: the default list, the account's list, the list
/// "disabled", the account's own setting. What nobody set is on.
fn explain(state: &store::State, user: &str, feature: &str) -> Explained {
    let name = state.accounts.get(user).map_or(DEFAULT, |a| a.limits.feature_list.as_str());
    let from = |name: &str| list(state, name).and_then(|l| l.get(feature).copied());
    let in_list = from(name).or_else(|| from(DEFAULT)).unwrap_or(true);
    let own = state.features.accounts.get(user).and_then(|o| o.get(feature).copied());
    let on = own.unwrap_or(in_list && from(DISABLED) != Some(false));
    // Nobody can choose what this server does not do.
    let on = on && !switched_off(state, feature) && profile::missing(state, feature).is_none();
    // Documented: only for resellers, and only if the server's settings allow it.
    let on = on && (feature != API_SHELL || state.settings.flag(&SHELL) && resellers::is_reseller(state, user));
    Explained { list: name.into(), in_list, own, on }
}

/// Whether an account has a feature. One that nobody knows counts as available, as documented.
pub(crate) fn has(state: &store::State, user: &str, feature: &str) -> bool {
    explain(state, user, feature).on
}

/// Whether this is open to the caller: the account has it and, for a team user, a role opens it too.
pub(crate) fn opens(state: &store::State, caller: &Caller, feature: &str) -> bool {
    has(state, &caller.user, feature) && caller.member.as_ref().is_none_or(|m| m.has(feature))
}

/// Whether the caller may give this list to a package or an account.
pub(crate) fn may_assign(state: &store::State, caller: &Caller, name: &str) -> Result<(), Failure> {
    if list(state, name).is_none() || !(is_open(name) || is_own(caller, name)) {
        return no_list(name);
    }
    if name == DISABLED {
        return reject("The list “disabled” is for the whole server and cannot be given to a package.");
    }
    Ok(())
}

/// Predefined lists. Resellers can use them, but not change them.
pub(crate) fn is_open(name: &str) -> bool {
    PREDEFINED.contains(&name)
}

fn is_own(caller: &Caller, name: &str) -> bool {
    caller.is_administrator() || name.strip_prefix(caller.user.as_str()).is_some_and(|n| n.starts_with('_'))
}

fn no_list<T>(name: &str) -> Result<T, Failure> {
    reject(format!("There is no feature list named “{}”.", name.escape_debug()))
}

/// A reseller may leave out its prefix.
fn full_name(caller: &Caller, name: &str) -> String {
    if is_own(caller, name) || is_open(name) { name.into() } else { format!("{}_{name}", caller.user) }
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let state = &p.store.state;
    match op {
        Op::Known => Ok(Reply::Known(known(state))),
        Op::Lists => {
            caller.need("add-pkg")?;
            let all: BTreeSet<&str> =
                PREDEFINED.iter().copied().chain(state.features.lists.keys().map(String::as_str)).collect();
            Ok(Reply::Names(all.into_iter().filter(|n| is_own(caller, n)).map(Into::into).collect()))
        }
        Op::ReadList { name } => {
            caller.need("add-pkg")?;
            let name = full_name(caller, &name);
            let Some(own) = list(state, &name) else { return no_list(&name) };
            let default = list(state, DEFAULT).unwrap_or_default();
            let value = |id: &str| {
                let fallback = if name == DISABLED { None } else { default.get(id) };
                own.get(id).or(fallback).copied().unwrap_or(true)
            };
            let settings = ids(state).map(|id| (id.clone(), value(&id))).collect();
            Ok(Reply::List { name, settings })
        }
        Op::WriteList { name, settings, write } => {
            caller.need("add-pkg")?;
            validate::package(&name).map_err(|_| Failure::Rejected("The name of the list is not valid.".into()))?;
            let name = full_name(caller, &name);
            if !is_own(caller, &name) {
                return reject("Only an administrator can change this list.");
            }
            if write == Write::New && list(state, &name).is_some() {
                return reject("A feature list with this name exists already.");
            }
            check_known(state, settings.keys())?;
            // Undocumented for "disabled". Switching a feature off for everyone must be said, not left out.
            let missing = name == DISABLED;
            let value = |id: &String| settings.get(id).copied().unwrap_or(missing);
            let settings: Settings = ids(state).map(|id| (id.clone(), value(&id))).collect();
            p.save(|s| {
                s.features.lists.insert(name.clone(), settings.clone());
            })?;
            Ok(Reply::List { name, settings })
        }
        Op::DeleteList { name } => {
            caller.need("add-pkg")?;
            let name = full_name(caller, &name);
            if is_open(&name) {
                return reject("This list is part of the panel and cannot be deleted.");
            }
            if !is_own(caller, &name) || list(state, &name).is_none() {
                return no_list(&name);
            }
            p.save(|s| {
                s.features.lists.remove(&name);
                let accounts = s.accounts.values_mut().map(|a| &mut a.limits);
                for limits in accounts.chain(s.packages.values_mut()).filter(|l| l.feature_list == name) {
                    limits.feature_list = DEFAULT.into();
                }
            })?;
            Ok(Reply::Names(vec![name]))
        }
        Op::OfAccount { account } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            let state = &p.store.state;
            // The menu of a team user shows only what works for them.
            let open = |id: &str| has(state, &account, id) && caller.member.as_ref().is_none_or(|m| m.has(id));
            Ok(Reply::Settings(ids(state).map(|id| (id.clone(), open(&id))).collect()))
        }
        Op::Explain { user } => {
            caller.need("create-acct")?;
            p.account(&user)?;
            let state = &p.store.state;
            Ok(Reply::Explained(ids(state).map(|id| (id.clone(), explain(state, &user, &id))).collect()))
        }
        Op::SetOverrides { user, settings } => {
            caller.need("edit-account")?;
            p.account(&user)?;
            let state = &p.store.state;
            check_known(state, settings.keys())?;
            let disabled = list(state, DISABLED).unwrap_or_default();
            let forbidden = |id: &String| disabled.get(id) == Some(&false);
            if !caller.is_administrator()
                && let Some((id, _)) = settings.iter().find(|(id, on)| **on == Some(true) && forbidden(id))
            {
                return reject(format!(
                    "The administrator has switched “{}” off for the whole server.",
                    self::name(id)
                ));
            }
            p.save(|s| {
                let own = s.features.accounts.entry(user.clone()).or_default();
                for (id, on) in settings {
                    match on {
                        Some(on) => own.insert(id, on),
                        None => own.remove(&id),
                    };
                }
                s.features.accounts.retain(|_, own| !own.is_empty());
            })?;
            Ok(Reply::Done)
        }
    }
}

fn check_known<'a>(state: &store::State, given: impl Iterator<Item = &'a String>) -> Result<(), Failure> {
    let known: BTreeSet<String> = ids(state).collect();
    let unknown: Vec<String> =
        given.filter(|id| !known.contains(*id)).map(|id| id.escape_debug().to_string()).collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        reject(format!("This server has no feature named {}.", unknown.join(", ")))
    }
}

/// The account's own settings, for its backup.
pub(crate) fn overrides(state: &store::State, user: &str) -> BTreeMap<String, bool> {
    state.features.accounts.get(user).cloned().unwrap_or_default()
}

pub(crate) fn account_removed<S: system::System>(p: &mut Inner<S>, user: &str) -> std::io::Result<()> {
    if p.store.state.features.accounts.contains_key(user) {
        p.store.update(|s| s.features.accounts.remove(user))?;
    }
    Ok(())
}
