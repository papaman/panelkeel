//! The broker's own record of accounts, packages and tokens: one JSON file,
//! replaced atomically. The files that other tools expect will be generated from it.

use panelkeel_proto::{Limits, Suspension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// A release sets its number when it is built.
pub const VERSION: &str = match option_env!("PANELKEEL_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// The numbers of a version, for comparing: 1.10 comes after 1.9.
pub(crate) fn numbers(version: &str) -> Vec<u64> {
    version.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub format: u32,
    /// The version that wrote the file last. An older one would drop what it does not know.
    #[serde(default)]
    pub version: String,
    /// Address given to accounts without a dedicated one.
    pub shared_ip: String,
    pub accounts: BTreeMap<String, Account>,
    /// The highest user number that an account ever had. Files that a removed
    /// account left behind must not belong to a later one.
    #[serde(default)]
    pub last_uid: u32,
    /// The name and number of an account that is being created. Still set at a start if the panel was stopped then.
    #[serde(default)]
    pub creating: Option<(String, u32)>,
    /// A change of an account's names that has not ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renaming: Option<Box<crate::accounts::renaming::Journal>>,
    /// A secret of this server. Used to sign the token that proves a customer
    /// owns a domain, so nothing per-domain has to be stored. Never logged or
    /// shown; the state file is 0600.
    #[serde(default)]
    pub verify_secret: String,
    pub packages: BTreeMap<String, Limits>,
    /// Owner, then token name.
    pub tokens: BTreeMap<String, BTreeMap<String, Token>>,
    #[serde(default)]
    pub dns: crate::dns::State,
    #[serde(default)]
    pub ssl: crate::ssl::State,
    #[serde(default)]
    pub db: crate::db::State,
    #[serde(default)]
    pub pg: crate::pg::State,
    #[serde(default)]
    pub session: crate::session::State,
    #[serde(default)]
    pub mail: crate::mail::State,
    #[serde(default)]
    pub mailserver: crate::mailserver::State,
    #[serde(default)]
    pub ftp: crate::ftp::State,
    #[serde(default)]
    pub domains: crate::domains::State,
    #[serde(default)]
    pub security: crate::security::State,
    #[serde(default)]
    pub backup: crate::backup::State,
    #[serde(default)]
    pub setup: crate::setup::State,
    #[serde(default)]
    pub resellers: crate::resellers::State,
    #[serde(default)]
    pub features: crate::features::State,
    #[serde(default)]
    pub web: crate::web::State,
    #[serde(default)]
    pub webserver: crate::webserver::State,
    #[serde(default)]
    pub stats: crate::stats::State,
    #[serde(default)]
    pub settings: crate::settings::Values,
    #[serde(default)]
    pub server: crate::server::State,
    #[serde(default)]
    pub software: crate::software::State,
    #[serde(default)]
    pub apps: crate::apps::State,
    #[serde(default)]
    pub hooks: crate::hooks::State,
    #[serde(default)]
    pub plugins: crate::plugins::State,
    #[serde(default)]
    pub account_part: crate::accounts::State,
    #[serde(default)]
    pub protection: crate::protection::State,
    #[serde(default)]
    pub people: crate::people::State,
    #[serde(default)]
    pub webdisk: crate::webdisk::State,
    #[serde(default)]
    pub calendars: crate::calendars::State,
    #[serde(default)]
    pub personal: crate::personal::State,
    #[serde(default)]
    pub profile: crate::profile::State,
    #[serde(default)]
    pub nodes: crate::nodes::State,
    #[serde(default)]
    pub ipv6: crate::ipv6::State,
    #[serde(default)]
    pub external: crate::external::State,
    #[serde(default)]
    pub integration: crate::integration::State,
}

impl State {
    /// All accounts that are more than mail for another server.
    pub(crate) fn whole_accounts(&self) -> Vec<String> {
        self.accounts.keys().filter(|u| !self.nodes.keeps(u)).cloned().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub domain: String,
    pub owner: String,
    pub contact_email: String,
    pub package: String,
    pub limits: Limits,
    pub ip: String,
    pub uid: u32,
    pub home: String,
    pub created_at: i64,
    pub suspension: Option<Suspension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    /// SHA-256 of the token. Tokens are long and random, so a fast hash is enough.
    pub hash: String,
    pub acls: BTreeSet<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub allowed_ips: Vec<ipnet::IpNet>,
}

pub struct Store {
    path: PathBuf,
    pub state: State,
}

impl Store {
    pub fn open(path: &Path, shared_ip: &str) -> io::Result<Self> {
        let mut state: State = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let packages = BTreeMap::from([("default".to_owned(), Limits::default())]);
                State { format: 1, shared_ip: shared_ip.into(), packages, ..State::default() }
            }
            Err(e) => return Err(e),
        };
        if state.format != 1 {
            return Err(io::Error::other("the state file was written by another version"));
        }
        if numbers(&state.version) > numbers(VERSION) {
            return Err(io::Error::other(format!(
                "the state file was written by version {}, which is newer than this one ({VERSION}); “panelkeel rollback” goes back to an older version with the state it had",
                state.version
            )));
        }
        VERSION.clone_into(&mut state.version);
        crate::ssl::upgrade(&mut state);
        let mut store = Self { path: path.to_owned(), state };
        if store.state.verify_secret.is_empty() {
            const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let secret = crate::random_text(64, ALPHABET)?;
            // This also writes a new file. Updates save it, so it must be there from the start.
            store.update(|s| s.verify_secret = secret)?;
        }
        Ok(store)
    }

    /// The folder of the state file, where only root can look.
    pub fn folder(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("/"))
    }

    /// Changes the state only if it also reaches the disk.
    pub fn update<T>(&mut self, change: impl FnOnce(&mut State) -> T) -> io::Result<T> {
        let mut next = self.state.clone();
        let result = change(&mut next);
        self.write(&next)?;
        self.state = next;
        Ok(result)
    }

    fn write(&self, state: &State) -> io::Result<()> {
        replace(&self.path, &serde_json::to_vec_pretty(state)?)
    }
}

/// Writes a private file so that there is always a complete one.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Otherwise an update would leave a panel that does not start.
    #[test]
    fn a_state_from_before_a_part_existed_opens() {
        let serde_json::Value::Object(all) = serde_json::to_value(State::default()).unwrap() else { panic!() };
        for part in all.keys().filter(|k| !["format", "shared_ip", "accounts", "packages", "tokens"].contains(&&***k)) {
            let mut older = all.clone();
            older.remove(part);
            serde_json::from_value::<State>(older.into()).unwrap_or_else(|e| panic!("{part}: {e}"));
        }
    }

    #[test]
    fn a_state_from_a_newer_version_is_refused() {
        assert!(numbers("0.10.0") > numbers("0.9.5") && numbers("0.0.1") > numbers(""));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut store = Store::open(&path, "192.0.2.1").unwrap();
        store.update(|_| ()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let version = format!("\"version\": \"{VERSION}\"");
        assert!(text.contains(&version));
        // From before versions were recorded.
        fs::write(&path, text.replace(&format!("{version},"), "")).unwrap();
        Store::open(&path, "192.0.2.1").unwrap();
        let newer = text.replace(&version, "\"version\": \"999.0.0\"");
        fs::write(&path, &newer).unwrap();
        assert!(Store::open(&path, "192.0.2.1").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
    }
}
