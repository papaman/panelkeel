//! Work on the programs of the server, which goes on by itself.
//!
//! The broker has no network and restarts with an update of the panel, so it
//! only writes down what is to be done and starts this program for it, as a
//! service of its own. The program checks everything again, because lists of
//! packages change between a look and the work.

mod dnf;
pub mod holds;
pub mod jobs;
pub mod names;
pub mod packages;

use std::path::PathBuf;

/// Files that came with the panel.
pub fn share() -> PathBuf {
    std::env::var_os("PANELKEEL_SHARE").map_or("/usr/share/panelkeel".into(), PathBuf::from)
}

/// The jobs, their logs and profiles. Only root may open it.
pub fn folder() -> PathBuf {
    std::env::var_os("PANELKEEL_SOFTWARE").map_or("/var/lib/panelkeel/software".into(), PathBuf::from)
}

/// Where new versions of this build are announced. Without it, there are none.
pub fn release_address() -> Option<String> {
    let text = std::fs::read_to_string(share().join("release-address")).ok()?;
    let address = text.trim().trim_end_matches('/');
    (address.starts_with("https://") && !address.contains(|c: char| c.is_whitespace() || c.is_control()))
        .then(|| address.to_owned())
}

/// Whose signature new versions must have.
pub fn release_key() -> PathBuf {
    share().join("release-key.pem")
}

/// What the last look at the release address found. It was signed.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Releases {
    /// When it was written, in seconds. An older one than we know is refused, or somebody
    /// between us and the address could hide a new version.
    pub written: i64,
    pub tiers: std::collections::BTreeMap<String, Release>,
    /// Added here: when we looked.
    #[serde(default)]
    pub looked: i64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Release {
    pub version: String,
    /// By processor, such as amd64.
    pub files: std::collections::BTreeMap<String, ReleaseFile>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ReleaseFile {
    pub name: String,
    pub sha256: String,
}

impl Releases {
    pub fn known() -> Option<Self> {
        serde_json::from_slice(&std::fs::read(folder().join("releases.json")).ok()?).ok()
    }

    pub fn of(&self, tier: panelkeel_proto::software::Tier) -> Option<&Release> {
        let name = serde_json::to_value(tier).ok()?;
        self.tiers.get(name.as_str()?)
    }
}

/// Whether one version of the panel is newer than another. Both are numbers with dots.
pub fn is_newer(version: &str, than: &str) -> bool {
    let parts = |v: &str| v.split('.').map(|n| n.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
    match (parts(version), parts(than)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(is_newer("0.10.0", "0.9.9") && is_newer("1.0.1", "1.0") && !is_newer("1.0", "1.0"));
        assert!(!is_newer("1.0-beta", "0.9") && !is_newer("", "0.9") && !is_newer("0.9.9", "0.10.0"));
    }
}
