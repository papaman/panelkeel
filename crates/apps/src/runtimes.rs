//! The versions of Node.js on this server: that of the distribution, and those
//! that the administrator added with `node.sh`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const ADDED: &str = "/usr/lib/panelkeel-node";
const MANAGERS: &[&str] = &["npm", "yarn", "pnpm"];

fn added() -> PathBuf {
    std::env::var_os("PANELKEEL_NODE").map_or_else(|| ADDED.into(), PathBuf::from)
}

/// The number before the first dot, which is what the versions are called by.
fn system() -> Option<String> {
    let answer = Command::new("/usr/bin/node").arg("--version").env_clear().output().ok()?;
    let text = String::from_utf8(answer.stdout).ok()?;
    let major = text.trim().strip_prefix('v')?.split('.').next()?;
    is_tag(major).then(|| major.into())
}

fn is_tag(text: &str) -> bool {
    !text.is_empty() && text.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit())
}

/// The folder with the programs of a version.
pub fn folder(tag: &str) -> Option<PathBuf> {
    if !is_tag(tag) {
        return None;
    }
    let own = added().join(tag).join("bin");
    if own.join("node").is_file() {
        return Some(own);
    }
    (system()? == tag).then(|| "/usr/bin".into())
}

/// All versions, with the package managers that each has.
pub fn all() -> BTreeMap<String, Vec<String>> {
    let managers = |bin: &Path| {
        // Those of the distribution work with every version.
        let has = |m: &&&str| [bin, Path::new("/usr/bin")].iter().any(|d| d.join(**m).is_file());
        MANAGERS.iter().filter(has).map(|m| (*m).to_owned()).collect()
    };
    let names = fs::read_dir(added()).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    names.chain(system()).filter_map(|tag| Some((tag.clone(), managers(&folder(&tag)?)))).collect()
}
