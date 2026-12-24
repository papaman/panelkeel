//! Certificates of websites for the mail servers, so that a mail program that
//! connects to a customer's own domain sees a certificate for that domain.
//!
//! Exim looks each name up in a list. Dovecot needs a block for each name in
//! its configuration, and a reload after a change.

use super::dovecot;
use super::files::{DIR, File, Files, Reader};
use super::linux::capture;
use crate::ssl::{mail_certificate, mail_names};
use crate::store::State;
use crate::{Inner, sites, system};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

fn list() -> PathBuf {
    Path::new(DIR).join("sni.list")
}

fn blocks_file() -> PathBuf {
    Path::new(DIR).join("dovecot-sni.conf")
}

/// The configuration that this part writes.
pub(crate) fn paths() -> Vec<String> {
    [blocks_file(), list()].iter().map(|p| p.display().to_string()).collect()
}

fn folder() -> PathBuf {
    Path::new(DIR).join("sni")
}

/// For the accounts in `state`: one that is being removed is not there any more.
/// A certificate that cannot be read costs its own names only: mail must go on.
pub(super) fn render<S: system::System>(p: &Inner<S>, state: &State) -> Files {
    let mut files = Files::new();
    let mut good: BTreeMap<String, bool> = BTreeMap::new();
    let [mut names, mut blocks] = [String::new(), "# Written by the panel.\n".to_owned()];
    for (name, (user, id)) in mail_names(p).into_iter().filter(|(_, (user, _))| state.accounts.contains_key(user)) {
        // The same certificate can be in the storage of two accounts.
        let base = format!("{user}-{id}");
        let place = folder().join(&base);
        let place = place.display();
        let known = *good.entry(base.clone()).or_insert_with(|| match mail_certificate(p, &user, &id) {
            Ok((certificate, key)) => {
                for (ending, text) in [("crt", certificate), ("key", key)] {
                    files.insert(folder().join(format!("{base}.{ending}")), File { text, reader: Reader::Exim });
                }
                true
            }
            Err(e) => {
                panelkeel_log::error!("mail: the certificate for {name} could not be read: {e}");
                false
            }
        });
        if known {
            names += &format!("{name}: {place}\n");
            blocks += &dovecot::certificate(&name, &place.to_string());
        }
    }
    files.insert(list(), File { text: names, reader: Reader::Exim });
    files.insert(blocks_file(), File { text: blocks, reader: Reader::Dovecot });
    files
}

/// Whether Dovecot has to read its configuration again.
pub(super) fn changed(old: &Files, new: &Files) -> bool {
    let of = |all: &Files| -> BTreeSet<(PathBuf, String)> {
        let ours = all
            .iter()
            .filter(|(p, _)| **p == blocks_file() || p.starts_with(folder()) || p.ends_with(super::files::LINKED_PEM));
        ours.map(|(p, f)| (p.clone(), f.text.clone())).collect()
    };
    of(old) != of(new)
}

/// Checks the configuration, then makes Dovecot use it. A stopped one stays stopped.
pub(crate) fn reload() -> io::Result<()> {
    match capture(Command::new("doveconf").arg("-n"), "") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(out) if !out.status.success() => return Err(io::Error::other("Dovecot does not accept its configuration")),
        Ok(_) => {}
    }
    sites::reload("dovecot", "/run/dovecot/master.pid", rustix::process::Signal::HUP)
}

/// Keys of websites that went away while the broker was not running.
pub(super) fn sweep(new: &Files) -> io::Result<()> {
    let files = match fs::read_dir(folder()) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        files => files?,
    };
    for file in files {
        let path = file?.path();
        if !new.contains_key(&path) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}
